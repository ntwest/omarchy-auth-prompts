from __future__ import annotations

import base64
import hashlib
import math
import struct
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
    SelectedRoute,
)
from privilege_entry_contracts import (
    ByteSink,
    CheckedCommandScope,
    ExecutionOutputBinding,
    ExpectedExecutionBinding,
    OutputCompletion,
)
from privilege_entry_runtime import (
    EntryRefused,
    PrivilegeEntryRuntime,
    PrivilegeEntryUnknownOutcome,
)
from privilege_protocol import Invocation, PublicKey
from privilege_route_client import RouteLease
from privilege_run_session import RunSessionUnknownOutcome
from privilege_ssh import PrivilegeSshLease, PrivilegeSshPaths, ProcessEntry
from privilege_target_exchange import (
    SignedTargetExecutionResult,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_entry_contracts import (
        AuthenticatedStdioCapability,
        ExecutionOutputPump,
        ReleasedEntryDriver,
        ReleasedOutputObserver,
    )
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_run_session import SeatApprovalOperation, SeatApprovalSession
    from privilege_target_client import TargetExchangeClient
    from privilege_target_exchange import SignedTargetChallenge


def _security_key_public(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    return (
        f"{kind.decode()} {base64.b64encode(blob).decode()}",
        "SHA256:"
        + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
    )


def _route() -> SelectedRoute:
    public, fingerprint = _security_key_public(6)
    main = MachineEnrollment("main", "Main", PublicKey(b"m" * 51))
    laptop = MachineEnrollment("laptop", "Laptop", PublicKey(b"l" * 51))
    enrollment = PrivilegeEnrollment(
        machines={"main": main, "laptop": laptop},
        keys={fingerprint: KeyEnrollment(fingerprint, "0406", public)},
        routes={
            ("main", "main", "laptop"): RouteEnrollment(
                route_id=b"r" * 16,
                requester="main",
                target="main",
                seat="laptop",
                allowed_fingerprints=(fingerprint,),
                address="100.64.0.12",
                port=22,
                host_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 main",
                identity_files={fingerprint: Path("/home/ntw/.ssh/id_ed25519_sk_0406")},
            )
        },
        local_machine="laptop",
    )
    return enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )


def _scope(route: SelectedRoute, tmp_path: Path) -> CheckedCommandScope:
    ssh_lease = replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=route.host,
            now=100.0,
            lifetime_seconds=120,
        ),
        owner=ProcessEntry(123, 9, 1000),
        control_device=1,
        control_inode=2,
    )
    parent = RouteLease(
        route.route_id, 120_000_000_000, route.key.fingerprint.encode("ascii")
    )
    return CheckedCommandScope(
        selected_route=route,
        plan=PrivateRoutePlan.from_selected_route(route),
        route_id=route.route_id,
        scope_id=b"s" * 16,
        local_parent_lease=parent,
        remote_parent_lease=parent,
        ssh_lease=ssh_lease,
        checked_at_monotonic=100.0,
    )


@dataclass
class _Classifier:
    scope: CheckedCommandScope | None
    events: list[str]

    def require_remote_command_scope(
        self, *, selected_route: SelectedRoute
    ) -> CheckedCommandScope:
        self.events.append("classify")
        if self.scope is None:
            raise ValueError("no remote scope")
        assert selected_route == self.scope.selected_route
        return self.scope


@dataclass
class _Capability:
    events: list[str]

    def preflight(self, *, plan: PrivateRoutePlan) -> None:
        del plan
        self.events.append("preflight")

    def bind_prepared(
        self,
        *,
        scope: CheckedCommandScope,
        challenge: SignedTargetChallenge,
        invocation_digest: bytes,
    ) -> ExecutionOutputBinding:
        del scope, challenge, invocation_digest
        raise AssertionError("the released driver owns output binding")

    def start(
        self,
        *,
        binding: ExecutionOutputBinding,
        stdout: ByteSink,
        stderr: ByteSink,
        deadline_monotonic: float,
    ) -> ExecutionOutputPump:
        del binding, stdout, stderr, deadline_monotonic
        raise AssertionError("the released driver owns output pumping")


@dataclass
class _Provider:
    events: list[str]

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        del plan, minimum_lifetime_seconds
        self.events.append("verify")
        if lease.deadline_monotonic - 100.0 < 120.0:
            raise ValueError("transport lifetime is too short")


def _runtime(
    *,
    classifier: _Classifier,
    capability: AuthenticatedStdioCapability | None,
    events: list[str],
    clock: float = 100.0,
) -> PrivilegeEntryRuntime:
    def inspector_factory(scope: CheckedCommandScope) -> _Inspector:
        del scope
        events.append("inspect")
        return _Inspector(events)

    def seat_factory(selected_route: SelectedRoute) -> SeatApprovalSession:
        del selected_route
        events.append("local-auth")
        return _Seat(events)

    def driver_factory(
        *,
        scope: CheckedCommandScope,
        capability: AuthenticatedStdioCapability,
        stdout: ByteSink,
        stderr: ByteSink,
        seat: SeatApprovalSession,
    ) -> tuple[ReleasedEntryDriver, ReleasedOutputObserver]:
        del scope, capability, stdout, stderr, seat
        events.append("driver")
        raise AssertionError("refusal must precede driver creation")

    return PrivilegeEntryRuntime(
        classifier=classifier,
        master_provider=_Provider(events),
        invocation_inspector_factory=inspector_factory,
        seat_factory=seat_factory,
        driver_factory=driver_factory,
        capability=capability,
        monotonic_clock=lambda: clock,
        request_id_factory=lambda: b"i" * 16,
    )


def test_missing_scope_refuses_before_verification_or_local_authentication(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    runtime = _runtime(
        classifier=_Classifier(None, events),
        capability=_Capability(events),
        events=events,
    )

    with pytest.raises(EntryRefused) as caught:
        runtime.run(
            selected_route=_route(),
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert caught.value.request_id is None
    assert events == ["classify"]


def test_missing_stdio_capability_refuses_before_inspection_or_request_preparation(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    route = _route()
    runtime = _runtime(
        classifier=_Classifier(_scope(route, tmp_path), events),
        capability=None,
        events=events,
    )

    with pytest.raises(EntryRefused) as caught:
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert caught.value.request_id is None
    assert events == ["classify"]


@dataclass
class _Sink:
    values: list[bytes]

    def __init__(self) -> None:
        self.values = []

    def write(self, data: bytes) -> int:
        self.values.append(data)
        return len(data)


def test_invalid_checked_scope_refuses_before_capability_or_verification(
    tmp_path: Path,
) -> None:
    route = _route()
    source = _scope(route, tmp_path)
    invalid_scopes: list[tuple[CheckedCommandScope, float]] = [
        (replace(source, route_id=b"x" * 16), 100.0),
        (replace(source, plan=replace(source.plan, route_id=b"x" * 16)), 100.0),
        (replace(source, scope_id=b""), 100.0),
        (
            replace(
                source,
                local_parent_lease=replace(
                    source.local_parent_lease, remaining_lifetime_ns=0
                ),
            ),
            100.0,
        ),
        (
            replace(
                source,
                remote_parent_lease=replace(
                    source.remote_parent_lease, remaining_lifetime_ns=0
                ),
            ),
            100.0,
        ),
        (replace(source, checked_at_monotonic=math.inf), 100.0),
        (replace(source, checked_at_monotonic=101.0), 100.0),
        (replace(source, checked_at_monotonic=0.0), 221.0),
    ]
    for changed, clock in invalid_scopes:
        events: list[str] = []
        runtime = _runtime(
            classifier=_Classifier(changed, events),
            capability=_Capability(events),
            events=events,
            clock=clock,
        )

        with pytest.raises(EntryRefused):
            runtime.run(
                selected_route=route,
                argv=(b"/usr/bin/true",),
                stdout=_Sink(),
                stderr=_Sink(),
                report_request_id=lambda _request_id: pytest.fail(
                    "request ID was reported"
                ),
            )

        assert events == ["classify"]


def test_short_transport_lease_refuses_before_inspection_or_request_preparation(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    route = _route()
    scope = _scope(route, tmp_path)
    runtime = _runtime(
        classifier=_Classifier(
            replace(
                scope, ssh_lease=replace(scope.ssh_lease, deadline_monotonic=219.0)
            ),
            events,
        ),
        capability=_Capability(events),
        events=events,
    )

    with pytest.raises(EntryRefused):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert events == ["classify", "preflight", "verify"]


def test_stale_checked_scope_refuses_after_elapsed_parent_budget(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    route = _route()
    runtime = _runtime(
        classifier=_Classifier(_scope(route, tmp_path), events),
        capability=_Capability(events),
        events=events,
        clock=100.000000001,
    )

    with pytest.raises(EntryRefused):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert events == ["classify"]


def _scope_with_parent_budget(
    scope: CheckedCommandScope, *, remaining_lifetime_ns: object
) -> CheckedCommandScope:
    local = replace(scope.local_parent_lease)
    remote = replace(scope.remote_parent_lease)
    object.__setattr__(local, "remaining_lifetime_ns", remaining_lifetime_ns)
    object.__setattr__(remote, "remaining_lifetime_ns", remaining_lifetime_ns)
    return replace(scope, local_parent_lease=local, remote_parent_lease=remote)


@pytest.mark.parametrize(
    "remaining_lifetime_ns",
    [math.inf, math.nan, 120_000_000_000.0, True, 86_400_000_000_001],
)
def test_noninteger_or_out_of_policy_parent_budget_refuses_before_preflight(
    tmp_path: Path, remaining_lifetime_ns: object
) -> None:
    events: list[str] = []
    route = _route()
    runtime = _runtime(
        classifier=_Classifier(
            _scope_with_parent_budget(
                _scope(route, tmp_path),
                remaining_lifetime_ns=remaining_lifetime_ns,
            ),
            events,
        ),
        capability=_Capability(events),
        events=events,
    )

    with pytest.raises(EntryRefused):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert events == ["classify"]


@pytest.mark.parametrize("scope_id", [b"", b"s" * 15, b"\0" * 16])
def test_wrong_scope_id_shape_refuses_before_preflight(
    tmp_path: Path, scope_id: bytes
) -> None:
    events: list[str] = []
    route = _route()
    runtime = _runtime(
        classifier=_Classifier(
            replace(_scope(route, tmp_path), scope_id=scope_id), events
        ),
        capability=_Capability(events),
        events=events,
    )

    with pytest.raises(EntryRefused):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert events == ["classify"]


def test_wrong_parent_key_refuses_before_preflight(tmp_path: Path) -> None:
    events: list[str] = []
    route = _route()
    scope = _scope(route, tmp_path)
    runtime = _runtime(
        classifier=_Classifier(
            replace(
                scope,
                local_parent_lease=replace(
                    scope.local_parent_lease, selected_key=b"wrong"
                ),
            ),
            events,
        ),
        capability=_Capability(events),
        events=events,
    )

    with pytest.raises(EntryRefused):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=_Sink(),
            stderr=_Sink(),
            report_request_id=lambda _request_id: pytest.fail(
                "request ID was reported"
            ),
        )

    assert events == ["classify"]


def _invocation(argv: tuple[bytes, ...]) -> Invocation:
    return Invocation(
        argv=argv,
        executable_path=argv[0],
        executable_identity=b"a" * 128,
        working_directory=b"/",
        environment_policy=b"p" * 32,
        output_machine=b"main",
        output_uid=1000,
    )


def _result(
    route: SelectedRoute,
    request_id: bytes,
    *,
    kind: TargetOutcomeKind = TargetOutcomeKind.EXITED,
    code: int | None = 0,
    operation: TargetExchangeOperation = TargetExchangeOperation.APPROVE,
) -> SignedTargetExecutionResult:
    return SignedTargetExecutionResult(
        state=TargetExecutionResult(
            operation,
            TargetExecutionOutcome(
                request_id=request_id,
                route_id=route.route_id,
                target_preflight_nonce=b"n" * 32,
                challenge_digest=b"d" * 32,
                kind=kind,
                code=code,
            ),
        ),
        record=b"record",
        signature=b"signature",
        signer=route.target.broker_public_key,
    )


@dataclass
class _Inspector:
    events: list[str]

    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        self.events.append("inspect")
        return _invocation(argv)


@dataclass
class _Seat:
    events: list[str]

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: TargetExchangeClient,
    ) -> SeatApprovalOperation:
        del challenge, origin, target
        raise AssertionError("the released driver owns seat approval")


@dataclass
class _Driver:
    route: SelectedRoute
    events: list[str]
    result_factory: Callable[[bytes], SignedTargetExecutionResult]
    calls: list[bytes]

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        assert invocation.argv[0].startswith(b"/")
        self.events.append("run")
        self.calls.append(request_id)
        return self.result_factory(request_id)


@dataclass
class _Observer:
    events: list[str]
    expected_binding_factory: Callable[[bytes], ExpectedExecutionBinding]
    completion_factory: Callable[[bytes, SignedTargetExecutionResult], OutputCompletion]
    expected_binding_calls: list[bytes]
    calls: list[bytes]

    close_failure: BaseException | None = None

    def close(self) -> None:
        self.events.append("output-close")
        if self.close_failure is not None:
            raise self.close_failure

    def expected_binding(self, *, request_id: bytes) -> ExpectedExecutionBinding:
        self.events.append("expected-binding")
        self.expected_binding_calls.append(request_id)
        return self.expected_binding_factory(request_id)

    def completion(
        self, *, request_id: bytes, result: SignedTargetExecutionResult
    ) -> OutputCompletion:
        self.events.append("completion")
        self.calls.append(request_id)
        return self.completion_factory(request_id, result)


@dataclass
class _ReleasedFactory:
    scope: CheckedCommandScope
    capability: AuthenticatedStdioCapability
    stdout: ByteSink
    stderr: ByteSink
    events: list[str]
    result_factory: Callable[[bytes], SignedTargetExecutionResult]
    expected_binding_factory: Callable[[bytes], ExpectedExecutionBinding]
    completion_factory: Callable[[bytes, SignedTargetExecutionResult], OutputCompletion]
    driver_calls: list[bytes]
    expected_binding_calls: list[bytes]
    completion_calls: list[bytes]
    close_failure: BaseException | None = None

    def __call__(
        self,
        *,
        scope: CheckedCommandScope,
        capability: AuthenticatedStdioCapability,
        stdout: ByteSink,
        stderr: ByteSink,
        seat: SeatApprovalSession,
    ) -> tuple[ReleasedEntryDriver, ReleasedOutputObserver]:
        assert scope is self.scope
        assert capability is self.capability
        assert stdout is self.stdout
        assert stderr is self.stderr
        assert isinstance(seat, _Seat)
        self.events.append("driver")
        return (
            _Driver(
                self.scope.selected_route,
                self.events,
                self.result_factory,
                self.driver_calls,
            ),
            _Observer(
                self.events,
                self.expected_binding_factory,
                self.completion_factory,
                self.expected_binding_calls,
                self.completion_calls,
                self.close_failure,
            ),
        )


def _expected_binding(
    request_id: bytes, route: SelectedRoute
) -> ExpectedExecutionBinding:
    return ExpectedExecutionBinding(
        request_id=request_id,
        route_id=route.route_id,
        target_preflight_nonce=b"n" * 32,
        challenge_digest=b"d" * 32,
    )


def _live_runtime(
    tmp_path: Path,
    *,
    events: list[str],
    request_ids: Callable[[], bytes],
    close_failure: BaseException | None = None,
    result_factory: Callable[[bytes], SignedTargetExecutionResult],
    expected_binding_factory: Callable[
        [bytes, SelectedRoute], ExpectedExecutionBinding
    ] = _expected_binding,
    completion_factory: Callable[
        [bytes, SignedTargetExecutionResult], OutputCompletion
    ] = lambda _request_id, _result: OutputCompletion(True, None),
) -> tuple[PrivilegeEntryRuntime, SelectedRoute, _ReleasedFactory, _Sink, _Sink]:
    route = _route()
    scope = _scope(route, tmp_path)
    capability = _Capability(events)
    stdout = _Sink()
    stderr = _Sink()
    factory = _ReleasedFactory(
        scope=scope,
        capability=capability,
        stdout=stdout,
        stderr=stderr,
        events=events,
        result_factory=result_factory,
        expected_binding_factory=lambda request_id: expected_binding_factory(
            request_id, route
        ),
        completion_factory=completion_factory,
        driver_calls=[],
        expected_binding_calls=[],
        completion_calls=[],
        close_failure=close_failure,
    )

    def inspector_factory(scope: CheckedCommandScope) -> _Inspector:
        assert scope is factory.scope
        return _Inspector(events)

    def seat_factory(selected_route: SelectedRoute) -> SeatApprovalSession:
        assert selected_route is route
        events.append("seat")
        return _Seat(events)

    return (
        PrivilegeEntryRuntime(
            classifier=_Classifier(scope, events),
            master_provider=_Provider(events),
            invocation_inspector_factory=inspector_factory,
            seat_factory=seat_factory,
            driver_factory=factory,
            capability=capability,
            monotonic_clock=lambda: 100.0,
            request_id_factory=request_ids,
        ),
        route,
        factory,
        stdout,
        stderr,
    )


def test_two_commands_borrow_one_parent_scope_without_parent_lifecycle(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    identifiers = iter((b"a" * 16, b"b" * 16))
    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: next(identifiers),
        result_factory=lambda request_id: _result(route, request_id),
    )
    reported: list[bytes] = []
    argv = (b"/usr/bin/printf", b"%s", b"hello")

    def report_request_id(request_id: bytes) -> None:
        events.append("report")
        reported.append(request_id)

    first = runtime.run(
        selected_route=route,
        argv=argv,
        stdout=stdout,
        stderr=stderr,
        report_request_id=report_request_id,
    )
    second = runtime.run(
        selected_route=route,
        argv=argv,
        stdout=stdout,
        stderr=stderr,
        report_request_id=report_request_id,
    )

    assert first.command_exit_status == 0
    assert second.command_exit_status == 0
    assert reported == [b"a" * 16, b"b" * 16]
    assert factory.driver_calls == reported
    assert factory.completion_calls == reported
    assert events == [
        "classify",
        "preflight",
        "verify",
        "inspect",
        "report",
        "seat",
        "driver",
        "run",
        "expected-binding",
        "completion",
        "output-close",
        "classify",
        "preflight",
        "verify",
        "inspect",
        "report",
        "seat",
        "driver",
        "run",
        "expected-binding",
        "completion",
        "output-close",
    ]


@pytest.mark.parametrize("field", ["target_preflight_nonce", "challenge_digest"])
def test_signed_result_must_match_the_observer_preapproval_binding(
    tmp_path: Path, field: str
) -> None:
    events: list[str] = []

    def result_factory(request_id: bytes) -> SignedTargetExecutionResult:
        result = _result(route, request_id)
        changed = replace(result.state.outcome, **{field: b"x" * 32})
        return replace(result, state=replace(result.state, outcome=changed))

    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
    )

    with pytest.raises(PrivilegeEntryUnknownOutcome) as caught:
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=lambda _request_id: None,
        )

    assert caught.value.request_id == b"a" * 16
    assert factory.expected_binding_calls == [b"a" * 16]
    assert factory.completion_calls == []


def test_signed_nonzero_exit_is_returned_unchanged(tmp_path: Path) -> None:
    events: list[str] = []
    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=lambda request_id: _result(route, request_id, code=17),
    )

    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )

    assert result.command_exit_status == 17
    assert result.client_exit_status == 17


def test_signed_signal_maps_only_at_process_boundary(tmp_path: Path) -> None:
    events: list[str] = []
    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=lambda request_id: _result(
            route, request_id, kind=TargetOutcomeKind.SIGNALED, code=15
        ),
    )

    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )

    assert result.command_exit_status == 143
    assert result.client_exit_status == 143


@pytest.mark.parametrize("output_complete", [True, False])
def test_signed_not_started_is_confirmed_nonexecution(
    tmp_path: Path, *, output_complete: bool
) -> None:
    events: list[str] = []

    def not_started(request_id: bytes) -> SignedTargetExecutionResult:
        return _result(
            route, request_id, kind=TargetOutcomeKind.NOT_STARTED, code=None
        )

    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=not_started,
        completion_factory=lambda _request_id, _result: OutputCompletion(
            output_complete, None if output_complete else "output channel lost"
        ),
    )

    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )

    assert result.command_exit_status is None
    assert result.client_exit_status == 69
    assert result.output_complete is output_complete


@pytest.mark.parametrize(
    "kind", [TargetOutcomeKind.UNKNOWN, TargetOutcomeKind.COMMITTED]
)
def test_uncertain_signed_outcome_remains_unknown(
    tmp_path: Path, kind: TargetOutcomeKind
) -> None:
    events: list[str] = []
    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=lambda request_id: _result(
            route, request_id, kind=kind, code=None
        ),
    )
    reported: list[bytes] = []

    with pytest.raises(PrivilegeEntryUnknownOutcome) as caught:
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=reported.append,
        )

    assert caught.value.request_id == b"a" * 16
    assert reported == [b"a" * 16]
    assert factory.driver_calls == reported
    assert factory.completion_calls == []


def test_wrong_signed_binding_remains_unknown(tmp_path: Path) -> None:
    events: list[str] = []

    def result_factory(request_id: bytes) -> SignedTargetExecutionResult:
        valid = _result(route, request_id)
        return replace(
            valid,
            state=replace(
                valid.state,
                outcome=replace(valid.state.outcome, request_id=b"x" * 16),
            ),
        )

    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
    )
    reported: list[bytes] = []

    with pytest.raises(PrivilegeEntryUnknownOutcome) as caught:
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=reported.append,
        )

    assert caught.value.request_id == b"a" * 16
    assert factory.driver_calls == [b"a" * 16]
    assert factory.completion_calls == []


def test_lost_result_after_commitment_never_retries_or_falls_back(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def result_factory(_request_id: bytes) -> SignedTargetExecutionResult:
        raise RunSessionUnknownOutcome("target result was lost after commitment")

    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
    )
    reported: list[bytes] = []

    with pytest.raises(PrivilegeEntryUnknownOutcome) as caught:
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=reported.append,
        )

    assert caught.value.request_id == b"a" * 16
    assert reported == [b"a" * 16]
    assert factory.driver_calls == [b"a" * 16]
    assert factory.completion_calls == []
    assert events.count("run") == 1
    assert events.count("seat") == 1


def test_output_loss_after_signed_exit_retains_the_command_status(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def result_factory(request_id: bytes) -> SignedTargetExecutionResult:
        return _result(route, request_id, code=17)

    runtime, route, factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
        completion_factory=lambda _request_id, _result: OutputCompletion(
            False, "request relay cleanup did not reach EOF"
        ),
    )

    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )

    assert result.command_exit_status == 17
    assert result.client_exit_status == 74
    assert not result.output_complete
    assert result.diagnostic == "request relay cleanup did not reach EOF"
    assert factory.completion_calls == [b"a" * 16]


@pytest.mark.parametrize("failure", [RuntimeError("driver lost"), KeyboardInterrupt()])
def test_output_closes_once_after_driver_failure(
    tmp_path: Path, failure: BaseException
) -> None:
    events: list[str] = []

    def fail(_request_id: bytes) -> SignedTargetExecutionResult:
        raise failure

    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=fail,
        close_failure=RuntimeError("untrusted cleanup detail"),
    )
    expected = (
        KeyboardInterrupt
        if isinstance(failure, KeyboardInterrupt)
        else PrivilegeEntryUnknownOutcome
    )
    with pytest.raises(expected):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=lambda _request_id: None,
        )
    assert events[-1] == "output-close"
    assert events.count("output-close") == 1
    assert "completion" not in events


def test_close_failure_preserves_signed_exit_and_follows_completion(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def result_factory(request_id: bytes) -> SignedTargetExecutionResult:
        return _result(route, request_id, code=17)

    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
        close_failure=RuntimeError("sensitive untrusted cleanup detail"),
    )
    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )
    assert result.command_exit_status == 17
    assert result.result.state.outcome.code == 17
    assert result.client_exit_status == 74
    assert not result.output_complete
    assert result.diagnostic is not None
    assert "sensitive" not in result.diagnostic
    assert events[-2:] == ["completion", "output-close"]


def test_terminal_binding_failure_closes_output_without_draining(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=lambda request_id: replace(
            _result(route, request_id),
            state=replace(
                _result(route, request_id).state,
                outcome=replace(
                    _result(route, request_id).state.outcome,
                    target_preflight_nonce=b"x" * 32,
                ),
            ),
        ),
    )
    with pytest.raises(PrivilegeEntryUnknownOutcome):
        runtime.run(
            selected_route=route,
            argv=(b"/usr/bin/true",),
            stdout=stdout,
            stderr=stderr,
            report_request_id=lambda _request_id: None,
        )
    assert events[-1] == "output-close"
    assert "completion" not in events


# Reuse these software-only scope fixtures in output-composition tests.
command_route_fixture = _route
checked_command_scope_fixture = _scope


@pytest.mark.parametrize("failure", [KeyboardInterrupt(), SystemExit(3)])
@pytest.mark.parametrize("phase", ["completion", "close"])
def test_post_result_interrupt_retains_signed_outcome(
    tmp_path: Path, failure: BaseException, phase: str
) -> None:
    events: list[str] = []

    def result_factory(request_id: bytes) -> SignedTargetExecutionResult:
        return _result(route, request_id, code=17)

    def completion(
        _request_id: bytes, _result: SignedTargetExecutionResult
    ) -> OutputCompletion:
        if phase == "completion":
            raise failure
        return OutputCompletion(True, None)

    runtime, route, _factory, stdout, stderr = _live_runtime(
        tmp_path,
        events=events,
        request_ids=lambda: b"a" * 16,
        result_factory=result_factory,
        completion_factory=completion,
        close_failure=failure if phase == "close" else None,
    )
    result = runtime.run(
        selected_route=route,
        argv=(b"/usr/bin/true",),
        stdout=stdout,
        stderr=stderr,
        report_request_id=lambda _request_id: None,
    )
    assert result.result.state.outcome.code == 17
    assert result.command_exit_status == 17
    assert result.client_exit_status == 74
    assert not result.output_complete
    assert events[-2:] == ["completion", "output-close"]
