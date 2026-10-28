from __future__ import annotations

import base64
import hashlib
import struct
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_test_remote
import pytest
from privilege_client import OpenedPrivilegeRoute, OpenedPrivilegeRoutes
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
    SelectedRoute,
)
from privilege_protocol import Invocation, PublicKey
from privilege_route_client import RouteLease
from privilege_run_session import RunSessionUnknownOutcome
from privilege_ssh import (
    PrivilegeSshLease,
    PrivilegeSshPaths,
    ProcessEntry,
)
from privilege_target_exchange import (
    SignedTargetExecutionResult,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
)
from privilege_test_remote import (
    BasicRemoteTestError,
    BasicRemoteTestRequest,
    BasicRemoteTestRuntime,
    parse_basic_remote_test_request,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_cli import ParsedRequest
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_root_seat_session import AuthenticationTurns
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


def _enrollment(*, local_machine: str = "laptop") -> PrivilegeEnrollment:
    public, fingerprint = _security_key_public(6)
    main = MachineEnrollment("main", "Main", PublicKey(b"m" * 51))
    laptop = MachineEnrollment("laptop", "Laptop", PublicKey(b"l" * 51))
    key = KeyEnrollment(fingerprint, "0406", public)
    route = RouteEnrollment(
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
    return PrivilegeEnrollment(
        machines={"main": main, "laptop": laptop},
        keys={fingerprint: key},
        routes={("main", "main", "laptop"): route},
        local_machine=local_machine,
    )


def _route(enrollment: PrivilegeEnrollment) -> SelectedRoute:
    return enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )


def _lease(route: SelectedRoute, tmp_path: Path) -> PrivilegeSshLease:
    return replace(
        PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
            host=route.host,
            now=10.0,
            lifetime_seconds=120,
        ),
        owner=ProcessEntry(123, 9, 1000),
        control_device=1,
        control_inode=2,
    )


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/true",),
        executable_path=b"/usr/bin/true",
        executable_identity=b"a" * 128,
        working_directory=b"/",
        environment_policy=b"p" * 32,
        output_machine=b"main",
        output_uid=1000,
    )


def _result(route: SelectedRoute, request_id: bytes) -> SignedTargetExecutionResult:
    return SignedTargetExecutionResult(
        state=TargetExecutionResult(
            TargetExchangeOperation.APPROVE,
            TargetExecutionOutcome(
                request_id=request_id,
                route_id=route.route_id,
                target_preflight_nonce=b"n" * 32,
                challenge_digest=b"d" * 32,
                kind=TargetOutcomeKind.EXITED,
                code=0,
            ),
        ),
        record=b"record",
        signature=b"signature",
        signer=route.target.broker_public_key,
    )


@dataclass
class _Provider:
    events: list[str]

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        del plan, lifetime_seconds
        raise AssertionError("route client fixture must not open a real master")

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        del plan, lease, minimum_lifetime_seconds
        raise AssertionError("route client fixture must not verify a real master")


@dataclass
class _Client:
    opened: OpenedPrivilegeRoutes
    events: list[str]
    state: _BrokerLeaseState

    def request(self, message: ParsedRequest) -> object:
        self.events.append(message.operation)
        if message.operation == "open":
            assert self.state.local is None
            self.state.local = self.opened.primary.route_lease
            return self.opened
        raise AssertionError(f"unexpected request operation: {message.operation}")


@dataclass
class _Inspector:
    events: list[str]

    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        assert argv == (b"/usr/bin/true",)
        self.events.append("inspect")
        return _invocation()


@dataclass
class _Turns:
    events: list[str]

    def acquire(self, *, kind: str) -> None:
        self.events.append(f"acquire:{kind}")

    def release(self) -> None:
        self.events.append("release")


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
        raise AssertionError("driver fixture must not open the real seat session")


@dataclass
class _BrokerLeaseState:
    local: RouteLease | None = None
    remote: RouteLease | None = None


@dataclass
class _RemoteRoute:
    route: SelectedRoute
    local_lease: RouteLease
    events: list[str]
    state: _BrokerLeaseState
    close_failure: BaseException | None = None

    def open(self) -> None:
        assert self.state.local is self.local_lease
        assert self.state.remote is None
        self.state.remote = RouteLease(
            self.route.route_id,
            119_000_000_000,
            self.route.key.fingerprint.encode(),
        )
        self.events.append("remote-open")

    def close(self) -> None:
        assert self.state.remote is not None
        self.events.append("remote-close")
        self.state.remote = None
        if self.close_failure is not None:
            raise self.close_failure


@dataclass
class _Driver:
    route: SelectedRoute
    events: list[str]
    state: _BrokerLeaseState
    result_factory: Callable[[bytes], SignedTargetExecutionResult]

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        assert invocation == _invocation()
        assert self.state.local is not None
        assert self.state.remote is not None
        assert self.state.remote is not self.state.local
        assert self.state.remote.route_id == self.state.local.route_id
        self.events.append("run")
        return self.result_factory(request_id)


def _runtime(
    tmp_path: Path,
    *,
    events: list[str],
    result_factory: Callable[
        [SelectedRoute, bytes], SignedTargetExecutionResult
    ] = _result,
    close_failure: BaseException | None = None,
    remote_close_failure: BaseException | None = None,
    request_id_factory: Callable[[], bytes] | None = None,
) -> BasicRemoteTestRuntime:
    enrollment = _enrollment()
    route = _route(enrollment)
    lease = _lease(route, tmp_path)
    opened = OpenedPrivilegeRoutes(
        primary=OpenedPrivilegeRoute(
            route_lease=RouteLease(
                route.route_id, 120_000_000_000, route.key.fingerprint.encode()
            ),
            plan=PrivateRoutePlan.from_selected_route(route),
            ssh_lease=lease,
        ),
        onward=(),
    )
    selected_route = route
    bound_lease = lease
    opened_route = opened.primary
    state = _BrokerLeaseState()
    client = _Client(opened, events, state)

    def provider_factory(route: SelectedRoute) -> _Provider:
        assert route == selected_route
        events.append("provider")
        return _Provider(events)

    def client_factory(
        provider: privilege_test_remote.PrivateMasterProviderProtocol,
    ) -> _Client:
        assert isinstance(provider, _Provider)
        events.append("client")
        return client

    def close_exact(opened: OpenedPrivilegeRoute) -> None:
        assert opened == opened_route
        assert state.remote is None
        assert state.local is opened.route_lease
        events.append("close")
        state.local = None
        if close_failure is not None:
            raise close_failure

    def remote_route_lifecycle_factory(
        route: SelectedRoute, opened: OpenedPrivilegeRoute
    ) -> _RemoteRoute:
        assert route == selected_route
        assert opened == opened_route
        return _RemoteRoute(
            selected_route,
            opened.route_lease,
            events,
            state,
            remote_close_failure,
        )

    def inspector_factory(route: SelectedRoute, lease: PrivilegeSshLease) -> _Inspector:
        assert route == selected_route
        assert lease == bound_lease
        return _Inspector(events)

    def turns_factory(route: SelectedRoute) -> AuthenticationTurns:
        assert route == selected_route
        events.append("turns")
        return _Turns(events)

    def seat_factory(turns: AuthenticationTurns) -> SeatApprovalSession:
        assert isinstance(turns, _Turns)
        events.append("seat")
        return _Seat(events)

    def driver_factory(
        route: SelectedRoute, lease: PrivilegeSshLease, seat: SeatApprovalSession
    ) -> _Driver:
        assert route == selected_route
        assert lease == bound_lease
        assert isinstance(seat, _Seat)
        events.append("driver")
        return _Driver(
            selected_route,
            events,
            state,
            lambda request_id: result_factory(selected_route, request_id),
        )

    return BasicRemoteTestRuntime(
        enrollment_loader=lambda: enrollment,
        master_provider_factory=provider_factory,
        route_client_factory=client_factory,
        exact_route_closer=close_exact,
        remote_route_lifecycle_factory=remote_route_lifecycle_factory,
        invocation_inspector_factory=inspector_factory,
        turns_factory=turns_factory,
        seat_factory=seat_factory,
        driver_factory=driver_factory,
        request_id_factory=(lambda: b"q" * 16) if request_id_factory is None else request_id_factory,
    )


def test_default_runtime_selects_the_reusable_connection_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    route = _route(_enrollment())
    expected = _Provider([])
    selected: list[SelectedRoute] = []

    def manager_factory(*, selected_route: SelectedRoute, askpass: str) -> _Provider:
        assert askpass == "/fixture/askpass"
        selected.append(selected_route)
        return expected

    def askpass_tool(name: str) -> str:
        assert name == "seat-askpass"
        return "/fixture/askpass"

    def observe_provider(provider: privilege_test_remote.PrivateMasterProviderProtocol) -> _Client:
        assert provider is expected
        raise RuntimeError("provider observed before route open")

    monkeypatch.setattr(privilege_test_remote.settings, "tool", askpass_tool)
    monkeypatch.setattr(privilege_test_remote, "ManagedMasterProvider", manager_factory, raising=False)

    runtime = BasicRemoteTestRuntime(
        enrollment_loader=_enrollment, route_client_factory=observe_provider
    )
    with pytest.raises(RuntimeError, match="provider observed"):
        runtime.run(BasicRemoteTestRequest("main", "0406"), report_request_id=lambda _value: None)
    assert selected == [route]


def test_successive_commands_keep_distinct_requests_and_route_lifecycles(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    identifiers = iter((b"a" * 16, b"b" * 16))
    runtime = _runtime(tmp_path, events=events, request_id_factory=lambda: next(identifiers))
    request = BasicRemoteTestRequest("main", "0406")
    reported: list[bytes] = []

    first = runtime.run(request, report_request_id=reported.append)
    second = runtime.run(request, report_request_id=reported.append)

    assert first.request_id != second.request_id
    assert reported == [b"a" * 16, b"b" * 16]
    for operation in ("open", "remote-open", "seat", "run", "remote-close", "close"):
        assert events.count(operation) == 2


def test_parser_accepts_only_the_explicit_direct_topology() -> None:
    assert parse_basic_remote_test_request(
        ("--on", "main", "--key", "0406")
    ) == BasicRemoteTestRequest("main", "0406")
    with pytest.raises(BasicRemoteTestError):
        parse_basic_remote_test_request(("--on", "basement", "--key", "0406"))
    with pytest.raises(BasicRemoteTestError):
        parse_basic_remote_test_request(
            ("--on", "main", "--key", "0406", "--to", "laptop")
        )


def test_entrypoint_invalid_arguments_refuse_before_enrollment(
    tmp_path: Path,
) -> None:
    entrypoint = Path(__file__).resolve().parent.parent / "bin/privilege-test-remote"
    completed = subprocess.run(
        [str(entrypoint), "--on", "basement", "--key", "0406"],
        check=False,
        capture_output=True,
        text=True,
        env={
            "OMARCHY_AUTH_PROMPTS_TEST": "1",
            "OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "runtime"),
            "PATH": "/usr/bin:/bin",
        },
    )
    assert completed.returncode == 2
    assert completed.stdout == ""
    assert "direct test accepts only" in completed.stderr
    assert "enrollment" not in completed.stderr


def test_runtime_opens_distinct_remote_route_before_bound_inspection_and_exact_close(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    runtime = _runtime(tmp_path, events=events)
    request_ids: list[bytes] = []
    result = runtime.run(
        BasicRemoteTestRequest("main", "0406"), report_request_id=request_ids.append
    )
    assert result.request_id == b"q" * 16
    assert request_ids == [b"q" * 16]
    assert events == [
        "provider",
        "client",
        "open",
        "remote-open",
        "inspect",
        "turns",
        "seat",
        "driver",
        "run",
        "remote-close",
        "close",
    ]


def test_runtime_refuses_when_root_enrolled_seat_matches_direct_remote_before_open(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    enrollment = _enrollment(local_machine="main")
    runtime = BasicRemoteTestRuntime(
        enrollment_loader=lambda: enrollment,
        master_provider_factory=lambda route: (_ for _ in ()).throw(
            AssertionError(route)
        ),
    )
    with pytest.raises(BasicRemoteTestError, match="seat must differ"):
        runtime.run(
            BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
        )
    assert events == []


def test_runtime_preserves_unknown_outcome_when_exact_route_close_also_fails(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def unknown_result(
        route: SelectedRoute, request_id: bytes
    ) -> SignedTargetExecutionResult:
        del route, request_id
        raise RunSessionUnknownOutcome("unknown")

    runtime = _runtime(
        tmp_path,
        events=events,
        result_factory=unknown_result,
        close_failure=OSError("close failed"),
    )
    with pytest.raises(RunSessionUnknownOutcome) as raised:
        runtime.run(
            BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
        )
    assert raised.value.__notes__ == [
        "direct test route close also failed after the primary result"
    ]
    assert events[-1] == "close"


def test_runtime_preserves_unknown_outcome_when_remote_route_close_also_fails(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def unknown_result(
        route: SelectedRoute, request_id: bytes
    ) -> SignedTargetExecutionResult:
        del route, request_id
        raise RunSessionUnknownOutcome("unknown")

    runtime = _runtime(
        tmp_path,
        events=events,
        result_factory=unknown_result,
        remote_close_failure=OSError("remote close failed"),
    )
    with pytest.raises(RunSessionUnknownOutcome) as raised:
        runtime.run(
            BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
        )
    assert raised.value.__notes__ == [
        "direct test remote route close also failed after the primary result"
    ]
    assert events[-2:] == ["remote-close", "close"]


@pytest.mark.parametrize(
    "cleanup_error", [KeyboardInterrupt(), SystemExit(9)], ids=["interrupt", "exit"]
)
def test_runtime_retains_primary_unknown_across_process_control_cleanup(
    tmp_path: Path, cleanup_error: BaseException
) -> None:
    events: list[str] = []
    primary = RunSessionUnknownOutcome("unknown")

    def unknown_result(
        route: SelectedRoute, request_id: bytes
    ) -> SignedTargetExecutionResult:
        del route, request_id
        raise primary

    runtime = _runtime(
        tmp_path,
        events=events,
        result_factory=unknown_result,
        remote_close_failure=cleanup_error,
        close_failure=cleanup_error,
    )
    with pytest.raises(RunSessionUnknownOutcome) as raised:
        runtime.run(
            BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
        )
    assert raised.value is primary
    assert raised.value.__notes__ == [
        "direct test remote route close also failed after the primary result",
        "direct test route close also failed after the primary result",
    ]
    assert events[-2:] == ["remote-close", "close"]


def test_runtime_preserves_signed_success_when_exact_route_close_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    events: list[str] = []
    runtime = _runtime(tmp_path, events=events, close_failure=OSError("close failed"))
    result = runtime.run(
        BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
    )
    assert result.request_id == b"q" * 16
    assert events[-1] == "close"
    assert "do not retry" in capsys.readouterr().err


def test_runtime_preserves_signed_success_when_remote_route_close_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    events: list[str] = []
    runtime = _runtime(
        tmp_path,
        events=events,
        remote_close_failure=OSError("remote close failed"),
    )
    result = runtime.run(
        BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
    )
    assert result.request_id == b"q" * 16
    assert events[-2:] == ["remote-close", "close"]
    assert "do not retry" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cleanup_error", [KeyboardInterrupt(), SystemExit(9)], ids=["interrupt", "exit"]
)
def test_runtime_retains_signed_success_across_process_control_cleanup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], cleanup_error: BaseException
) -> None:
    events: list[str] = []
    runtime = _runtime(
        tmp_path,
        events=events,
        remote_close_failure=cleanup_error,
        close_failure=cleanup_error,
    )

    result = runtime.run(
        BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
    )

    assert result.request_id == b"q" * 16
    assert events[-2:] == ["remote-close", "close"]
    assert capsys.readouterr().err.count("do not retry") == 2


def test_runtime_refuses_a_nonzero_or_unbound_target_status_and_closes(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    def failed_result(
        route: SelectedRoute, request_id: bytes
    ) -> SignedTargetExecutionResult:
        return replace(
            _result(route, request_id),
            state=TargetExecutionResult(
                TargetExchangeOperation.APPROVE,
                replace(_result(route, request_id).state.outcome, code=1),
            ),
        )

    runtime = _runtime(tmp_path, events=events, result_factory=failed_result)
    with pytest.raises(BasicRemoteTestError, match="expected signed exit status"):
        runtime.run(
            BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
        )
    assert events[-1] == "close"


def test_runtime_accepts_a_verified_active_result_for_true(tmp_path: Path) -> None:
    events: list[str] = []

    def active_result(
        route: SelectedRoute, request_id: bytes
    ) -> SignedTargetExecutionResult:
        return replace(
            _result(route, request_id),
            state=TargetExecutionResult(
                TargetExchangeOperation.ACTIVE_RESULT,
                _result(route, request_id).state.outcome,
            ),
        )

    runtime = _runtime(tmp_path, events=events, result_factory=active_result)

    result = runtime.run(
        BasicRemoteTestRequest("main", "0406"), report_request_id=lambda value: None
    )

    assert result.result.state.operation is TargetExchangeOperation.ACTIVE_RESULT
    assert events[-1] == "close"
