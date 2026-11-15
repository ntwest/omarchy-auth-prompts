"""A deliberately narrow direct-route test of the enrolled privilege path.

This is not the normal ``privilege-seat`` command.  It permits only a direct
remote ``/usr/bin/true`` run for an explicitly named enrolled requester and
key, and leaves the regular entrypoint inactive until deployment is enrolled.
"""

from __future__ import annotations

import os
import secrets
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

import settings
from privilege_approval_turns import PrivilegeApprovalTurns
from privilege_cli import ParsedRequest, parse_request
from privilege_client import (
    OpenedPrivilegeRoute,
    OpenedPrivilegeRoutes,
    ProductionPrivilegeClient,
)
from privilege_connection import ManagedMasterProvider
from privilege_enrollment import (
    PrivilegeEnrollment,
    SelectedRoute,
    load_production_enrollment,
)
from privilege_invocation import TargetInvocationInspector
from privilege_local_channel import LocalBrokerChannel
from privilege_master_provider import (
    SubprocessPrivilegeSshRunner,
)
from privilege_remote_broker import (
    RemoteBrokerRouteLifecycle,
    RemoteBrokerSshExchange,
)
from privilege_root_seat_session import RootSeatApprovalSession
from privilege_route_client import RouteClient
from privilege_run_driver import PrivilegeRunDriver
from privilege_ssh import LocalRuntimeInspector, PrivilegeSshLease
from privilege_target_exchange import (
    SignedTargetExecutionResult,
    TargetExchangeOperation,
    TargetOutcomeKind,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from privilege_protocol import Invocation
    from privilege_root_seat_session import AuthenticationTurns
    from privilege_run_session import SeatApprovalSession


_SSH = "/usr/bin/ssh"
_ROUTE_LIFETIME_SECONDS = 120
_REQUEST_ID_BYTES = 16
_DIRECT_REQUESTERS = frozenset(("main", "laptop"))
_DIRECT_KEYS = frozenset(("0406", "0407", "0408"))


class BasicRemoteTestError(ValueError):
    """The fixed direct remote test cannot retain one verified execution path."""


@dataclass(frozen=True, slots=True)
class BasicRemoteTestRequest:
    """The two explicit arguments the direct test permits."""

    requester: str
    key_label: str


@dataclass(frozen=True, slots=True)
class BasicRemoteTestResult:
    """The single request ID and signed result from a successful true run."""

    request_id: bytes
    result: SignedTargetExecutionResult


class _RouteClient(Protocol):
    def request(self, message: ParsedRequest) -> object:
        """Perform one checked route lifecycle operation."""
        ...


class _InvocationInspector(Protocol):
    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        """Measure one target command through the bound master."""
        ...


class _RunDriver(Protocol):
    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        """Run exactly one target invocation."""
        ...


class PrivateMasterProviderProtocol(Protocol):
    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        """Establish the route's checked private SSH master."""
        ...

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        """Verify the checked private SSH master remains usable."""
        ...


class _MasterProviderFactory(Protocol):
    def __call__(self, route: SelectedRoute) -> PrivateMasterProviderProtocol:
        """Create the private-master provider tied to one enrolled route."""
        ...


class _RouteClientFactory(Protocol):
    def __call__(self, provider: PrivateMasterProviderProtocol) -> _RouteClient:
        """Create the normal root-broker route client."""
        ...


class ExactRouteCloser(Protocol):
    def __call__(self, opened: OpenedPrivilegeRoute) -> None:
        """Close only the exact broker route identity returned by open."""
        ...


class _RemoteRouteLifecycle(Protocol):
    def open(self) -> None:
        """Open the target broker's exact counterpart route before launch."""
        ...

    def close(self) -> None:
        """Close the target broker's exact counterpart route."""
        ...


class _RemoteRouteLifecycleFactory(Protocol):
    def __call__(
        self, route: SelectedRoute, opened: OpenedPrivilegeRoute
    ) -> _RemoteRouteLifecycle:
        """Bind the remote broker lifecycle to one local route and verified master."""
        ...


class _InvocationInspectorFactory(Protocol):
    def __call__(
        self, route: SelectedRoute, lease: PrivilegeSshLease
    ) -> _InvocationInspector:
        """Create the read-only inspector for one verified private lease."""
        ...


class _TurnsFactory(Protocol):
    def __call__(self, route: SelectedRoute) -> AuthenticationTurns:
        """Create the shared root-approval turn for one route."""
        ...


class _SeatFactory(Protocol):
    def __call__(self, turns: AuthenticationTurns) -> SeatApprovalSession:
        """Create the root-owned approval session around one shared turn."""
        ...


class _RunDriverFactory(Protocol):
    def __call__(
        self,
        route: SelectedRoute,
        lease: PrivilegeSshLease,
        seat: SeatApprovalSession,
    ) -> _RunDriver:
        """Create the one-shot driver for the exact route and lease."""
        ...


def parse_basic_remote_test_request(argv: Sequence[str]) -> BasicRemoteTestRequest:
    """Parse exactly ``--on main|laptop --key 0406|0407|0408`` and nothing else."""
    if len(argv) != 4:
        raise BasicRemoteTestError(
            "usage: privilege-test-remote --on main|laptop --key 0406|0407|0408"
        )
    options = {argv[index]: argv[index + 1] for index in range(0, len(argv), 2)}
    if len(options) != 2 or set(options) != {"--on", "--key"}:
        raise BasicRemoteTestError(
            "usage: privilege-test-remote --on main|laptop --key 0406|0407|0408"
        )
    requester = options["--on"]
    key_label = options["--key"]
    if requester not in _DIRECT_REQUESTERS or key_label not in _DIRECT_KEYS:
        raise BasicRemoteTestError(
            "the direct test accepts only --on main|laptop and --key 0406|0407|0408"
        )
    return BasicRemoteTestRequest(requester=requester, key_label=key_label)


def _open_request(request: BasicRemoteTestRequest) -> ParsedRequest:
    return parse_request(
        (
            "open",
            "--on",
            request.requester,
            "--key",
            request.key_label,
            "--ttl",
            f"{_ROUTE_LIFETIME_SECONDS}s",
        )
    )


def _request_id() -> bytes:
    request_id = secrets.token_bytes(_REQUEST_ID_BYTES)
    while not any(request_id):
        request_id = secrets.token_bytes(_REQUEST_ID_BYTES)
    return request_id


def _production_master_provider(route: SelectedRoute) -> PrivateMasterProviderProtocol:
    askpass = settings.tool("seat-askpass")
    if askpass is None:
        raise BasicRemoteTestError(
            "the installed contextual SSH askpass is unavailable"
        )
    return ManagedMasterProvider(selected_route=route, askpass=askpass)


def _production_route_client(provider: PrivateMasterProviderProtocol) -> _RouteClient:
    return ProductionPrivilegeClient(
        enrollment_loader=load_production_enrollment,
        master_provider=provider,
    )


def _production_close_exact_route(opened: OpenedPrivilegeRoute) -> None:
    closed = RouteClient(transport=LocalBrokerChannel()).close(
        opened.route_lease.route_id
    )
    if (
        closed.route_id != opened.route_lease.route_id
        or closed.remaining_lifetime_ns != 0
        or closed.selected_key != opened.route_lease.selected_key
    ):
        raise BasicRemoteTestError("root broker closed a different direct test route")


def _production_remote_route_lifecycle(
    route: SelectedRoute, opened: OpenedPrivilegeRoute
) -> _RemoteRouteLifecycle:
    def exchange_factory(
        *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> RemoteBrokerSshExchange:
        return RemoteBrokerSshExchange(
            plan=plan,
            lease=lease,
            clock=time.monotonic,
            uid=os.getuid(),
            inspector=LocalRuntimeInspector(),
            runner=SubprocessPrivilegeSshRunner(),
            environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
        )

    return RemoteBrokerRouteLifecycle(
        route=route,
        local_lease=opened.route_lease,
        plan=opened.plan,
        ssh_lease=opened.ssh_lease,
        exchange_factory=exchange_factory,
    )


def _production_invocation_inspector(
    route: SelectedRoute, lease: PrivilegeSshLease
) -> _InvocationInspector:
    return TargetInvocationInspector(
        plan=PrivateRoutePlan.from_selected_route(route),
        lease=lease,
        output_machine=route.target.machine_id.encode("ascii"),
        uid=os.getuid(),
        runner=SubprocessPrivilegeSshRunner(),
        clock=time.monotonic,
        inspector=LocalRuntimeInspector(),
        environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
    )


@final
class _ProductionApprovalTurns:
    """Present the existing literal-only turn adapter to the broader session protocol."""

    def __init__(self, turns: PrivilegeApprovalTurns) -> None:
        self._turns = turns

    def acquire(self, *, kind: str) -> None:
        if kind != "pkexec":
            raise BasicRemoteTestError("root approval requires a pkexec turn")
        self._turns.acquire(kind="pkexec")

    def release(self) -> None:
        self._turns.release()


def _production_turns(route: SelectedRoute) -> AuthenticationTurns:
    return _ProductionApprovalTurns(
        PrivilegeApprovalTurns(
            label="Approve direct remote true",
            requester=route.requester.label,
            target=route.target.label,
            seat=route.seat.label,
            key_summary=route.key.label,
        )
    )


def _production_seat(turns: AuthenticationTurns) -> SeatApprovalSession:
    return RootSeatApprovalSession(turns=turns)


def _production_driver(
    route: SelectedRoute, lease: PrivilegeSshLease, seat: SeatApprovalSession
) -> _RunDriver:
    return PrivilegeRunDriver(
        selected_route=route,
        lease=lease,
        ssh=_SSH,
        clock=time.monotonic,
        uid=os.getuid(),
        inspector=LocalRuntimeInspector(),
        runner=SubprocessPrivilegeSshRunner(),
        environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
        seat=seat,
    )


@final
class BasicRemoteTestRuntime:
    """Compose only the direct enrolled true test around existing checked layers."""

    def __init__(
        self,
        *,
        enrollment_loader: Callable[
            [], PrivilegeEnrollment
        ] = load_production_enrollment,
        master_provider_factory: _MasterProviderFactory = _production_master_provider,
        route_client_factory: _RouteClientFactory = _production_route_client,
        exact_route_closer: ExactRouteCloser = _production_close_exact_route,
        remote_route_lifecycle_factory: _RemoteRouteLifecycleFactory = _production_remote_route_lifecycle,
        invocation_inspector_factory: _InvocationInspectorFactory = _production_invocation_inspector,
        turns_factory: _TurnsFactory = _production_turns,
        seat_factory: _SeatFactory = _production_seat,
        driver_factory: _RunDriverFactory = _production_driver,
        request_id_factory: Callable[[], bytes] = _request_id,
    ) -> None:
        self._enrollment_loader = enrollment_loader
        self._master_provider_factory = master_provider_factory
        self._route_client_factory = route_client_factory
        self._exact_route_closer = exact_route_closer
        self._remote_route_lifecycle_factory = remote_route_lifecycle_factory
        self._invocation_inspector_factory = invocation_inspector_factory
        self._turns_factory = turns_factory
        self._seat_factory = seat_factory
        self._driver_factory = driver_factory
        self._request_id_factory = request_id_factory

    def run(
        self,
        request: BasicRemoteTestRequest,
        *,
        report_request_id: Callable[[bytes], None],
    ) -> BasicRemoteTestResult:
        """Run one direct true invocation and always close both exact broker routes."""
        enrollment = self._enrollment_loader()
        if enrollment.local_machine == request.requester:
            raise BasicRemoteTestError(
                "the root-enrolled approval seat must differ from the remote requester"
            )
        route = enrollment.select_by_key_label(
            requester=request.requester,
            target=request.requester,
            seat=enrollment.local_machine,
            key_label=request.key_label,
        )
        provider = self._master_provider_factory(route)
        client = self._route_client_factory(provider)
        opened: OpenedPrivilegeRoutes | None = None
        remote_route: _RemoteRouteLifecycle | None = None
        primary_error: BaseException | None = None
        try:
            opened_value = client.request(_open_request(request))
            if not isinstance(opened_value, OpenedPrivilegeRoutes):
                raise BasicRemoteTestError(
                    "direct route open returned an invalid result"
                )
            opened = opened_value
            self._require_direct_open(route, opened)
            remote_route = self._remote_route_lifecycle_factory(route, opened.primary)
            remote_route.open()
            invocation = self._invocation_inspector_factory(
                route, opened.primary.ssh_lease
            ).inspect((b"/usr/bin/true",))
            request_id = self._request_id_factory()
            if len(request_id) != _REQUEST_ID_BYTES or not any(request_id):
                raise BasicRemoteTestError(
                    "direct test generated an invalid request identifier"
                )
            report_request_id(request_id)
            result = self._driver_factory(
                route,
                opened.primary.ssh_lease,
                self._seat_factory(self._turns_factory(route)),
            ).run(request_id=request_id, invocation=invocation)
            self._require_true_result(result, route=route, request_id=request_id)
            return BasicRemoteTestResult(request_id=request_id, result=result)
        except BaseException as error:
            primary_error = error
            raise
        finally:
            if remote_route is not None:
                try:
                    remote_route.close()
                except BaseException:
                    if primary_error is not None:
                        primary_error.add_note(
                            "direct test remote route close also failed after the primary result"
                        )
                    else:
                        print(
                            "privilege-test-remote: exact remote route close failed after "
                            "the signed target result; do not retry the command",
                            file=sys.stderr,
                        )
            if opened is not None:
                try:
                    self._exact_route_closer(opened.primary)
                except BaseException:
                    if primary_error is not None:
                        primary_error.add_note(
                            "direct test route close also failed after the primary result"
                        )
                    else:
                        print(
                            "privilege-test-remote: exact route close failed after "
                            "the signed target result; do not retry the command",
                            file=sys.stderr,
                        )

    @staticmethod
    def _require_direct_open(
        route: SelectedRoute, opened: OpenedPrivilegeRoutes
    ) -> None:
        plan = PrivateRoutePlan.from_selected_route(route)
        if (
            opened.onward
            or opened.primary.plan != plan
            or opened.primary.route_lease.route_id != route.route_id
            or opened.primary.ssh_lease.host != plan.host
        ):
            raise BasicRemoteTestError(
                "open did not retain exactly the direct enrolled route"
            )

    @staticmethod
    def _require_true_result(
        result: SignedTargetExecutionResult,
        *,
        route: SelectedRoute,
        request_id: bytes,
    ) -> None:
        outcome = result.state.outcome
        if (
            result.state.operation
            not in {
                TargetExchangeOperation.APPROVE,
                TargetExchangeOperation.ACTIVE_RESULT,
            }
            or outcome.kind is not TargetOutcomeKind.EXITED
            or outcome.code != 0
            or outcome.request_id != request_id
            or outcome.route_id != route.route_id
        ):
            raise BasicRemoteTestError(
                "direct remote true did not return the expected signed exit status"
            )


def main(argv: Sequence[str]) -> int:
    """Run the explicit direct test entrypoint without changing privilege-seat."""
    try:
        request = parse_basic_remote_test_request(argv)
        result = BasicRemoteTestRuntime().run(
            request,
            report_request_id=lambda value: print(
                f"privilege-test-remote request id: {value.hex()}", flush=True
            ),
        )
    except (OSError, ValueError) as error:
        print(f"privilege-test-remote: {error}", file=sys.stderr)
        return 2
    print(
        "privilege-test-remote: /usr/bin/true exited with status 0 "
        f"for request {result.request_id.hex()}"
    )
    return 0
