"""Enter an existing local route and dispatch its inbox outside the terminal relay."""

from __future__ import annotations

import os
import pwd
import socket
import time
from threading import Event, Thread
from typing import TYPE_CHECKING, final

from privilege_cli import PrivilegeCLIResponse, TransportUnavailable
from privilege_direct_queued_controller import (
    DirectQueuedControllerClient,
    DirectQueuedControllerEmptyQueue,
    DirectQueuedControllerRoute,
)
from privilege_inbox_dispatch import (
    InboxApprovalDispatchFactory,
    InboxApprovalDispatchUnknownOutcome,
)
from privilege_inbox_frontend import (
    InboxInteractiveTerminalProxy,
    InteractivePrivilegeEntry,
)
from privilege_local_channel import (
    BrokerSocketEndpoint,
    LocalBrokerChannel,
    open_verified_broker_socket,
)
from privilege_route_client import RouteClient
from privilege_safe_diagnostic import QueuedDiagnostic
from privilege_scope_client import InteractiveScopeClient
from privilege_scope_launch import (
    InteractiveExitKind,
    InteractiveLaunchRequest,
    InteractiveTopology,
)
from privilege_target_client import TargetExchangeClient, TargetExchangeRoute
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_cli import ParsedRequest
    from privilege_enrollment import PrivilegeEnrollment, SelectedRoute
    from privilege_route_client import RouteLease
    from privilege_scope_client import InteractiveScopeSession
    from privilege_terminal_proxy import InteractiveProxyResult


@final
class ExistingInteractiveRouteValidator:
    """Recheck only a root broker lease; never open or renew a route."""

    def __init__(self, client: RouteClient, enrollment: PrivilegeEnrollment) -> None:
        self._client = client
        self._enrollment = enrollment

    def validate(
        self,
        *,
        selected_route: SelectedRoute,
        lease: RouteLease,
        policy_generation: int,
    ) -> None:
        if policy_generation != self._enrollment.policy_generation:
            raise TransportUnavailable("interactive policy generation changed")
        matches = [
            item
            for item in self._client.list_routes()
            if item.route_id == lease.route_id
        ]
        if (
            len(matches) != 1
            or matches[0].selected_key != lease.selected_key
            or lease.route_id != selected_route.route_id
            or not 0 < matches[0].remaining_lifetime_ns <= lease.remaining_lifetime_ns
        ):
            raise TransportUnavailable("interactive route lease changed")


@final
class InteractiveInboxDispatchLoop:
    """Own the notification socket and use bounded, fresh operation connections."""

    def __init__(
        self,
        selected: SelectedRoute,
        deadline_monotonic: float,
        *,
        policy_generation: int,
    ) -> None:
        self._selected = selected
        self._policy_generation = policy_generation
        self._deadline = deadline_monotonic
        self._stop = Event()
        self._thread: Thread | None = None
        self._notification: socket.socket | None = None
        self._diagnostic: QueuedDiagnostic | None = None

    def start(self, session: InteractiveScopeSession) -> None:
        """Start only after PILR and PICV have established the native registration."""
        registration = session.inbox_registration
        if (
            self._thread is not None
            or registration.route_id != self._selected.route_id
            or registration.selected_key
            != self._selected.key.fingerprint.encode("ascii")
            or registration.common_generation != self._policy_generation
        ):
            raise TransportUnavailable("interactive inbox registration changed")
        self._deadline = min(
            self._deadline,
            time.monotonic() + session.prepared.remaining_lifetime_ns / 1_000_000_000,
        )

        def dispatch() -> None:
            try:
                while not self._stop.is_set() and time.monotonic() < self._deadline:
                    target = TargetExchangeClient(
                        route=TargetExchangeRoute(
                            route_id=self._selected.route_id,
                            target_identity=self._selected.target.machine_id.encode(
                                "ascii"
                            ),
                            requester_identity=self._selected.requester.machine_id.encode(
                                "ascii"
                            ),
                            target_broker_pin=self._selected.target.broker_public_key,
                        ),
                        channel=LocalBrokerChannel(),
                        verifier=NativeTargetExchangeSignatureVerifier(),
                    )
                    controller = DirectQueuedControllerClient(
                        route=DirectQueuedControllerRoute(
                            route_id=self._selected.route_id,
                            requester_broker_pin=self._selected.requester.broker_public_key,
                            target_broker_pin=self._selected.target.broker_public_key,
                            target=target,
                        )
                    )
                    try:
                        InboxApprovalDispatchFactory(
                            controller=controller,
                            target=target,
                            endpoint_factory=self._open_notification,
                            deadline_monotonic=self._deadline,
                        ).run_next(registration)
                    except DirectQueuedControllerEmptyQueue:
                        self._stop.wait(0.025)
            except InboxApprovalDispatchUnknownOutcome as error:
                if not self._stop.is_set():
                    self._diagnostic = error.diagnostic
            except Exception:
                if not self._stop.is_set():
                    self._diagnostic = QueuedDiagnostic("notification")

        self._thread = Thread(target=dispatch, name="privilege-inbox-dispatch")
        self._thread.start()

    def _open_notification(self) -> socket.socket:
        """Open only when preparation has finished, before the first notification packet."""
        if self._stop.is_set():
            raise TransportUnavailable("interactive inbox dispatch is closing")
        if self._notification is not None:
            self._notification.close()
        endpoint = open_verified_broker_socket(BrokerSocketEndpoint.production())
        self._notification = endpoint
        if self._stop.is_set():
            endpoint.close()
            raise TransportUnavailable("interactive inbox dispatch is closing")
        return endpoint

    def close(self) -> None:
        """Interrupt notification reads and join the bounded operation worker."""
        self._stop.set()
        for endpoint in (self._notification,):
            if endpoint is not None:
                try:
                    endpoint.shutdown(socket.SHUT_RDWR)
                except OSError:
                    # An already disconnected socket has no pending I/O to interrupt.
                    endpoint.close()
        if self._thread is not None:
            self._thread.join()
        for endpoint in (self._notification,):
            if endpoint is not None:
                endpoint.close()
        self._notification = None

    @property
    def failed(self) -> bool:
        """Report a non-retriable dispatch failure after the thread has joined."""
        return self._diagnostic is not None

    @property
    def diagnostic(self) -> QueuedDiagnostic | None:
        """Return only bounded dispatch context, never the caught exception."""
        return self._diagnostic


def interactive_launch_request(
    request: ParsedRequest,
    selected: SelectedRoute,
    *,
    topology: InteractiveTopology | None = None,
) -> InteractiveLaunchRequest:
    """Derive only non-root-fixed request fields from UID1000's passwd entry."""
    account = pwd.getpwuid(1000)
    return InteractiveLaunchRequest(
        route_id=selected.route_id,
        topology=(
            InteractiveTopology.PTY if os.isatty(0) else InteractiveTopology.PIPES
        )
        if topology is None
        else topology,
        argv=tuple(os.fsencode(argument) for argument in request.argv),
        cwd=os.fsencode(account.pw_dir),
        environment=tuple(os.fsencode(entry) for entry in ("LANG=C.UTF-8",)),
    )


def enter(
    request: ParsedRequest,
    enrollment: PrivilegeEnrollment,
    *,
    stdin_fd: int = 0,
    stdout_fd: int = 1,
    stderr_fd: int = 2,
    topology: InteractiveTopology | None = None,
    result_observer: Callable[[InteractiveProxyResult], None] | None = None,
) -> PrivilegeCLIResponse:
    """Enter exactly one existing local requester route using explicit seat and key."""
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or request.operation != "enter"
        or request.approval_seat is None
        or request.selected_key is None
        or request.allowed_targets
        or request.on is not None
        or request.target is not None
    ):
        raise TransportUnavailable(
            "enter requires the local enrolled account, seat and key"
        )

    selected = enrollment.select_by_key_label(
        requester=enrollment.local_machine,
        target=enrollment.local_machine,
        seat=request.approval_seat,
        key_label=request.selected_key,
    )
    client = RouteClient(transport=LocalBrokerChannel())
    matches = [
        lease for lease in client.list_routes() if lease.route_id == selected.route_id
    ]
    if (
        len(matches) != 1
        or matches[0].selected_key != selected.key.fingerprint.encode("ascii")
        or matches[0].remaining_lifetime_ns <= 0
    ):
        raise TransportUnavailable(
            "enter requires one current route for the selected key"
        )
    lease = matches[0]
    loop = InteractiveInboxDispatchLoop(
        selected,
        time.monotonic() + lease.remaining_lifetime_ns / 1_000_000_000,
        policy_generation=enrollment.policy_generation,
    )
    entry = InteractivePrivilegeEntry(
        route_validator=ExistingInteractiveRouteValidator(client, enrollment),
        terminal_proxy=InboxInteractiveTerminalProxy(
            InteractiveScopeClient(), after_inbox_release=loop.start
        ),
    )
    try:
        result = entry.enter(
            enrollment=enrollment,
            selected_route=selected,
            route_lease=lease,
            request=interactive_launch_request(request, selected, topology=topology),
            stdin_fd=stdin_fd,
            stdout_fd=stdout_fd,
            stderr_fd=stderr_fd,
        )
    finally:
        loop.close()
    if result_observer is not None:
        result_observer(result)
    return interactive_response(
        result,
        dispatch_failed=loop.failed,
        dispatch_diagnostic=loop.diagnostic,
    )


def interactive_response(
    result: InteractiveProxyResult,
    *,
    dispatch_failed: bool,
    dispatch_diagnostic: QueuedDiagnostic | None = None,
) -> PrivilegeCLIResponse:
    """Preserve the native terminal status when inbox approval becomes uncertain."""
    if not dispatch_failed:
        return PrivilegeCLIResponse(
            result.client_exit_status, diagnostic=result.diagnostic
        )
    known_terminal = result.terminal is not None and result.terminal.kind in (
        InteractiveExitKind.EXITED,
        InteractiveExitKind.SIGNALED,
    )
    diagnostic = (
        QueuedDiagnostic("notification")
        if dispatch_diagnostic is None
        else dispatch_diagnostic
    ).describe()
    if result.diagnostic is not None:
        diagnostic = f"{result.diagnostic}; {diagnostic}"
    return PrivilegeCLIResponse(
        result.client_exit_status if known_terminal else 74, diagnostic=diagnostic
    )
