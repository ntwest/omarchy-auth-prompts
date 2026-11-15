"""Compose enrolled CLI lifecycle and recovery without implicit route renewal."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Protocol, final

import settings
from privilege_cli import (
    ParsedRequest,
    PrivilegeCLIResponse,
    RouteOpenRolledBack,
    TransportUnavailable,
)
from privilege_client import (
    OpenedPrivilegeRoutes,
    ProductionPrivilegeClient,
    resolve_open_routes,
)
from privilege_connection import ManagedMasterProvider
from privilege_enrollment import (
    PrivilegeEnrollment,
    SelectedRoute,
    load_production_enrollment,
)
from privilege_entry_transport import decode_remote_entry_request, run_remote_entry
from privilege_inbox_management import InboxManagementClient
from privilege_interactive_runtime import enter
from privilege_local_channel import LocalBrokerChannel
from privilege_local_invocation import InstalledLocalInvocationInspector
from privilege_queued_runtime import QueuedRequesterRuntime
from privilege_remote_broker import existing_broker_exchange
from privilege_route_client import OpenRoute, RouteClient, RouteLease
from privilege_status_runtime import DetachedStatusRuntime

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_connection import ConnectionStatus
    from privilege_ssh import PrivilegeSshLease
    from privilege_transport import PrivateRoutePlan


class _ExistingMaster(Protocol):
    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease: ...

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None: ...

    def status(self) -> ConnectionStatus: ...


class _StatusRuntime(Protocol):
    def request(self, request: ParsedRequest) -> PrivilegeCLIResponse: ...


def _validated_request_id(value: object) -> bytes | None:
    if isinstance(value, bytes) and len(value) == 16 and any(value):
        return value
    return None


def _interrupted_local_run_response(request_id: bytes | None) -> PrivilegeCLIResponse:
    diagnostic = "command interrupted; outcome is unknown; do not resubmit"
    if request_id is not None:
        diagnostic = f"{diagnostic} (request ID {request_id.hex()})"
    return PrivilegeCLIResponse(130, diagnostic=diagnostic)


def _provider(selected: SelectedRoute) -> ManagedMasterProvider:
    askpass = settings.tool("seat-askpass")
    if askpass is None:
        raise TransportUnavailable("checked privilege SSH installation is unavailable")
    return ManagedMasterProvider(selected_route=selected, askpass=askpass)


@final
class ProductionPrivilegeRuntime:
    """Use root enrollment for every mutable operation and independent status recovery."""

    def __init__(
        self,
        *,
        enrollment_loader: Callable[
            [], PrivilegeEnrollment
        ] = load_production_enrollment,
        status_runtime: _StatusRuntime | None = None,
        master_provider_factory: Callable[[SelectedRoute], _ExistingMaster] = _provider,
    ) -> None:
        self._enrollment_loader = enrollment_loader
        self._master_provider_factory = master_provider_factory
        self._status = (
            DetachedStatusRuntime() if status_runtime is None else status_runtime
        )

    def request(self, request: ParsedRequest) -> PrivilegeCLIResponse:
        if request.operation == "status":
            return self._status.request(request)
        if request.allowed_targets:
            raise TransportUnavailable(
                "onward routes are not available in this runtime"
            )
        try:
            enrollment = self._enrollment_loader()
            # New runtime must never derive generation from a received challenge.
            if enrollment.policy_generation <= 0:
                raise TransportUnavailable("root policy generation is unavailable")
            if request.operation == "open":
                return self._open(request, enrollment)
            if request.operation == "list":
                return self._list()
            if request.operation == "close":
                return self._close(request, enrollment)
            if request.operation == "enter":
                return enter(request, enrollment)
            if request.operation == "run" and request.on == enrollment.local_machine:
                if request.target != enrollment.local_machine:
                    raise TransportUnavailable(
                        "onward command requests are unavailable"
                    )
                receipt_id: bytes | None = None

                def remember_receipt_id(value: bytes) -> None:
                    nonlocal receipt_id
                    validated = _validated_request_id(value)
                    if validated is not None:
                        receipt_id = validated

                try:
                    result = QueuedRequesterRuntime(
                        inspector=InstalledLocalInvocationInspector(
                            output_machine=enrollment.local_machine
                        ),
                        maximum_wait_seconds=float(request.approval_ttl_seconds or 120),
                    ).run(
                        tuple(argument.encode("utf-8") for argument in request.argv),
                        stdout_fd=1,
                        stderr_fd=2,
                        report_request_id=remember_receipt_id,
                    )
                except KeyboardInterrupt:
                    return _interrupted_local_run_response(receipt_id)
                diagnostic = result.diagnostic
                request_id = _validated_request_id(result.request_id) or receipt_id
                if diagnostic is not None and request_id is not None:
                    diagnostic = f"request {request_id.hex()}: {diagnostic}"
                return PrivilegeCLIResponse(
                    result.client_exit_status, diagnostic=diagnostic
                )
            if request.operation in {"run", "launch"}:
                return self._remote(request, enrollment)
            raise TransportUnavailable("requested command entry is unavailable")
        except TransportUnavailable:
            raise
        except (OSError, ValueError) as error:
            raise TransportUnavailable(str(error)) from error

    def remote_entry(self, packet: bytes) -> PrivilegeCLIResponse:
        """Decode public selectors, recheck root enrollment, then enter a fresh scope."""
        try:
            decoded = decode_remote_entry_request(packet)
            enrollment = self._enrollment_loader()
            request = decoded.request
            if (
                enrollment.policy_generation <= 0
                or request.on != enrollment.local_machine
                or request.target != enrollment.local_machine
            ):
                raise TransportUnavailable(
                    "remote entry does not name the local requester"
                )
            selected = enrollment.select_by_key_label(
                requester=enrollment.local_machine,
                target=enrollment.local_machine,
                seat=decoded.seat_machine,
                key_label=decoded.key_label,
            )
            if (
                selected.route_id != decoded.route_id
                or selected.key.fingerprint != decoded.selected_key_fingerprint
            ):
                raise TransportUnavailable(
                    "remote entry changed its enrolled route or key"
                )
            command = request.argv
            if request.operation == "run":
                command = (
                    "/home/ntw/.local/bin/privilege-seat",
                    "run",
                    "--on",
                    enrollment.local_machine,
                    "--approval-ttl",
                    f"{request.approval_ttl_seconds}s",
                    "--",
                    *command,
                )
            entry_request = replace(
                request,
                operation="enter",
                on=None,
                target=None,
                approval_ttl_seconds=None,
                approval_seat=decoded.seat_machine,
                argv=command,
            )
            return enter(entry_request, enrollment)
        except TransportUnavailable:
            raise
        except (OSError, ValueError) as error:
            raise TransportUnavailable(str(error)) from error

    def _remote(
        self, request: ParsedRequest, enrollment: PrivilegeEnrollment
    ) -> PrivilegeCLIResponse:
        if request.on is None or request.target != request.on:
            raise TransportUnavailable("onward command requests are unavailable")
        matches: list[SelectedRoute] = []
        for lease in self._routes().list_routes():
            try:
                selected = enrollment.select(
                    requester=request.on,
                    target=request.on,
                    seat=enrollment.local_machine,
                    key_fingerprint=lease.selected_key.decode("ascii"),
                )
            except ValueError, UnicodeError:
                continue
            if selected.route_id == lease.route_id and lease.remaining_lifetime_ns > 0:
                matches.append(selected)
        if len(matches) != 1:
            raise TransportUnavailable("command requires one existing enrolled route")
        selected = matches[0]
        status = self._master_provider_factory(selected).status()
        if status.state != "connected" or status.lease is None:
            raise TransportUnavailable(
                "command requires its existing private SSH connection"
            )
        InboxManagementClient().open(
            selected.route_id, selected.key.fingerprint.encode("ascii")
        )
        return run_remote_entry(request, selected, status.lease)

    @staticmethod
    def _routes() -> RouteClient:
        return RouteClient(transport=LocalBrokerChannel())

    def _open(
        self, request: ParsedRequest, enrollment: PrivilegeEnrollment
    ) -> PrivilegeCLIResponse:
        selected = resolve_open_routes(request, enrollment=enrollment).primary
        operations = self._routes()
        if any(item.route_id == selected.route_id for item in operations.list_routes()):
            raise TransportUnavailable("route already exists; close it before opening")
        client = ProductionPrivilegeClient(
            enrollment_loader=lambda: enrollment,
            master_provider=self._master_provider_factory(selected),
        )
        opened = client.request(request)
        if not isinstance(opened, OpenedPrivilegeRoutes) or opened.onward:
            raise TransportUnavailable("local broker returned an unbound open result")
        lease = opened.primary.route_lease
        remote = RouteClient(
            transport=existing_broker_exchange(selected, opened.primary.ssh_lease)
        )
        remote_opened = False
        inbox_attempted = False
        try:
            if any(item.route_id == selected.route_id for item in remote.list_routes()):
                raise TransportUnavailable("remote route already exists; open refused")
            # Absence was checked before this one-shot open. A lost reply may still open it.
            remote_opened = True
            counterpart = remote.open(
                OpenRoute(
                    lease.route_id,
                    lease.remaining_lifetime_ns,
                    lease.selected_key,
                    only_selected_key=request.only_selected_key,
                )
            )
            if (
                counterpart.route_id != lease.route_id
                or counterpart.selected_key != lease.selected_key
                or not 0
                < counterpart.remaining_lifetime_ns
                <= lease.remaining_lifetime_ns
            ):
                raise TransportUnavailable("remote broker returned an unbound lease")
            inbox_attempted = True
            InboxManagementClient().open(lease.route_id, lease.selected_key)
        except (OSError, ValueError) as error:
            # Only close routes proved absent before this attempt. Never replay open.
            cleanup_failed = False
            for close in (
                (
                    lambda: InboxManagementClient().close(
                        lease.route_id, lease.selected_key
                    )
                )
                if inbox_attempted
                else None,
                (lambda: remote.close(lease.route_id)) if remote_opened else None,
                lambda: operations.close(lease.route_id),
            ):
                if close is not None:
                    try:
                        close()
                    except (OSError, ValueError) as cleanup_error:
                        cleanup_failed = True
                        error.add_note(f"route cleanup is uncertain: {cleanup_error}")
            if cleanup_failed:
                raise TransportUnavailable(
                    f"{error}; route cleanup is uncertain; inspect before opening again"
                ) from error
            raise RouteOpenRolledBack(str(error)) from error
        return PrivilegeCLIResponse(
            0, message=f"route {lease.route_id.hex()} inbox ready"
        )

    def _list(self) -> PrivilegeCLIResponse:
        leases = self._routes().list_routes()
        inbox = InboxManagementClient()
        lines: list[str] = []
        for lease in leases:
            state = inbox.status(lease.route_id, lease.selected_key)
            lines.append(
                f"{lease.route_id.hex()} {lease.selected_key.decode('ascii')} "
                f"{lease.remaining_lifetime_ns // 1_000_000_000}s inbox {state.name}"
            )
        return PrivilegeCLIResponse(0, message="\n".join(lines) if lines else None)

    def _close(
        self, request: ParsedRequest, enrollment: PrivilegeEnrollment
    ) -> PrivilegeCLIResponse:
        if request.on is None:
            raise TransportUnavailable("close requires an enrolled requester")
        matches: list[tuple[SelectedRoute, RouteLease]] = []
        operations = self._routes()
        for lease in operations.list_routes():
            try:
                selected = enrollment.select(
                    requester=request.on,
                    target=request.on,
                    seat=enrollment.local_machine,
                    key_fingerprint=lease.selected_key.decode("ascii"),
                )
            except ValueError, UnicodeError:
                continue
            if selected.route_id == lease.route_id:
                matches.append((selected, lease))
        if len(matches) != 1:
            raise TransportUnavailable("close does not resolve to one current route")
        selected, lease = matches[0]
        state = self._master_provider_factory(selected).status()
        if state.state != "connected" or state.lease is None:
            raise TransportUnavailable(
                "existing remote transport is unavailable for close"
            )
        remote = RouteClient(transport=existing_broker_exchange(selected, state.lease))
        InboxManagementClient().close(lease.route_id, lease.selected_key)
        remote.close(lease.route_id)
        operations.close(lease.route_id)
        return PrivilegeCLIResponse(0, message=f"route {lease.route_id.hex()} closed")
