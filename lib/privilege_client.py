"""Resolve root-owned privilege routes and compose only explicit route lifecycle calls.

``InactivePrivilegeClient`` remains the default fail-closed client.  The
production-capable composition accepts a separately announced, verified private
SSH master and an authenticated local root broker, then supports route open,
list, and close only.  It does not start SSH, use a key, or enable execution.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_cli import ParsedRequest, PreRouteOpenRefusal, TransportUnavailable
from privilege_enrollment import (
    EnrollmentError,
    MachineEnrollment,
    PrivilegeEnrollment,
    SelectedRoute,
)
from privilege_local_channel import LocalBrokerChannel
from privilege_route_client import (
    BrokerRouteRefusal,
    OpenRoute,
    RouteClient,
    RouteLease,
)
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_route_client import PacketExchange
    from privilege_ssh import PrivilegeSshLease


class PrivilegeClientError(ValueError):
    """A parsed client request cannot name one immutable enrolled route."""


class OpenRouteEnrollment(Protocol):
    """The minimal root-enrollment view needed to resolve one open request."""

    @property
    def local_machine(self) -> str:
        """Return the root-enrolled approval seat."""
        ...

    def select_by_key_label(
        self, *, requester: str, target: str, seat: str, key_label: str
    ) -> SelectedRoute:
        """Return one selected route after root-owned enrollment validation."""
        ...


class PrivateMasterProvider(Protocol):
    """Establish or require one separately announced, bound private master."""

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        """Return one finite no-agent master bound to this exact enrolled plan."""
        ...

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        """Prove the master is live, no-agent, and remains valid for this route lifetime."""
        ...


class _RouteOperations(Protocol):
    def open(self, request: OpenRoute) -> RouteLease:
        """Open exactly one broker route."""
        ...

    def list_routes(self) -> tuple[RouteLease, ...]:
        """List this authenticated caller's current broker routes."""
        ...

    def close(self, route_id: bytes) -> RouteLease:
        """Close exactly one broker route identifier."""
        ...


class _RouteClientFactory(Protocol):
    def __call__(self, channel: PacketExchange) -> _RouteOperations:
        """Bind one checked local root-broker channel to route operations."""
        ...


class _LocalBrokerFactory(Protocol):
    def __call__(self) -> PacketExchange:
        """Open one checked local root-broker packet channel."""
        ...


@dataclass(frozen=True, slots=True)
class ResolvedOpenRoutes:
    """The exact primary and onward routes accepted for one ``open`` request."""

    primary: SelectedRoute
    onward: tuple[SelectedRoute, ...]

    @property
    def requester(self) -> MachineEnrollment:
        """Return the primary route, whose requester is common to every route."""
        return self.primary.requester

    @property
    def seat(self) -> MachineEnrollment:
        """Return the primary route, whose seat is common to every route."""
        return self.primary.seat


@dataclass(frozen=True, slots=True)
class ResolvedPrivateRoutes:
    """Inert private-SSH plans for the exact routes selected by one open request."""

    primary: PrivateRoutePlan
    onward: tuple[PrivateRoutePlan, ...]


@dataclass(frozen=True, slots=True)
class OpenedPrivilegeRoute:
    """One broker route lease paired with its exact private connection binding."""

    route_lease: RouteLease
    plan: PrivateRoutePlan
    ssh_lease: PrivilegeSshLease


@dataclass(frozen=True, slots=True)
class OpenedPrivilegeRoutes:
    """The root broker's verified finite leases for one exact open request."""

    primary: OpenedPrivilegeRoute
    onward: tuple[OpenedPrivilegeRoute, ...]


def _require_open_fields(request: ParsedRequest) -> tuple[str, str, tuple[str, ...]]:
    if (
        request.operation != "open"
        or request.on is None
        or request.selected_key is None
        or request.target is not None
        or request.argv
        or request.request_id is not None
        or request.approval_ttl_seconds is not None
        or request.route_ttl_seconds is None
        or request.route_ttl_seconds <= 0
    ):
        raise PrivilegeClientError(
            "open request does not have a complete immutable route shape"
        )
    if request.on in request.allowed_targets or len(
        set(request.allowed_targets)
    ) != len(request.allowed_targets):
        raise PrivilegeClientError("open request has an ambiguous onward target")
    return request.on, request.selected_key, request.allowed_targets


def _select(
    *,
    enrollment: OpenRouteEnrollment,
    requester: str,
    target: str,
    selected_key: str,
) -> SelectedRoute:
    try:
        selected = enrollment.select_by_key_label(
            requester=requester,
            target=target,
            seat=enrollment.local_machine,
            key_label=selected_key,
        )
    except EnrollmentError as error:
        raise PrivilegeClientError(
            "requested privilege route or selected key is not enrolled"
        ) from error
    if (
        selected.requester.machine_id != requester
        or selected.target.machine_id != target
        or selected.seat.machine_id != enrollment.local_machine
        or selected.key.label != selected_key
    ):
        raise PrivilegeClientError(
            "selected privilege route does not match its enrolled topology"
        )
    return selected


def resolve_open_routes(
    request: ParsedRequest, *, enrollment: OpenRouteEnrollment
) -> ResolvedOpenRoutes:
    """Resolve every requested route before a future transport can be constructed."""
    requester, selected_key, onward_targets = _require_open_fields(request)
    primary = _select(
        enrollment=enrollment,
        requester=requester,
        target=requester,
        selected_key=selected_key,
    )
    onward = tuple(
        _select(
            enrollment=enrollment,
            requester=requester,
            target=target,
            selected_key=selected_key,
        )
        for target in onward_targets
    )
    route_ids = {primary.route_id, *(route.route_id for route in onward)}
    if len(route_ids) != 1 + len(onward):
        raise PrivilegeClientError(
            "enrollment maps requested routes to a duplicate route identity"
        )
    return ResolvedOpenRoutes(primary=primary, onward=onward)


def resolve_private_routes(
    request: ParsedRequest, *, enrollment: OpenRouteEnrollment
) -> ResolvedPrivateRoutes:
    """Bind every selected route to its host and target-broker pins before SSH exists."""
    resolved = resolve_open_routes(request, enrollment=enrollment)
    return ResolvedPrivateRoutes(
        primary=PrivateRoutePlan.from_selected_route(resolved.primary),
        onward=tuple(
            PrivateRoutePlan.from_selected_route(route) for route in resolved.onward
        ),
    )


@final
class InactivePrivilegeClient:
    """Fail closed after route selection until the installed root broker exists."""

    def __init__(self, enrollment_loader: Callable[[], PrivilegeEnrollment]) -> None:
        self._enrollment_loader = enrollment_loader

    def request(self, message: ParsedRequest) -> object:
        """Validate an ``open`` topology, then refuse before any privileged operation."""
        if message.operation == "open":
            try:
                resolve_open_routes(message, enrollment=self._enrollment_loader())
            except EnrollmentError as error:
                raise PrivilegeClientError(
                    "root-owned privilege enrollment is unavailable"
                ) from error
        raise TransportUnavailable(
            "root privilege broker is unavailable; request refused before SSH or approval"
        )


def _route_client(channel: PacketExchange) -> RouteClient:
    return RouteClient(transport=channel)


def _require_bound_master(lease: PrivilegeSshLease, plan: PrivateRoutePlan) -> None:
    if (
        lease.host != plan.host
        or lease.owner is None
        or lease.control_device is None
        or lease.control_inode is None
        or not math.isfinite(lease.deadline_monotonic)
        or lease.deadline_monotonic <= 0.0
    ):
        raise TransportUnavailable(
            "the dedicated SSH master is not bound to its enrolled route"
        )


def _compensate_open(
    operations: _RouteOperations, opened: list[OpenedPrivilegeRoute]
) -> bool:
    """Close every known opened route, retaining the original error's no-retry meaning."""
    complete = True
    for opened_route in reversed(opened):
        expected = opened_route.route_lease
        try:
            closed = operations.close(expected.route_id)
        except (OSError, ValueError):
            complete = False
            continue
        if (
            closed.route_id != expected.route_id
            or closed.remaining_lifetime_ns != 0
            or closed.selected_key != expected.selected_key
        ):
            complete = False
    return complete


def _open_lease_matches(
    lease: RouteLease, *, route: SelectedRoute, requested_lifetime_ns: int
) -> bool:
    return (
        lease.route_id == route.route_id
        and lease.selected_key == route.key.fingerprint.encode("ascii")
        and 0 < lease.remaining_lifetime_ns <= requested_lifetime_ns
    )


def _require_list_shape(request: ParsedRequest) -> None:
    if (
        request.operation != "list"
        or request.on is not None
        or request.target is not None
        or request.allowed_targets
        or request.selected_key is not None
        or request.route_ttl_seconds is not None
        or request.approval_ttl_seconds is not None
        or request.argv
        or request.request_id is not None
        or request.attach_existing
        or request.replace_route
    ):
        raise TransportUnavailable("list request is not a fixed broker route operation")


def _require_close_shape(request: ParsedRequest) -> str:
    if (
        request.operation != "close"
        or request.on is None
        or request.target is not None
        or request.allowed_targets
        or request.selected_key is not None
        or request.route_ttl_seconds is not None
        or request.approval_ttl_seconds is not None
        or request.argv
        or request.request_id is not None
        or request.attach_existing
        or request.replace_route
    ):
        raise TransportUnavailable(
            "close request is not a fixed broker route operation"
        )
    return request.on


@final
class ProductionPrivilegeClient:
    """Use explicit master leases and the authenticated root broker for route lifecycle only."""

    def __init__(
        self,
        *,
        enrollment_loader: Callable[[], PrivilegeEnrollment],
        master_provider: PrivateMasterProvider,
        local_broker_factory: _LocalBrokerFactory = LocalBrokerChannel,
        route_client_factory: _RouteClientFactory = _route_client,
    ) -> None:
        self._enrollment_loader = enrollment_loader
        self._master_provider = master_provider
        self._local_broker_factory = local_broker_factory
        self._route_client_factory = route_client_factory

    def request(self, message: ParsedRequest) -> object:
        """Perform one supported route lifecycle operation without fallback transport."""
        if message.operation == "open":
            return self._open(message)
        if message.operation == "list":
            return self._list(message)
        if message.operation == "close":
            return self._close(message)
        raise TransportUnavailable(
            "requested privilege operation is not available through the route broker"
        )

    def _operations(self) -> _RouteOperations:
        try:
            return self._route_client_factory(self._local_broker_factory())
        except (OSError, ValueError) as error:
            raise TransportUnavailable(
                "authenticated root privilege broker is unavailable"
            ) from error

    def _open(self, request: ParsedRequest) -> OpenedPrivilegeRoutes:
        if request.replace_route:
            raise TransportUnavailable(
                "route replacement is not available through the route broker"
            )
        try:
            enrollment = self._enrollment_loader()
            resolved = resolve_open_routes(request, enrollment=enrollment)
        except EnrollmentError as error:
            raise TransportUnavailable(
                "root privilege enrollment is unavailable"
            ) from error
        lifetime_seconds = request.route_ttl_seconds
        if lifetime_seconds is None:
            raise TransportUnavailable("open request has no finite route lifetime")
        selected = (resolved.primary, *resolved.onward)
        plans = tuple(PrivateRoutePlan.from_selected_route(route) for route in selected)
        operations = self._operations()
        try:
            operations.list_routes()
        except (OSError, ValueError) as error:
            raise TransportUnavailable(
                "authenticated root privilege broker is unavailable"
            ) from error
        private_leases: list[PrivilegeSshLease] = []
        for plan in plans:
            try:
                lease = self._master_provider.ensure(
                    plan=plan, lifetime_seconds=lifetime_seconds
                )
                self._master_provider.verify(
                    plan=plan,
                    lease=lease,
                    minimum_lifetime_seconds=lifetime_seconds,
                )
            except (OSError, ValueError) as error:
                raise PreRouteOpenRefusal(
                    "the dedicated SSH master could not be established"
                ) from error
            _require_bound_master(lease, plan)
            private_leases.append(lease)
        requested_lifetime_ns = lifetime_seconds * 1_000_000_000
        opened: list[OpenedPrivilegeRoute] = []
        for route, plan, ssh_lease in zip(selected, plans, private_leases, strict=True):
            try:
                lease = operations.open(
                    OpenRoute(
                        route_id=route.route_id,
                        requested_lifetime_ns=requested_lifetime_ns,
                        selected_key=route.key.fingerprint.encode("ascii"),
                        only_selected_key=request.only_selected_key,
                    )
                )
            except BrokerRouteRefusal as error:
                if not _compensate_open(operations, opened):
                    raise TransportUnavailable(
                        "route open was refused and compensating close is uncertain"
                    ) from error
                raise TransportUnavailable(
                    "root broker explicitly refused to open the route"
                ) from error
            except (OSError, ValueError) as error:
                if not _compensate_open(operations, opened):
                    raise TransportUnavailable(
                        "route open has unknown route state and compensating close is uncertain"
                    ) from error
                raise TransportUnavailable(
                    "route open has unknown route state"
                ) from error
            if not _open_lease_matches(
                lease, route=route, requested_lifetime_ns=requested_lifetime_ns
            ):
                attempted = OpenedPrivilegeRoute(
                    route_lease=RouteLease(
                        route_id=route.route_id,
                        remaining_lifetime_ns=requested_lifetime_ns,
                        selected_key=route.key.fingerprint.encode("ascii"),
                    ),
                    plan=plan,
                    ssh_lease=ssh_lease,
                )
                if not _compensate_open(operations, [*opened, attempted]):
                    raise TransportUnavailable(
                        "route open has unknown route state and compensating close is uncertain"
                    )
                raise TransportUnavailable("route open has unknown route state")
            opened.append(
                OpenedPrivilegeRoute(
                    route_lease=lease,
                    plan=plan,
                    ssh_lease=ssh_lease,
                )
            )
        return OpenedPrivilegeRoutes(primary=opened[0], onward=tuple(opened[1:]))

    def _list(self, request: ParsedRequest) -> tuple[RouteLease, ...]:
        _require_list_shape(request)
        try:
            return self._operations().list_routes()
        except (OSError, ValueError) as error:
            raise TransportUnavailable(
                "root broker route list is unavailable"
            ) from error

    def _close(self, request: ParsedRequest) -> RouteLease:
        requester = _require_close_shape(request)
        try:
            enrollment = self._enrollment_loader()
            operations = self._operations()
            leases = operations.list_routes()
        except (EnrollmentError, OSError, ValueError) as error:
            raise TransportUnavailable(
                "root broker route list is unavailable"
            ) from error
        matches: list[RouteLease] = []
        for lease in leases:
            try:
                selected = enrollment.select(
                    requester=requester,
                    target=requester,
                    seat=enrollment.local_machine,
                    key_fingerprint=lease.selected_key.decode("ascii"),
                )
            except (EnrollmentError, UnicodeDecodeError):
                continue
            if (
                selected.route_id == lease.route_id
                and selected.key.fingerprint.encode("ascii") == lease.selected_key
            ):
                matches.append(lease)
        if len(matches) != 1:
            raise TransportUnavailable(
                "close request does not resolve to one enrolled route lease"
            )
        selected_lease = matches[0]
        try:
            closed = operations.close(selected_lease.route_id)
        except (OSError, ValueError) as error:
            raise TransportUnavailable(
                "root broker refused to close the route"
            ) from error
        if (
            closed.route_id != selected_lease.route_id
            or closed.remaining_lifetime_ns != 0
            or closed.selected_key != selected_lease.selected_key
        ):
            raise TransportUnavailable("root broker closed a different route lease")
        return closed
