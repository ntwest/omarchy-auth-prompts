"""Resolve an inactive privilege route from root-owned enrollment.

This module deliberately stops before SSH, hardware authentication, or a root
broker request.  It establishes the exact route and selected key that a future
private transport must use, then refuses because that root endpoint does not
exist in the inactive bundle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_cli import ParsedRequest, TransportUnavailable
from privilege_enrollment import (
    EnrollmentError,
    MachineEnrollment,
    PrivilegeEnrollment,
    SelectedRoute,
)

if TYPE_CHECKING:
    from collections.abc import Callable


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
