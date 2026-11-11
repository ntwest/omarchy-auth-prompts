"""Read-only validation and action ordering for remote privilege lifecycle work.

The module deliberately has no filesystem mutation, process control, or service
integration.  A future root-only caller supplies both the trusted root path and
the live broker/authority confirmation.  Missing evidence is refusal.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from os import stat_result


_INSTALLED: Final = "etc/omarchy-privilege/installed"
_MODE: Final = "var/lib/omarchy-privilege/mode"
_MAX_CONTROL_BYTES: Final = 64


class LifecycleState(StrEnum):
    """The only lifecycle states admitted by a complete control record."""

    NEVER_INSTALLED = "never-installed"
    DISABLED = "disabled"
    ENABLED = "enabled"
    MAINTENANCE = "maintenance"
    REFUSE = "refuse"


class RoutingDecision(StrEnum):
    """Whether the ordinary local path may run for the observed lifecycle."""

    LOCAL = "local"
    REMOTE = "remote"
    REFUSE = "refuse"


class LifecycleOperation(StrEnum):
    """A future root lifecycle operation represented here without performing it."""

    MAINTENANCE = "maintenance"
    DISABLE = "disable"
    ROLLBACK = "rollback"
    REACTIVATE = "reactivate"
    RECOVER_TO_DISABLED = "recover-to-disabled"


class LifecycleAction(StrEnum):
    """Ordered, externally executed actions for a lifecycle operation."""

    PERSIST_MAINTENANCE_REFUSAL = "persist_maintenance_refusal"
    CLOSE_SCOPES = "close_scopes"
    SETTLE_AUTHENTICATION = "settle_authentication"
    SETTLE_OUTCOMES = "settle_outcomes"
    REMOVE_POLICY_BINDS = "remove_policy_binds"
    RESTART_STOCK_POLKIT = "restart_stock_polkit"
    WRITE_DISABLED_AFTER_CLOSURE = "write_disabled_after_closure"
    REMOVE_INSTALLED_MARKER_LAST = "remove_installed_marker_last"


class LifecyclePlanError(ValueError):
    """The requested lifecycle operation has no safe action plan."""


@dataclass(frozen=True, slots=True)
class RootPathProof:
    """An injected root path and the owner identity its control files must have.

    Production passes an absolute root-owned path with ``required_uid=0``.  Test
    fixtures may use a temporary directory and their own UID; callers must never
    derive this proof from untrusted lifecycle files.
    """

    root: Path
    required_uid: int


@dataclass(frozen=True, slots=True)
class LiveAuthorityConfirmation:
    """Result supplied by the authenticated native broker/authority boundary."""

    broker_active: bool
    authority_active: bool

    @property
    def admitted(self) -> bool:
        """Return whether both required live services confirmed the enabled state."""
        return self.broker_active and self.authority_active


@dataclass(frozen=True, slots=True)
class BrokerSettlement:
    """Terminal settlement evidence required before a policy transition."""

    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int

    @property
    def complete(self) -> bool:
        """Return whether every required broker record reached a terminal state."""
        return (
            self.admission_closed
            and self.scopes_closed
            and self.authentication_settled
            and self.outcomes_settled
            and self.active_committed_jobs >= 0
        )


@dataclass(frozen=True, slots=True)
class LifecycleStatus:
    """A read-only lifecycle decision with a bounded explanation."""

    state: LifecycleState
    routing: RoutingDecision
    reason: str


@dataclass(frozen=True, slots=True)
class LifecyclePlan:
    """A pure ordered list of actions a future root executor must carry out."""

    operation: LifecycleOperation
    actions: tuple[LifecycleAction, ...]


@dataclass(frozen=True, slots=True)
class _ControlRead:
    value: bytes | None
    parent_exists: bool


def _safe_directory(details: stat_result, required_uid: int) -> bool:
    return (
        stat.S_ISDIR(details.st_mode)
        and details.st_uid == required_uid
        and stat.S_IMODE(details.st_mode) & 0o022 == 0
    )


def _safe_regular(details: stat_result, required_uid: int) -> bool:
    return (
        stat.S_ISREG(details.st_mode)
        and details.st_uid == required_uid
        and details.st_size <= _MAX_CONTROL_BYTES
        and stat.S_IMODE(details.st_mode) & 0o022 == 0
    )


def _same_root(root: Path, proof: RootPathProof) -> bool:
    return root.is_absolute() and proof.root.is_absolute() and root == proof.root


def _open_directory(path: Path, required_uid: int) -> int:
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise LifecyclePlanError("lifecycle root path could not be opened") from error
    try:
        if not _safe_directory(os.fstat(descriptor), required_uid):
            raise LifecyclePlanError("lifecycle root path has unsafe ownership or mode")
    except OSError as error:
        raise LifecyclePlanError(
            "lifecycle root path could not be inspected"
        ) from error
    except LifecyclePlanError:
        os.close(descriptor)
        raise
    return descriptor


def _open_child_directory(parent: int, component: str, required_uid: int) -> int | None:
    try:
        descriptor = os.open(
            component,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent,
        )
    except FileNotFoundError:
        return None
    except OSError as error:
        raise LifecyclePlanError(
            "lifecycle control path could not be opened"
        ) from error
    try:
        if not _safe_directory(os.fstat(descriptor), required_uid):
            raise LifecyclePlanError(
                "lifecycle control path has unsafe ownership or mode"
            )
    except OSError as error:
        raise LifecyclePlanError(
            "lifecycle control path could not be inspected"
        ) from error
    except LifecyclePlanError:
        os.close(descriptor)
        raise
    return descriptor


def _read_regular(parent: int, name: str, required_uid: int) -> bytes | None:
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent
        )
    except FileNotFoundError:
        return None
    except OSError as error:
        raise LifecyclePlanError(
            "lifecycle control file could not be opened"
        ) from error
    try:
        details = os.fstat(descriptor)
        if not _safe_regular(details, required_uid):
            raise LifecyclePlanError("lifecycle control file is unsafe")
        contents = os.read(descriptor, _MAX_CONTROL_BYTES + 1)
        if len(contents) > _MAX_CONTROL_BYTES or os.read(descriptor, 1):
            raise LifecyclePlanError("lifecycle control file is too large")
        return contents
    except OSError as error:
        raise LifecyclePlanError("lifecycle control file could not be read") from error
    finally:
        os.close(descriptor)


def _read_control(root: Path, relative: str, proof: RootPathProof) -> _ControlRead:
    """Read one fixed control file with descriptor-relative, no-follow traversal."""
    descriptor = _open_directory(root, proof.required_uid)
    try:
        parts = Path(relative).parts
        for component in parts[:-1]:
            child = _open_child_directory(descriptor, component, proof.required_uid)
            if child is None:
                return _ControlRead(value=None, parent_exists=False)
            os.close(descriptor)
            descriptor = child
        return _ControlRead(
            value=_read_regular(descriptor, parts[-1], proof.required_uid),
            parent_exists=True,
        )
    finally:
        os.close(descriptor)


def _refuse(reason: str) -> LifecycleStatus:
    return LifecycleStatus(
        state=LifecycleState.REFUSE,
        routing=RoutingDecision.REFUSE,
        reason=reason,
    )


def inspect_lifecycle(*, root: Path, proof: RootPathProof) -> LifecycleStatus:
    """Inspect fixed controls; an enabled record grants no route by itself."""
    if not _same_root(root, proof):
        return _refuse("root path proof is absent or unsafe")
    try:
        installed = _read_control(root, _INSTALLED, proof)
        mode = _read_control(root, _MODE, proof)
    except LifecyclePlanError as error:
        return _refuse(str(error))
    if (
        installed.value is None
        and mode.value is None
        and not installed.parent_exists
        and not mode.parent_exists
    ):
        return LifecycleStatus(
            state=LifecycleState.NEVER_INSTALLED,
            routing=RoutingDecision.LOCAL,
            reason="no lifecycle control files exist",
        )
    if installed.value != b"installed\n" or mode.value is None:
        return _refuse("lifecycle installation marker and mode are incomplete")
    if mode.value == b"disabled\n":
        return LifecycleStatus(
            state=LifecycleState.DISABLED,
            routing=RoutingDecision.LOCAL,
            reason="remote privilege is explicitly disabled",
        )
    if mode.value == b"maintenance\n":
        return LifecycleStatus(
            state=LifecycleState.MAINTENANCE,
            routing=RoutingDecision.REFUSE,
            reason="remote privilege is in maintenance",
        )
    if mode.value != b"enabled\n":
        return _refuse("lifecycle mode is malformed")
    return LifecycleStatus(
        state=LifecycleState.ENABLED,
        routing=RoutingDecision.REFUSE,
        reason="enabled lifecycle requires live broker and authority confirmation",
    )


def check_lifecycle(
    *,
    root: Path,
    proof: RootPathProof,
    confirmation: LiveAuthorityConfirmation | None,
) -> LifecycleStatus:
    """Admit enabled routing only after live broker and authority confirmation."""
    candidate = inspect_lifecycle(root=root, proof=proof)
    if candidate.state is not LifecycleState.ENABLED:
        return candidate
    if confirmation is None or not confirmation.admitted:
        return _refuse("enabled lifecycle lacks live broker and authority confirmation")
    return LifecycleStatus(
        state=LifecycleState.ENABLED,
        routing=RoutingDecision.REMOTE,
        reason="enabled lifecycle has live broker and authority confirmation",
    )


def plan_lifecycle(*, operation: object, status: LifecycleStatus) -> LifecyclePlan:
    """Return a non-mutating, fail-closed sequence for a verified enabled lifecycle."""
    if not isinstance(operation, LifecycleOperation):
        raise LifecyclePlanError("lifecycle operation is unsupported")
    if operation is LifecycleOperation.REACTIVATE:
        if status.state is not LifecycleState.MAINTENANCE:
            raise LifecyclePlanError("reactivation requires maintenance")
        return LifecyclePlan(operation=operation, actions=())
    actions: tuple[LifecycleAction, ...] = (
        LifecycleAction.PERSIST_MAINTENANCE_REFUSAL,
        LifecycleAction.CLOSE_SCOPES,
        LifecycleAction.SETTLE_AUTHENTICATION,
        LifecycleAction.SETTLE_OUTCOMES,
        LifecycleAction.REMOVE_POLICY_BINDS,
        LifecycleAction.RESTART_STOCK_POLKIT,
    )
    if operation is LifecycleOperation.RECOVER_TO_DISABLED:
        if status.state not in {LifecycleState.MAINTENANCE, LifecycleState.ENABLED}:
            raise LifecyclePlanError("recovery requires maintenance or an enabled lifecycle")
        return LifecyclePlan(
            operation=operation,
            actions=(*actions, LifecycleAction.WRITE_DISABLED_AFTER_CLOSURE),
        )
    if (
        status.state is not LifecycleState.ENABLED
        or status.routing is not RoutingDecision.REMOTE
    ):
        raise LifecyclePlanError(
            "lifecycle operation requires an admitted enabled lifecycle"
        )
    if operation is LifecycleOperation.MAINTENANCE:
        return LifecyclePlan(operation=operation, actions=actions)
    actions += (LifecycleAction.WRITE_DISABLED_AFTER_CLOSURE,)
    if operation is LifecycleOperation.ROLLBACK:
        actions += (LifecycleAction.REMOVE_INSTALLED_MARKER_LAST,)
    return LifecyclePlan(operation=operation, actions=actions)
