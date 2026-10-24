"""Read-only validation and action ordering for remote privilege lifecycle work.

The module deliberately has no filesystem mutation, process control, or service
integration.  A future root-only caller supplies both the trusted root path and
the live broker/authority confirmation.  Missing evidence is refusal.
"""

from __future__ import annotations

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


class LifecycleAction(StrEnum):
    """Ordered, externally executed actions for a lifecycle operation."""

    PERSIST_MAINTENANCE_REFUSAL = "persist_maintenance_refusal"
    CLOSE_SCOPES = "close_scopes"
    SETTLE_AUTHENTICATION = "settle_authentication"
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


def _stat(path: Path) -> stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return None

def _safe_directory(path: Path, required_uid: int) -> bool:
    details = _stat(path)
    return (
        details is not None
        and stat.S_ISDIR(details.st_mode)
        and details.st_uid == required_uid
        and stat.S_IMODE(details.st_mode) & 0o022 == 0
    )


def _safe_regular(path: Path, required_uid: int) -> bool:
    details = _stat(path)
    return (
        details is not None
        and stat.S_ISREG(details.st_mode)
        and details.st_uid == required_uid
        and details.st_size <= _MAX_CONTROL_BYTES
        and stat.S_IMODE(details.st_mode) & 0o022 == 0
    )


def _same_root(root: Path, proof: RootPathProof) -> bool:
    return root.is_absolute() and proof.root.is_absolute() and root == proof.root


def _read_control(root: Path, relative: str, proof: RootPathProof) -> bytes | None:
    """Read one fixed control file, returning None only when it is absent."""
    current = root
    if not _safe_directory(current, proof.required_uid):
        raise LifecyclePlanError("lifecycle control path has unsafe ownership or mode")
    for component in Path(relative).parts[:-1]:
        current /= component
        if _stat(current) is None:
            return None
        if not _safe_directory(current, proof.required_uid):
            raise LifecyclePlanError("lifecycle control path has unsafe ownership or mode")
    path = current / Path(relative).name
    if _stat(path) is None:
        return None
    if not _safe_regular(path, proof.required_uid):
        raise LifecyclePlanError("lifecycle control file is unsafe")
    try:
        return path.read_bytes()
    except OSError as error:
        raise LifecyclePlanError("lifecycle control file could not be read") from error


def _refuse(reason: str) -> LifecycleStatus:
    return LifecycleStatus(
        state=LifecycleState.REFUSE,
        routing=RoutingDecision.REFUSE,
        reason=reason,
    )


def check_lifecycle(
    *, root: Path, proof: RootPathProof, confirmation: LiveAuthorityConfirmation | None,
) -> LifecycleStatus:
    """Classify fixed control files without changing the root filesystem or services."""
    if not _same_root(root, proof) or not _safe_directory(root, proof.required_uid):
        return _refuse("root path proof is absent or unsafe")
    try:
        installed = _read_control(root, _INSTALLED, proof)
        mode = _read_control(root, _MODE, proof)
    except LifecyclePlanError as error:
        return _refuse(str(error))
    if installed is None and mode is None:
        return LifecycleStatus(
            state=LifecycleState.NEVER_INSTALLED,
            routing=RoutingDecision.LOCAL,
            reason="no lifecycle control files exist",
        )
    if installed != b"installed\n" or mode is None:
        return _refuse("lifecycle installation marker and mode are incomplete")
    if mode == b"disabled\n":
        return LifecycleStatus(
            state=LifecycleState.DISABLED,
            routing=RoutingDecision.LOCAL,
            reason="remote privilege is explicitly disabled",
        )
    if mode == b"maintenance\n":
        return LifecycleStatus(
            state=LifecycleState.MAINTENANCE,
            routing=RoutingDecision.REFUSE,
            reason="remote privilege is in maintenance",
        )
    if mode != b"enabled\n":
        return _refuse("lifecycle mode is malformed")
    if confirmation is None or not confirmation.admitted:
        return _refuse("enabled lifecycle lacks live broker and authority confirmation")
    return LifecycleStatus(
        state=LifecycleState.ENABLED,
        routing=RoutingDecision.REMOTE,
        reason="enabled lifecycle has live broker and authority confirmation",
    )


def plan_lifecycle(*, operation: LifecycleOperation, status: LifecycleStatus) -> LifecyclePlan:
    """Return a non-mutating, fail-closed sequence for a verified enabled lifecycle."""
    if status.state is not LifecycleState.ENABLED or status.routing is not RoutingDecision.REMOTE:
        raise LifecyclePlanError("lifecycle operation requires an admitted enabled lifecycle")
    actions: tuple[LifecycleAction, ...] = (
        LifecycleAction.PERSIST_MAINTENANCE_REFUSAL,
        LifecycleAction.CLOSE_SCOPES,
        LifecycleAction.SETTLE_AUTHENTICATION,
        LifecycleAction.REMOVE_POLICY_BINDS,
        LifecycleAction.RESTART_STOCK_POLKIT,
    )
    if operation is LifecycleOperation.MAINTENANCE:
        return LifecyclePlan(operation=operation, actions=actions)
    actions += (LifecycleAction.WRITE_DISABLED_AFTER_CLOSURE,)
    if operation is LifecycleOperation.ROLLBACK:
        actions += (LifecycleAction.REMOVE_INSTALLED_MARKER_LAST,)
    return LifecyclePlan(operation=operation, actions=actions)
