"""Lifecycle and kernel scope decision for the pkexec wrapper.

Remote routing fails closed; the local desk keeps its ordinary path outside managed scopes.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from privilege_local_channel import LocalBrokerChannel
from privilege_root_lifecycle import (
    LifecycleState,
    LiveAuthorityConfirmation,
    RootPathProof,
    RoutingDecision,
    check_lifecycle,
    inspect_lifecycle,
)
from privilege_route_client import PacketExchange, RouteClient, RouteDisposition


@dataclass(frozen=True, slots=True)
class ClassifiedPrivilegeScope:
    """A lifecycle decision with its kernel-authenticated route correlation."""

    decision: RoutingDecision
    route_id: bytes | None = None


_SELF_CGROUP = Path("/proc/self/cgroup")
_SELF_CGROUP_NAMESPACE = Path("/proc/self/ns/cgroup")
# PROC_CGROUP_INIT_INO: the kernel's fixed inode for the initial cgroup namespace.
_INITIAL_CGROUP_NAMESPACE_INODE = 0xEFFFFFFB
_MANAGED_CGROUP_ROOT = "/omarchy-privilege"
_MAX_CGROUP_BYTES = 4096


def caller_cgroup() -> str | None:
    """Return this process's unified cgroup path, or None when it cannot be proven.

    The path is only meaningful in the initial cgroup namespace; a private namespace would show
    its own root, so any other namespace is unknown.
    """
    try:
        if _SELF_CGROUP_NAMESPACE.stat().st_ino != _INITIAL_CGROUP_NAMESPACE_INODE:
            return None
        contents = _SELF_CGROUP.read_bytes()[: _MAX_CGROUP_BYTES + 1]
    except OSError:
        return None
    if len(contents) > _MAX_CGROUP_BYTES:
        return None
    try:
        lines = contents.decode("ascii").splitlines()
    except UnicodeDecodeError:
        return None
    if len(lines) != 1 or not lines[0].startswith("0::/"):
        return None
    return lines[0][3:]


def _local_unless_managed() -> ClassifiedPrivilegeScope:
    """Keep the ordinary local path for callers outside every managed scope.

    A remote-originated command runs in a root-owned cgroup below /omarchy-privilege/ that an
    unprivileged process cannot leave, so such a caller and any caller whose cgroup cannot be read
    are refused. Every other caller gets the same local path as the disabled state, so lifecycle
    maintenance or an unreachable broker never locks the local desk out of root.
    """
    cgroup = caller_cgroup()
    if (
        cgroup is None
        or cgroup == _MANAGED_CGROUP_ROOT
        or cgroup.startswith(_MANAGED_CGROUP_ROOT + "/")
    ):
        return ClassifiedPrivilegeScope(RoutingDecision.REFUSE)
    return ClassifiedPrivilegeScope(RoutingDecision.LOCAL)


def classify_scope_with_broker(
    root: Path, proof: RootPathProof, broker: PacketExchange | None
) -> ClassifiedPrivilegeScope:
    """Require safe controls and one root-broker classification for enabled mode."""
    candidate = inspect_lifecycle(root=root, proof=proof)
    if candidate.state in {LifecycleState.NEVER_INSTALLED, LifecycleState.DISABLED}:
        return ClassifiedPrivilegeScope(RoutingDecision.LOCAL)
    if candidate.state is LifecycleState.MAINTENANCE:
        return _local_unless_managed()
    if candidate.state is not LifecycleState.ENABLED:
        return ClassifiedPrivilegeScope(RoutingDecision.REFUSE)
    try:
        classification = RouteClient(
            transport=LocalBrokerChannel() if broker is None else broker
        ).classify()
    except OSError:
        return _local_unless_managed()
    except ValueError:
        return ClassifiedPrivilegeScope(RoutingDecision.REFUSE)
    confirmed = check_lifecycle(
        root=root,
        proof=proof,
        confirmation=LiveAuthorityConfirmation(
            broker_active=True, authority_active=True
        ),
    )
    if confirmed.state in {LifecycleState.NEVER_INSTALLED, LifecycleState.DISABLED}:
        return ClassifiedPrivilegeScope(RoutingDecision.LOCAL)
    if confirmed.state is LifecycleState.MAINTENANCE:
        return _local_unless_managed()
    if confirmed.state is not LifecycleState.ENABLED:
        return ClassifiedPrivilegeScope(RoutingDecision.REFUSE)
    if classification.disposition is RouteDisposition.local:
        return ClassifiedPrivilegeScope(RoutingDecision.LOCAL)
    if (
        classification.disposition is RouteDisposition.remote
        and classification.route_id is not None
        and any(classification.route_id)
    ):
        return ClassifiedPrivilegeScope(RoutingDecision.REMOTE, classification.route_id)
    return ClassifiedPrivilegeScope(RoutingDecision.REFUSE)


def classify_with_broker(
    root: Path, proof: RootPathProof, broker: PacketExchange | None
) -> RoutingDecision:
    """Preserve the wrapper's existing closed local/remote/refuse result."""
    return classify_scope_with_broker(root, proof, broker).decision


def classify_scope() -> ClassifiedPrivilegeScope:
    """Retain the authenticated route for a current original-requester operation."""
    root = Path("/")
    return classify_scope_with_broker(
        root, RootPathProof(root=root, required_uid=0), None
    )


def classify() -> RoutingDecision:
    """Read only root-owned control files and refuse any uncertain state."""
    return classify_scope().decision
