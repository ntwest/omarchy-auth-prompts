"""Fail-closed lifecycle and kernel scope decision for the pkexec wrapper."""

from __future__ import annotations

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


def classify_with_broker(
    root: Path, proof: RootPathProof, broker: PacketExchange | None
) -> RoutingDecision:
    """Require safe controls and one root-broker classification for enabled mode."""
    candidate = inspect_lifecycle(root=root, proof=proof)
    if candidate.state in {LifecycleState.NEVER_INSTALLED, LifecycleState.DISABLED}:
        return RoutingDecision.LOCAL
    if candidate.state is not LifecycleState.ENABLED:
        return RoutingDecision.REFUSE
    try:
        classification = RouteClient(
            transport=LocalBrokerChannel() if broker is None else broker
        ).classify()
    except OSError, ValueError:
        return RoutingDecision.REFUSE
    confirmed = check_lifecycle(
        root=root,
        proof=proof,
        confirmation=LiveAuthorityConfirmation(
            broker_active=True, authority_active=True
        ),
    )
    if confirmed.state is not LifecycleState.ENABLED:
        return RoutingDecision.REFUSE
    if classification.disposition is RouteDisposition.local:
        return RoutingDecision.LOCAL
    if (
        classification.disposition is RouteDisposition.remote
        and classification.route_id is not None
        and any(classification.route_id)
    ):
        return RoutingDecision.REMOTE
    return RoutingDecision.REFUSE


def classify() -> RoutingDecision:
    """Read only root-owned control files and refuse any uncertain state."""
    root = Path("/")
    return classify_with_broker(root, RootPathProof(root=root, required_uid=0), None)
