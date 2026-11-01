"""Uninstalled composition for one verified direct queued seat approval.

This module has no CLI and does not establish guest authority.  The later
guest driver supplies production channels, identities, process roles, and
observation.  This narrow seam only preserves one already verified preparation
through the existing seat-approval API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from privilege_origin_v2 import OriginProofSidecar

if TYPE_CHECKING:
    from privilege_direct_queued_controller import DirectQueuedControllerClient
    from privilege_seat_approval_session import (
        SeatApprovalOperation,
        SeatApprovalSession,
    )
    from privilege_target_client import TargetExchangeClient


def open_verified_seat_approval(
    *,
    controller: DirectQueuedControllerClient,
    session: SeatApprovalSession,
    target: TargetExchangeClient,
) -> SeatApprovalOperation:
    """Open seat approval from one controller-verified direct preparation.

    ``prepare_next`` verifies that the target challenge contains the exact
    origin record, signature, and signer accepted from the queued proof before
    this function receives it.  The signed challenge itself remains intact for
    the seat session; this wrapper supplies only its exact sidecar bytes.
    """
    prepared = controller.prepare_next()
    challenge = prepared.challenge
    origin = OriginProofSidecar(
        record=challenge.origin_record,
        signature=challenge.origin_signature,
    )
    return session.open(challenge=challenge, origin=origin, target=target)
