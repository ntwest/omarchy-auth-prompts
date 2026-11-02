"""One sealed helper lifecycle around the existing root approval session."""

from __future__ import annotations

from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from privilege_inbox_freshness import InboxFreshnessTarget
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_root_seat_session import RootSeatApprovalSession
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )


@final
class SealedInboxApprovalHelper:
    """Keep root approval, freshness, and the final signed target result on one binding."""

    def __init__(
        self,
        *,
        approval_session: RootSeatApprovalSession,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: InboxFreshnessTarget,
    ) -> None:
        self._approval_session = approval_session
        self._challenge = challenge
        self._origin = origin
        self._target = target

    def run(self) -> SignedTargetExecutionResult:
        """Run one approval lifecycle and never retry after a target result is uncertain."""
        operation = self._approval_session.open(
            challenge=self._challenge, origin=self._origin, target=self._target
        )
        try:
            approval = operation.approve()
            result = self._target.approve(approval)
        except BaseException:
            operation.close_after_failure()
            raise
        operation.finish_after_target()
        return result
