"""One sealed helper lifecycle around the existing root approval session."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, final

if TYPE_CHECKING:
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )
    from privilege_target_admission_probe import SignedTargetAdmissionProbe
    from privilege_target_client import TargetApproval
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )


class _ApprovalOperation(Protocol):
    def approve(self) -> TargetApproval:
        """Return the one local approval before target commitment."""
        ...

    def close_after_failure(self) -> Exception | None:
        """Stop local approval work without replacing its prior error."""
        ...

    def finish_after_target(self) -> Exception | None:
        """Stop local approval work after its target result."""
        ...


class InboxApprovalTarget(Protocol):
    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Advance one target-issued seat proof."""
        ...

    def seat_observation(self, observation: SignedSeatObservation) -> SeatFreshnessChallenge:
        """Advance one target-issued seat observation."""
        ...

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return the target proof for this local admission."""
        ...

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        """Commit the one completed local approval."""
        ...

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        """Cancel the one uncommitted target request."""
        ...


class _ApprovalSession(Protocol):
    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: InboxApprovalTarget,
    ) -> _ApprovalOperation:
        """Open one root-owned approval around the retained target binding."""
        ...


@final
class SealedInboxApprovalHelper:
    """Keep root approval, freshness, and the final signed target result on one binding."""

    def __init__(
        self,
        *,
        approval_session: _ApprovalSession,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: InboxApprovalTarget,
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
        except BaseException as error:
            try:
                operation.close_after_failure()
            except BaseException:
                error.add_note("local approval cleanup also failed")
            try:
                self._target.cancel(self._challenge.challenge.request_id)
            except BaseException:
                error.add_note("target cancellation also failed")
            raise
        try:
            result = self._target.approve(approval)
        except BaseException:
            operation.close_after_failure()
            raise
        operation.finish_after_target()
        return result
