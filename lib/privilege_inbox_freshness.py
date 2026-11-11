"""Bounded target facade for one sealed inbox approval context."""

from __future__ import annotations

from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )
    from privilege_target_admission_probe import SignedTargetAdmissionProbe
    from privilege_target_client import TargetApproval, TargetExchangeClient
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )


class InboxFreshnessError(ValueError):
    """A helper attempted to use a target operation outside its fixed inbox context."""


@final
class InboxFreshnessTarget:
    """Expose only the target calls permitted by one PIFD-derived approval session."""

    def __init__(
        self,
        *,
        target_client: TargetExchangeClient,
        challenge: SignedTargetChallenge,
    ) -> None:
        if (
            len(challenge.challenge.request_id) != 16
            or not any(challenge.challenge.request_id)
            or len(challenge.challenge.route_id) != 16
            or not any(challenge.challenge.route_id)
        ):
            raise InboxFreshnessError("inbox freshness challenge is invalid")
        self._target_client = target_client
        self._challenge = challenge

    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Forward one signed boot proof through the already fixed target client."""
        self._require_binding(proof.proof.request_id, proof.proof.route_id)
        return self._target_client.seat_boot_proof(proof)

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        """Forward one matching freshness observation without choosing another target."""
        self._require_binding(
            observation.observation.context.request_id,
            observation.observation.context.route_id,
        )
        return self._target_client.seat_observation(observation)

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return only the existing target-client verified operation-7 proof."""
        if challenge != self._challenge or len(seat_nonce) != 32 or not any(seat_nonce):
            raise InboxFreshnessError(
                "inbox admission probe does not match its context"
            )
        return self._target_client.admission_probe(
            challenge=self._challenge, seat_nonce=seat_nonce
        )

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        """Cancel only this fixed request through the existing target verifier."""
        self._require_binding(request_id, self._challenge.challenge.route_id)
        return self._target_client.cancel(request_id)

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        """Submit only an approval record whose target binding remains this context's."""
        self._require_binding(approval.record.request_id, approval.record.route_id)
        if (
            approval.record.target_preflight_nonce
            != self._challenge.challenge.target_preflight_nonce
        ):
            raise InboxFreshnessError(
                "inbox approval does not match its target preflight"
            )
        return self._target_client.approve(approval)

    def _require_binding(self, request_id: bytes, route_id: bytes) -> None:
        if (
            request_id != self._challenge.challenge.request_id
            or route_id != self._challenge.challenge.route_id
        ):
            raise InboxFreshnessError(
                "inbox target operation does not match its context"
            )
