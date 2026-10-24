"""One-shot recovery-status exchange over an already authenticated channel.

The caller supplies the pinned transport and the root requester broker's status
signer. This module never opens SSH, reads a private key, or retries an unknown.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, final

from privilege_status import (
    RecoveredStatus,
    SignedStatusEnvelope,
    StatusRecoveryVerifier,
    StatusSignaturePurpose,
    encode_status_proof,
)

if TYPE_CHECKING:
    from privilege_protocol import PublicKey
from privilege_status_wire import (
    StatusAnswerRequest,
    StatusAnswerResponse,
    StatusIssueRequest,
    StatusIssueResponse,
    StatusWireOperation,
    decode_status_wire_response,
    encode_status_wire_request,
)


class StatusExchange(Protocol):
    """Exchange exactly one PSRQ frame for one PSRS frame on a pinned channel."""

    def __call__(self, request: bytes) -> bytes:
        """Return the target broker response without implicit reconnection."""
        ...


class RequesterStatusSigner(Protocol):
    """Root requester broker signs only the dedicated PST recovery namespace."""

    def __call__(
        self, record: bytes, purpose: StatusSignaturePurpose
    ) -> object:
        """Return the exact record with its native broker signature."""
        ...


@final
class StatusRecoveryClient:
    """Perform at most one challenge and one answer; all failure is unknown."""

    def __init__(
        self,
        verifier: StatusRecoveryVerifier,
        exchange: StatusExchange,
        signer: RequesterStatusSigner,
    ) -> None:
        self._verifier = verifier
        self._exchange = exchange
        self._signer = signer

    def recover(self, *, request_id: bytes, broker_pin: PublicKey) -> RecoveredStatus:
        """Recover one signed result; never retry a malformed or unknown result."""
        try:
            issue = encode_status_wire_request(StatusIssueRequest(request_id))
            issued = decode_status_wire_response(
                self._exchange(issue), expected=StatusWireOperation.ISSUE
            )
            if not isinstance(issued, StatusIssueResponse):
                return self._verifier.unknown()
            challenge = self._verifier.verify_challenge(
                issued.challenge, broker_pin=broker_pin, request_id=request_id
            )
            if challenge is None:
                return self._verifier.unknown()
            proof = encode_status_proof(challenge)
            signed = self._signer(proof, StatusSignaturePurpose.RECOVERY_STATUS_V1)
            if (
                not isinstance(signed, SignedStatusEnvelope)
                or signed.record != proof
                or not signed.signature
            ):
                return self._verifier.unknown()
            answer = encode_status_wire_request(StatusAnswerRequest(signed))
            answered = decode_status_wire_response(
                self._exchange(answer), expected=StatusWireOperation.ANSWER
            )
            if not isinstance(answered, StatusAnswerResponse):
                return self._verifier.unknown()
            return self._verifier.verify_outcome(answered.outcome, challenge=challenge)
        except (OSError, TypeError, ValueError):
            return self._verifier.unknown()
