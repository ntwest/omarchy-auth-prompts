"""One-shot recovery-status exchange over an already authenticated channel.

The caller supplies the pinned transport and the root requester broker's status
signer. This module never opens SSH, reads a private key, or retries an unknown.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, final

from privilege_cli import TransportUnavailable
from privilege_protocol import PublicKey
from privilege_status import (
    RecoveredStatus,
    SignedStatusEnvelope,
    StatusRecoveryVerifier,
    encode_status_proof,
)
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


@dataclass(frozen=True, slots=True)
class StatusRecoveryRoute:
    """The selected target broker role and route for one detached recovery query."""

    route_id: bytes
    target_broker_pin: object

    def __post_init__(self) -> None:
        if (
            len(self.route_id) != 16
            or not any(self.route_id)
            or not isinstance(self.target_broker_pin, PublicKey)
            or not self.target_broker_pin.value
        ):
            raise ValueError("status recovery route is not an enrolled target route")


@dataclass(frozen=True, slots=True)
class StatusRecoveryRequest:
    """A full request ID paired with the already selected target broker route."""

    request_id: bytes
    route: StatusRecoveryRoute

    def __post_init__(self) -> None:
        if len(self.request_id) != 16 or not any(self.request_id):
            raise ValueError("status recovery requires a full nonzero request ID")


class RequesterStatusProofService(Protocol):
    """Issue a proof only after root checks the caller against a durable submission.

    The root requester broker captures the current caller's kernel credentials and
    local scope. It accepts a replacement process only when its enrolled machine
    and UID match the immutable submission record. This client never receives
    caller identity, a signing key, or an invocation to resubmit.
    """

    def __call__(self, target_challenge: SignedStatusEnvelope) -> object:
        """Return the requester proof for this exact verified target challenge."""
        ...


@final
class StatusRecoveryClient:
    """Perform at most one challenge and one answer; all failure is unknown."""

    def __init__(
        self,
        verifier: StatusRecoveryVerifier,
        exchange: StatusExchange,
        signer: RequesterStatusProofService,
    ) -> None:
        self._verifier = verifier
        self._exchange = exchange
        self._signer = signer

    def recover(self, request: StatusRecoveryRequest) -> RecoveredStatus:
        """Recover one signed result; never retry or resubmit an invocation."""
        try:
            issue = encode_status_wire_request(StatusIssueRequest(request.request_id))
            issued = decode_status_wire_response(
                self._exchange(issue), expected=StatusWireOperation.ISSUE
            )
            if not isinstance(issued, StatusIssueResponse):
                return self._verifier.unknown()
            challenge = self._verifier.verify_challenge(
                issued.challenge,
                broker_pin=request.route.target_broker_pin,
                request_id=request.request_id,
            )
            if challenge is None or challenge.route_id != request.route.route_id:
                return self._verifier.unknown()
            proof = encode_status_proof(challenge)
            signed = self._signer(issued.challenge)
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


@final
class InactiveStatusRecoveryClient:
    """Refuse recovery until an enrolled transport is installed.

    This is intentionally separate from the invocation client. Calling it cannot
    open SSH, contact a requester signer, or rerun the original command.
    """

    def recover(self, request: StatusRecoveryRequest) -> RecoveredStatus:
        """Refuse before any absent transport or privileged operation."""
        del request
        raise TransportUnavailable(
            "status recovery transport is unavailable; request refused before SSH"
        )
