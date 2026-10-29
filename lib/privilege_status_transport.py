"""Bounded relays for detached recovery status with no route lifecycle."""

from __future__ import annotations

import hashlib
from typing import Protocol, final

from privilege_requester_status_proof_wire import (
    RequesterStatusProofRequest,
    RequesterStatusProofSuccess,
    decode_requester_status_proof_response,
    encode_requester_status_proof_request,
)
from privilege_status import SignedStatusEnvelope, decode_status_challenge
from privilege_status_wire import decode_status_wire_request


class FixedRelayExchange(Protocol):
    """One existing pinned relay that exchanges exactly one bounded message."""

    def exchange(self, message: bytes) -> bytes:
        """Return one response without opening, renewing, or authenticating SSH."""
        ...


class StatusTransportError(ValueError):
    """A fixed status relay ended without a trusted one-shot result."""


@final
class PinnedStatusExchange:
    """Send only canonical PSRQ status frames to an explicit target relay."""

    def __init__(self, *, relay: FixedRelayExchange) -> None:
        self._relay = relay

    def __call__(self, request: bytes) -> bytes:
        """Relay one status issue or answer frame without route side effects."""
        try:
            decode_status_wire_request(request)
        except (TypeError, ValueError) as error:
            raise StatusTransportError("target status request is malformed") from error
        try:
            reply = self._relay.exchange(request)
        except (OSError, TypeError, ValueError) as error:
            raise StatusTransportError("target status relay is unavailable") from error
        return reply


def _expected_proof_record(challenge: SignedStatusEnvelope) -> bytes:
    record = decode_status_challenge(challenge.record)
    return b"".join(
        (
            b"PST\x01\x02",
            record.request_id,
            record.route_id,
            record.target_nonce,
            hashlib.sha256(challenge.record).digest(),
            len(record.requester_broker).to_bytes(4, "big"),
            record.requester_broker,
            record.requester_uid.to_bytes(4, "big"),
        )
    )


@final
class RequesterStatusProofRpc:
    """Ask only the explicit original-requester relay for one exact PST proof."""

    def __init__(self, *, relay: FixedRelayExchange) -> None:
        self._relay = relay

    def __call__(self, target_challenge: SignedStatusEnvelope) -> SignedStatusEnvelope:
        """Return a matching PSPA success or raise without retrying the relay."""
        try:
            request = RequesterStatusProofRequest(target_challenge)
            expected_proof = _expected_proof_record(target_challenge)
            encoded = encode_requester_status_proof_request(request)
            response = decode_requester_status_proof_response(
                self._relay.exchange(encoded)
            )
        except (OSError, TypeError, ValueError) as error:
            raise StatusTransportError(
                "requester status proof relay is unavailable"
            ) from error
        if not isinstance(response, RequesterStatusProofSuccess):
            raise StatusTransportError(
                "requester status proof relay refused the request"
            )
        if response.proof.record != expected_proof:
            raise StatusTransportError(
                "requester status proof relay substituted a proof"
            )
        return response.proof
