"""Canonical PSPQ/PSPA framing for detached requester-status proofs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import final

from privilege_status import (
    SignedStatusEnvelope,
    StatusProtocolError,
    decode_status_challenge,
)
from privilege_status_wire import StatusWireError

_REQUEST_MAGIC = b"PSPQ\x01"
_RESPONSE_MAGIC = b"PSPA\x01"
_SUCCESS = 0
_REFUSAL = 0xFF
_MAX_FRAME_BYTES = 65_536
_MAX_STATUS_RECORD_BYTES = 2_048
_MAX_BROKER_BYTES = 512


class RequesterStatusProofWireError(ValueError):
    """A PSPQ or PSPA frame is malformed, noncanonical, or unsupported."""


@dataclass(frozen=True, slots=True)
class RequesterStatusProofRequest:
    """One target-signed status challenge sent to the original requester broker."""

    challenge: SignedStatusEnvelope


@dataclass(frozen=True, slots=True)
class RequesterStatusProofSuccess:
    """One requester-signed proof bound to the exact target challenge."""

    proof: SignedStatusEnvelope


@dataclass(frozen=True, slots=True)
class RequesterStatusProofRefusal:
    """A closed refusal returned by the original requester broker."""

    error: StatusWireError


type RequesterStatusProofResponse = (
    RequesterStatusProofSuccess | RequesterStatusProofRefusal
)


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise RequesterStatusProofWireError(
                "requester status proof frame is truncated"
            )
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def byte(self) -> int:
        return self.take(1)[0]

    def blob(self, *, maximum: int) -> bytes:
        size = int.from_bytes(self.take(4), "big")
        if not 0 < size <= maximum:
            raise RequesterStatusProofWireError(
                "requester status proof field has an invalid length"
            )
        return self.take(size)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _bounded_frame(frame: object) -> bytes:
    if not isinstance(frame, bytes) or not 0 < len(frame) <= _MAX_FRAME_BYTES:
        raise RequesterStatusProofWireError(
            "requester status proof frame exceeds its byte limit"
        )
    return frame


def _blob(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise RequesterStatusProofWireError(
            f"requester status proof {label} has an invalid length"
        )
    return len(value).to_bytes(4, "big") + value


def _envelope(value: object, *, label: str) -> SignedStatusEnvelope:
    if not isinstance(value, SignedStatusEnvelope):
        raise RequesterStatusProofWireError(
            f"requester status proof {label} envelope is invalid"
        )
    _blob(value.record, label=f"{label} record", maximum=_MAX_STATUS_RECORD_BYTES)
    _blob(value.signature, label=f"{label} signature", maximum=_MAX_FRAME_BYTES)
    return value


def _nonzero(value: bytes, *, label: str, size: int) -> None:
    if len(value) != size or not any(value):
        raise RequesterStatusProofWireError(
            f"requester status proof {label} is not a nonzero identifier"
        )


def _validate_challenge(record: bytes) -> None:
    try:
        decode_status_challenge(record)
    except StatusProtocolError as error:
        raise RequesterStatusProofWireError(
            "requester status proof challenge is not canonical PST"
        ) from error


def _validate_proof(record: bytes) -> None:
    if not 5 <= len(record) <= _MAX_STATUS_RECORD_BYTES:
        raise RequesterStatusProofWireError(
            "requester status proof has an invalid PST size"
        )
    reader = _Reader(record)
    if reader.take(4) != b"PST\x01" or reader.byte() != 2:
        raise RequesterStatusProofWireError(
            "requester status proof has the wrong PST kind"
        )
    _nonzero(reader.take(16), label="PST request ID", size=16)
    _nonzero(reader.take(16), label="PST route ID", size=16)
    _nonzero(reader.take(32), label="PST target nonce", size=32)
    _nonzero(reader.take(32), label="PST challenge digest", size=32)
    requester_broker = reader.blob(maximum=_MAX_BROKER_BYTES)
    if not requester_broker or reader.take(4) == b"\0\0\0\0" or not reader.done():
        raise RequesterStatusProofWireError(
            "requester status proof PST is noncanonical"
        )


def _encoded_frame(*parts: bytes) -> bytes:
    frame = b"".join(parts)
    return _bounded_frame(frame)


def encode_requester_status_proof_request(
    request: RequesterStatusProofRequest,
) -> bytes:
    """Encode one canonical PSPQ request without opening a relay."""
    challenge = _envelope(request.challenge, label="challenge")
    _validate_challenge(challenge.record)
    return _encoded_frame(
        _REQUEST_MAGIC,
        _blob(
            challenge.record, label="challenge record", maximum=_MAX_STATUS_RECORD_BYTES
        ),
        _blob(
            challenge.signature, label="challenge signature", maximum=_MAX_FRAME_BYTES
        ),
    )


def decode_requester_status_proof_request(frame: object) -> RequesterStatusProofRequest:
    """Decode exactly one canonical PSPQ request and preserve its signed bytes."""
    reader = _Reader(_bounded_frame(frame))
    if reader.take(len(_REQUEST_MAGIC)) != _REQUEST_MAGIC:
        raise RequesterStatusProofWireError(
            "requester status proof request has the wrong magic"
        )
    challenge = SignedStatusEnvelope(
        record=reader.blob(maximum=_MAX_STATUS_RECORD_BYTES),
        signature=reader.blob(maximum=_MAX_FRAME_BYTES),
    )
    if not reader.done():
        raise RequesterStatusProofWireError(
            "requester status proof request has trailing bytes"
        )
    _validate_challenge(challenge.record)
    return RequesterStatusProofRequest(challenge)


def encode_requester_status_proof_response(
    response: RequesterStatusProofResponse,
) -> bytes:
    """Encode one canonical PSPA success or closed refusal."""
    if isinstance(response, RequesterStatusProofRefusal):
        return _encoded_frame(_RESPONSE_MAGIC, bytes((_REFUSAL, response.error)))
    proof = _envelope(response.proof, label="proof")
    _validate_proof(proof.record)
    return _encoded_frame(
        _RESPONSE_MAGIC,
        bytes((_SUCCESS,)),
        _blob(proof.record, label="proof record", maximum=_MAX_STATUS_RECORD_BYTES),
        _blob(proof.signature, label="proof signature", maximum=_MAX_FRAME_BYTES),
    )


def decode_requester_status_proof_response(
    frame: object,
) -> RequesterStatusProofResponse:
    """Decode exactly one canonical PSPA response and preserve its signed bytes."""
    reader = _Reader(_bounded_frame(frame))
    if reader.take(len(_RESPONSE_MAGIC)) != _RESPONSE_MAGIC:
        raise RequesterStatusProofWireError(
            "requester status proof response has the wrong magic"
        )
    disposition = reader.byte()
    if disposition == _REFUSAL:
        try:
            error = StatusWireError(reader.byte())
        except ValueError as invalid_error:
            raise RequesterStatusProofWireError(
                "requester status proof refusal has an unknown error"
            ) from invalid_error
        if not reader.done():
            raise RequesterStatusProofWireError(
                "requester status proof refusal has trailing bytes"
            )
        return RequesterStatusProofRefusal(error)
    if disposition != _SUCCESS:
        raise RequesterStatusProofWireError(
            "requester status proof response has an unknown disposition"
        )
    proof = SignedStatusEnvelope(
        record=reader.blob(maximum=_MAX_STATUS_RECORD_BYTES),
        signature=reader.blob(maximum=_MAX_FRAME_BYTES),
    )
    if not reader.done():
        raise RequesterStatusProofWireError(
            "requester status proof response has trailing bytes"
        )
    _validate_proof(proof.record)
    return RequesterStatusProofSuccess(proof)
