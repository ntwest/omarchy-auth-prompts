"""Detached PSRQ/PSRS v1 framing for signed PST recovery records.

The codec has no transport, signing, verification, retry, or execution behavior.
It preserves a successfully decoded signed record verbatim for the status verifier.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import final

from privilege_status import (
    SignedStatusEnvelope,
    StatusProtocolError,
    decode_status_challenge,
)

_REQUEST_MAGIC = b"PSRQ\x01"
_RESPONSE_MAGIC = b"PSRS\x01"
_PST_MAGIC = b"PST\x01"
_PST_PROOF_TAG = 2
_PST_OUTCOME_TAG = 3
_SUCCESS = 0
_REFUSAL = 0xFF
_MAX_FRAME_BYTES = 65_536
_MAX_STATUS_RECORD_BYTES = 2_048
_MAX_BROKER_BYTES = 512


class StatusWireCodecError(ValueError):
    """A detached status-wire frame is malformed, noncanonical, or unsupported."""


class StatusWireOperation(IntEnum):
    """The two closed operations in PSRQ/PSRS v1."""

    ISSUE = 1
    ANSWER = 2


class StatusWireError(IntEnum):
    """The closed native refusal set carried by PSRS v1."""

    INVALID_INPUT = 0
    UNSUPPORTED_OPERATION = 1
    DENIED = 2
    EXPIRED = 3
    CANCELLED = 4
    UNAVAILABLE = 5
    UNKNOWN_EXECUTION_OUTCOME = 6


@dataclass(frozen=True, slots=True)
class StatusIssueRequest:
    """Ask the target to issue a signed status challenge for one request ID."""

    request_id: bytes


@dataclass(frozen=True, slots=True)
class StatusAnswerRequest:
    """Submit an exact signed PST proof after a status challenge."""

    proof: SignedStatusEnvelope


type StatusWireRequest = StatusIssueRequest | StatusAnswerRequest


@dataclass(frozen=True, slots=True)
class StatusIssueResponse:
    """A signed PST challenge returned by the target broker."""

    challenge: SignedStatusEnvelope


@dataclass(frozen=True, slots=True)
class StatusAnswerResponse:
    """A signed PST outcome returned after one accepted proof."""

    outcome: SignedStatusEnvelope


@dataclass(frozen=True, slots=True)
class StatusWireRefusal:
    """A typed refusal for one expected operation."""

    operation: StatusWireOperation
    error: StatusWireError


type StatusWireResponse = StatusIssueResponse | StatusAnswerResponse | StatusWireRefusal


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise StatusWireCodecError("status-wire frame ended before a required field")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def blob(self, *, maximum: int) -> bytes:
        size = self.u32()
        if not 0 < size <= maximum:
            raise StatusWireCodecError("status-wire blob has an invalid length")
        return self.take(size)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _nonzero_identifier(value: object, *, size: int, label: str) -> None:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise StatusWireCodecError(f"status-wire {label} is invalid")


def _bounded_frame(frame: object) -> bytes:
    if not isinstance(frame, bytes) or not 0 < len(frame) <= _MAX_FRAME_BYTES:
        raise StatusWireCodecError("status-wire frame exceeds its byte limit")
    return frame


def _blob(value: bytes, *, maximum: int, label: str) -> bytes:
    if not value or len(value) > maximum:
        raise StatusWireCodecError(f"status-wire {label} has an invalid length")
    return len(value).to_bytes(4, "big") + value


def _nonempty_bytes(value: object) -> bool:
    return isinstance(value, bytes) and bool(value)


def _envelope(value: object, *, kind: str) -> SignedStatusEnvelope:
    if (
        not isinstance(value, SignedStatusEnvelope)
        or not _nonempty_bytes(value.record)
        or not _nonempty_bytes(value.signature)
        or len(value.record) > _MAX_STATUS_RECORD_BYTES
        or len(value.signature) > _MAX_FRAME_BYTES
    ):
        raise StatusWireCodecError(f"status-wire {kind} envelope is invalid")
    return value


def _pst_header(reader: _Reader, *, tag: int) -> None:
    if reader.take(4) != _PST_MAGIC or reader.take(1) != bytes((tag,)):
        raise StatusWireCodecError("status-wire nested PST record has the wrong kind")


def _pst_binding(reader: _Reader) -> None:
    _nonzero_identifier(reader.take(16), size=16, label="PST request ID")
    _nonzero_identifier(reader.take(16), size=16, label="PST route ID")
    _nonzero_identifier(reader.take(32), size=32, label="PST target nonce")


def _validate_proof(record: bytes) -> None:
    if not 5 <= len(record) <= _MAX_STATUS_RECORD_BYTES:
        raise StatusWireCodecError("status-wire PST proof has an invalid size")
    reader = _Reader(record)
    _pst_header(reader, tag=_PST_PROOF_TAG)
    _pst_binding(reader)
    reader.take(32)
    reader.blob(maximum=_MAX_BROKER_BYTES)
    if reader.u32() == 0 or not reader.done():
        raise StatusWireCodecError("status-wire PST proof is noncanonical")


def _validate_challenge(record: bytes) -> None:
    try:
        decode_status_challenge(record)
    except StatusProtocolError as error:
        raise StatusWireCodecError("status-wire PST challenge is invalid") from error


def _validate_outcome(record: bytes) -> None:
    if not 5 <= len(record) <= _MAX_STATUS_RECORD_BYTES:
        raise StatusWireCodecError("status-wire PST outcome has an invalid size")
    reader = _Reader(record)
    _pst_header(reader, tag=_PST_OUTCOME_TAG)
    _pst_binding(reader)
    reader.take(32)
    tag = reader.take(1)
    if tag in (b"\x00", b"\x01", b"\x02") and reader.done():
        return
    if tag == b"\x03" and reader.u32() <= 255 and reader.done():
        return
    if tag == b"\x04":
        signal = reader.u32()
        if 1 <= signal <= 64 and reader.done():
            return
    raise StatusWireCodecError("status-wire PST outcome is noncanonical")


def _operation(value: object) -> StatusWireOperation:
    if not isinstance(value, StatusWireOperation):
        raise StatusWireCodecError("status-wire operation is invalid")
    return value


def _error(value: object) -> StatusWireError:
    if not isinstance(value, StatusWireError):
        raise StatusWireCodecError("status-wire refusal error is invalid")
    return value


def encode_status_wire_request(request: object) -> bytes:
    """Encode one detached request without opening a transport or retrying it."""
    if isinstance(request, StatusIssueRequest):
        _nonzero_identifier(request.request_id, size=16, label="issue request ID")
        return _bounded_frame(_REQUEST_MAGIC + bytes((StatusWireOperation.ISSUE,)) + request.request_id)
    if not isinstance(request, StatusAnswerRequest):
        raise StatusWireCodecError("status-wire request operation is invalid")
    proof = _envelope(request.proof, kind="proof")
    _validate_proof(proof.record)
    return _bounded_frame(
        _REQUEST_MAGIC
        + bytes((StatusWireOperation.ANSWER,))
        + _blob(proof.record, maximum=_MAX_STATUS_RECORD_BYTES, label="proof")
        + _blob(proof.signature, maximum=_MAX_FRAME_BYTES, label="proof signature")
    )


def decode_status_wire_request(frame: object) -> StatusWireRequest:
    """Decode exactly one canonical PSRQ frame and retain its signed bytes verbatim."""
    reader = _Reader(_bounded_frame(frame))
    if reader.take(len(_REQUEST_MAGIC)) != _REQUEST_MAGIC:
        raise StatusWireCodecError("status-wire request has the wrong magic")
    try:
        operation = StatusWireOperation(reader.take(1)[0])
    except ValueError as error:
        raise StatusWireCodecError("status-wire request has an unsupported operation") from error
    if operation is StatusWireOperation.ISSUE:
        request_id = reader.take(16)
        _nonzero_identifier(request_id, size=16, label="issue request ID")
        if not reader.done():
            raise StatusWireCodecError("status-wire issue request has trailing bytes")
        return StatusIssueRequest(request_id)
    proof = SignedStatusEnvelope(
        record=reader.blob(maximum=_MAX_STATUS_RECORD_BYTES),
        signature=reader.blob(maximum=_MAX_FRAME_BYTES),
    )
    if not reader.done():
        raise StatusWireCodecError("status-wire answer request has trailing bytes")
    _validate_proof(proof.record)
    return StatusAnswerRequest(proof)


def encode_status_wire_response(response: object) -> bytes:
    """Encode one detached PSRS response without verification or execution behavior."""
    if isinstance(response, StatusWireRefusal):
        operation = _operation(response.operation)
        error = _error(response.error)
        return _bounded_frame(_RESPONSE_MAGIC + bytes((operation, _REFUSAL, error)))
    if isinstance(response, StatusIssueResponse):
        challenge = _envelope(response.challenge, kind="challenge")
        _validate_challenge(challenge.record)
        operation = StatusWireOperation.ISSUE
        record = challenge.record
        signature = challenge.signature
    elif not isinstance(response, StatusAnswerResponse):
        raise StatusWireCodecError("status-wire response operation is invalid")
    else:
        outcome = _envelope(response.outcome, kind="outcome")
        _validate_outcome(outcome.record)
        operation = StatusWireOperation.ANSWER
        record = outcome.record
        signature = outcome.signature
    return _bounded_frame(
        _RESPONSE_MAGIC
        + bytes((operation, _SUCCESS))
        + _blob(record, maximum=_MAX_STATUS_RECORD_BYTES, label="response record")
        + _blob(signature, maximum=_MAX_FRAME_BYTES, label="response signature")
    )


def decode_status_wire_response(
    frame: object, *, expected: StatusWireOperation
) -> StatusWireResponse:
    """Decode exactly one PSRS frame for its expected operation without verification."""
    expected_operation = _operation(expected)
    reader = _Reader(_bounded_frame(frame))
    if reader.take(len(_RESPONSE_MAGIC)) != _RESPONSE_MAGIC:
        raise StatusWireCodecError("status-wire response has the wrong magic")
    try:
        operation = StatusWireOperation(reader.take(1)[0])
    except ValueError as error:
        raise StatusWireCodecError("status-wire response has an unsupported operation") from error
    disposition = reader.take(1)[0]
    if operation is not expected_operation:
        raise StatusWireCodecError("status-wire response has a different operation")
    if disposition == _REFUSAL:
        try:
            error = StatusWireError(reader.take(1)[0])
        except ValueError as invalid_error:
            raise StatusWireCodecError("status-wire refusal has an unknown error") from invalid_error
        if not reader.done():
            raise StatusWireCodecError("status-wire refusal has trailing bytes")
        return StatusWireRefusal(operation, error)
    if disposition != _SUCCESS:
        raise StatusWireCodecError("status-wire response has an unknown disposition")
    envelope = SignedStatusEnvelope(
        record=reader.blob(maximum=_MAX_STATUS_RECORD_BYTES),
        signature=reader.blob(maximum=_MAX_FRAME_BYTES),
    )
    if not reader.done():
        raise StatusWireCodecError("status-wire success response has trailing bytes")
    if operation is StatusWireOperation.ISSUE:
        _validate_challenge(envelope.record)
        return StatusIssueResponse(envelope)
    _validate_outcome(envelope.record)
    return StatusAnswerResponse(envelope)
