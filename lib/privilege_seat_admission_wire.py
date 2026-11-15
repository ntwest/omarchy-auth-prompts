"""Canonical SAQ/SAA v1 records for the root seat-admission service.

This module mirrors ``privilege/native/seat_admission_wire.*``.  It carries
only signed public records and local control acknowledgements. PIN data and
reply-endpoint selection stay outside this wire.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from privilege_protocol import MAX_FRAME_BYTES
from privilege_protocol_v2 import (
    ProtocolV2Error,
    decode_approval_record_v2,
    encode_approval_record_v2,
)

_REQUEST_MAGIC = b"SAQ\x01"
_RESPONSE_MAGIC = b"SAA\x01"
_SUCCESS_TAG = 0
_REFUSAL_TAG = 0xFF
_IDENTIFIER_BYTES = 16
_NONCE_BYTES = 32
_MAX_BLOB_BYTES = MAX_FRAME_BYTES


class SeatAdmissionProtocolError(ValueError):
    """An SAQ or SAA packet is malformed or not canonical."""


class SeatAdmissionOperation(IntEnum):
    """The closed root seat-control operation set."""

    BEGIN = 1
    ADMIT = 2
    CANCEL = 3
    APPROVAL = 4


class SeatAdmissionError(IntEnum):
    """The closed root service refusal set shared with native code."""

    INVALID_INPUT = 0
    UNSUPPORTED_OPERATION = 1
    DENIED = 2
    EXPIRED = 3
    CANCELLED = 4
    UNAVAILABLE = 5
    UNKNOWN_EXECUTION_OUTCOME = 6


def _identifier(value: object, *, label: str, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise SeatAdmissionProtocolError(
            f"{label} is not a nonzero {size}-byte identifier"
        )
    return value


def _blob(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > _MAX_BLOB_BYTES:
        raise SeatAdmissionProtocolError(
            f"{label} is not a bounded nonempty byte field"
        )
    return value


def _approval_record(value: object) -> bytes:
    if not isinstance(value, bytes):
        raise SeatAdmissionProtocolError("approval record is not canonical PAP2 or PAP4")
    try:
        canonical = encode_approval_record_v2(decode_approval_record_v2(value))
    except ProtocolV2Error as error:
        raise SeatAdmissionProtocolError(
            "approval record is not canonical PAP2 or PAP4"
        ) from error
    if canonical != value:
        raise SeatAdmissionProtocolError("approval record is not canonical PAP2 or PAP4")
    return canonical


@dataclass(frozen=True, slots=True)
class SeatAdmissionBeginRequest:
    """Exact signed records used to reserve one root-issued seat nonce."""

    route_id: bytes
    target_challenge_record: bytes
    target_challenge_signature: bytes
    requester_origin_record: bytes
    requester_origin_signature: bytes

    def __post_init__(self) -> None:
        _identifier(self.route_id, label="route ID", size=_IDENTIFIER_BYTES)
        _blob(self.target_challenge_record, label="target challenge record")
        _blob(self.target_challenge_signature, label="target challenge signature")
        _blob(self.requester_origin_record, label="requester origin record")
        _blob(self.requester_origin_signature, label="requester origin signature")


@dataclass(frozen=True, slots=True)
class SeatAdmissionAdmitRequest:
    """Repeat a begin request with its separately signed target-live proof."""

    begin: SeatAdmissionBeginRequest
    target_live_proof_record: bytes
    target_live_proof_signature: bytes

    def __post_init__(self) -> None:
        if type(self.begin) is not SeatAdmissionBeginRequest:
            raise SeatAdmissionProtocolError("seat admission begin request is invalid")
        _blob(self.target_live_proof_record, label="target live proof record")
        _blob(self.target_live_proof_signature, label="target live proof signature")


@dataclass(frozen=True, slots=True)
class SeatAdmissionCancelRequest:
    """Cancel exactly one pending admission by its target request ID."""

    request_id: bytes

    def __post_init__(self) -> None:
        _identifier(self.request_id, label="request ID", size=_IDENTIFIER_BYTES)


@dataclass(frozen=True, slots=True)
class SeatAdmissionApprovalRequest:
    """Request one hardware approval for an already retained challenge."""

    request_id: bytes

    def __post_init__(self) -> None:
        _identifier(self.request_id, label="request ID", size=_IDENTIFIER_BYTES)


SeatAdmissionRequest = (
    SeatAdmissionBeginRequest
    | SeatAdmissionAdmitRequest
    | SeatAdmissionCancelRequest
    | SeatAdmissionApprovalRequest
)


@dataclass(frozen=True, slots=True)
class SeatAdmissionBeginSuccess:
    """A root-issued unpredictable nonce for the target-live probe."""

    nonce: bytes

    def __post_init__(self) -> None:
        _identifier(self.nonce, label="seat nonce", size=_NONCE_BYTES)


@dataclass(frozen=True, slots=True)
class SeatAdmissionAdmitSuccess:
    """Exact PUA, detached signature, and PUC bytes for fixed popup verification."""

    admission_record: bytes
    admission_signature: bytes
    card_record: bytes

    def __post_init__(self) -> None:
        _blob(self.admission_record, label="popup admission record")
        _blob(self.admission_signature, label="popup admission signature")
        _blob(self.card_record, label="popup admission card")


@dataclass(frozen=True, slots=True)
class SeatAdmissionCancelSuccess:
    """A cancellation acknowledgement bound to the exact request ID."""

    request_id: bytes

    def __post_init__(self) -> None:
        _identifier(self.request_id, label="request ID", size=_IDENTIFIER_BYTES)


@dataclass(frozen=True, slots=True)
class SeatAdmissionApprovalSuccess:
    """Canonical hardware-signed PAP2 bytes for one retained challenge."""

    approval_record: bytes
    signature: bytes

    def __post_init__(self) -> None:
        _approval_record(self.approval_record)
        _blob(self.signature, label="approval signature")


@dataclass(frozen=True, slots=True)
class SeatAdmissionRefusal:
    """A typed refusal for exactly one requested seat operation."""

    operation: SeatAdmissionOperation
    error: SeatAdmissionError

    def __post_init__(self) -> None:
        if type(self.operation) is not SeatAdmissionOperation:
            raise SeatAdmissionProtocolError(
                "seat admission refusal operation is invalid"
            )
        if type(self.error) is not SeatAdmissionError:
            raise SeatAdmissionProtocolError("seat admission refusal error is invalid")


SeatAdmissionResponse = (
    SeatAdmissionBeginSuccess
    | SeatAdmissionAdmitSuccess
    | SeatAdmissionCancelSuccess
    | SeatAdmissionApprovalSuccess
    | SeatAdmissionRefusal
)


@dataclass(frozen=True, slots=True)
class _Reader:
    contents: bytes
    offset: int = 0

    def take(self, count: int) -> tuple[bytes, _Reader]:
        if count < 0 or count > len(self.contents) - self.offset:
            raise SeatAdmissionProtocolError("seat admission packet is truncated")
        end = self.offset + count
        return self.contents[self.offset : end], _Reader(self.contents, end)

    def byte(self) -> tuple[int, _Reader]:
        value, following = self.take(1)
        return value[0], following

    def u32(self) -> tuple[int, _Reader]:
        value, following = self.take(4)
        return int.from_bytes(value, "big"), following

    def blob(self) -> tuple[bytes, _Reader]:
        size, following = self.u32()
        if not 0 < size <= _MAX_BLOB_BYTES:
            raise SeatAdmissionProtocolError(
                "seat admission blob has an invalid length"
            )
        value, remainder = following.take(size)
        return _blob(value, label="seat admission blob"), remainder

    def done(self) -> bool:
        return self.offset == len(self.contents)


def _frame(value: object, *, magic: bytes, label: str) -> bytes:
    if (
        not isinstance(value, bytes)
        or not len(magic) + 1 <= len(value) <= MAX_FRAME_BYTES
    ):
        raise SeatAdmissionProtocolError(f"{label} has an invalid length")
    if value[: len(magic)] != magic:
        raise SeatAdmissionProtocolError(f"{label} has the wrong magic")
    return value


def _operation(value: int) -> SeatAdmissionOperation:
    try:
        return SeatAdmissionOperation(value)
    except ValueError as error:
        raise SeatAdmissionProtocolError(
            "seat admission operation is invalid"
        ) from error


def _error(value: int) -> SeatAdmissionError:
    try:
        return SeatAdmissionError(value)
    except ValueError as error:
        raise SeatAdmissionProtocolError("seat admission refusal is invalid") from error


def _encoded_blob(value: bytes, *, label: str) -> bytes:
    field = _blob(value, label=label)
    return len(field).to_bytes(4, "big") + field


def _encode_begin(value: SeatAdmissionBeginRequest) -> bytes:
    return b"".join(
        (
            _identifier(value.route_id, label="route ID", size=_IDENTIFIER_BYTES),
            _encoded_blob(
                value.target_challenge_record, label="target challenge record"
            ),
            _encoded_blob(
                value.target_challenge_signature, label="target challenge signature"
            ),
            _encoded_blob(
                value.requester_origin_record, label="requester origin record"
            ),
            _encoded_blob(
                value.requester_origin_signature, label="requester origin signature"
            ),
        )
    )


def _decode_begin(reader: _Reader) -> tuple[SeatAdmissionBeginRequest, _Reader]:
    route_id, reader = reader.take(_IDENTIFIER_BYTES)
    challenge, reader = reader.blob()
    challenge_signature, reader = reader.blob()
    origin, reader = reader.blob()
    origin_signature, reader = reader.blob()
    return (
        SeatAdmissionBeginRequest(
            route_id=route_id,
            target_challenge_record=challenge,
            target_challenge_signature=challenge_signature,
            requester_origin_record=origin,
            requester_origin_signature=origin_signature,
        ),
        reader,
    )


def _bound(frame: bytes, *, label: str) -> bytes:
    if len(frame) > MAX_FRAME_BYTES:
        raise SeatAdmissionProtocolError(f"{label} exceeds the frame bound")
    return frame


def encode_seat_admission_request(value: object) -> bytes:
    """Encode one SAQ request without selecting a root socket or endpoint."""
    if not isinstance(
        value,
        SeatAdmissionBeginRequest
        | SeatAdmissionAdmitRequest
        | SeatAdmissionCancelRequest
        | SeatAdmissionApprovalRequest,
    ):
        raise SeatAdmissionProtocolError("seat admission request is invalid")
    if isinstance(value, SeatAdmissionBeginRequest):
        encoded = (
            _REQUEST_MAGIC
            + bytes((SeatAdmissionOperation.BEGIN,))
            + _encode_begin(value)
        )
    elif isinstance(value, SeatAdmissionAdmitRequest):
        encoded = b"".join(
            (
                _REQUEST_MAGIC,
                bytes((SeatAdmissionOperation.ADMIT,)),
                _encode_begin(value.begin),
                _encoded_blob(
                    value.target_live_proof_record, label="target live proof record"
                ),
                _encoded_blob(
                    value.target_live_proof_signature,
                    label="target live proof signature",
                ),
            )
        )
    else:
        encoded = (
            _REQUEST_MAGIC
            + bytes(
                (
                    SeatAdmissionOperation.CANCEL
                    if isinstance(value, SeatAdmissionCancelRequest)
                    else SeatAdmissionOperation.APPROVAL,
                )
            )
            + _identifier(value.request_id, label="request ID", size=_IDENTIFIER_BYTES)
        )
    return _bound(encoded, label="seat admission request")


def decode_seat_admission_request(value: object) -> SeatAdmissionRequest:
    """Decode exactly one canonical SAQ request."""
    frame = _frame(value, magic=_REQUEST_MAGIC, label="seat admission request")
    operation, reader = _Reader(frame[len(_REQUEST_MAGIC) :]).byte()
    selected = _operation(operation)
    if selected is SeatAdmissionOperation.BEGIN:
        begin, reader = _decode_begin(reader)
        if reader.done():
            return begin
    elif selected is SeatAdmissionOperation.ADMIT:
        begin, reader = _decode_begin(reader)
        proof, reader = reader.blob()
        signature, reader = reader.blob()
        if reader.done():
            return SeatAdmissionAdmitRequest(
                begin=begin,
                target_live_proof_record=proof,
                target_live_proof_signature=signature,
            )
    elif selected is SeatAdmissionOperation.CANCEL:
        request_id, reader = reader.take(_IDENTIFIER_BYTES)
        if reader.done():
            return SeatAdmissionCancelRequest(request_id=request_id)
    else:
        request_id, reader = reader.take(_IDENTIFIER_BYTES)
        if reader.done():
            return SeatAdmissionApprovalRequest(request_id=request_id)
    raise SeatAdmissionProtocolError(
        "seat admission request has trailing or missing data"
    )


def encode_seat_admission_response(value: object) -> bytes:
    """Encode one SAA success or typed refusal."""
    if not isinstance(
        value,
        SeatAdmissionBeginSuccess
        | SeatAdmissionAdmitSuccess
        | SeatAdmissionCancelSuccess
        | SeatAdmissionApprovalSuccess
        | SeatAdmissionRefusal,
    ):
        raise SeatAdmissionProtocolError("seat admission response is invalid")
    if isinstance(value, SeatAdmissionBeginSuccess):
        encoded = (
            _RESPONSE_MAGIC
            + bytes((SeatAdmissionOperation.BEGIN, _SUCCESS_TAG))
            + value.nonce
        )
    elif isinstance(value, SeatAdmissionAdmitSuccess):
        encoded = b"".join(
            (
                _RESPONSE_MAGIC,
                bytes((SeatAdmissionOperation.ADMIT, _SUCCESS_TAG)),
                _encoded_blob(value.admission_record, label="popup admission record"),
                _encoded_blob(
                    value.admission_signature, label="popup admission signature"
                ),
                _encoded_blob(value.card_record, label="popup admission card"),
            )
        )
    elif isinstance(value, SeatAdmissionCancelSuccess):
        encoded = (
            _RESPONSE_MAGIC
            + bytes((SeatAdmissionOperation.CANCEL, _SUCCESS_TAG))
            + value.request_id
        )
    elif isinstance(value, SeatAdmissionApprovalSuccess):
        encoded = b"".join(
            (
                _RESPONSE_MAGIC,
                bytes((SeatAdmissionOperation.APPROVAL, _SUCCESS_TAG)),
                _encoded_blob(value.approval_record, label="approval record"),
                _encoded_blob(value.signature, label="approval signature"),
            )
        )
    else:
        encoded = _RESPONSE_MAGIC + bytes((value.operation, _REFUSAL_TAG, value.error))
    return _bound(encoded, label="seat admission response")


def decode_seat_admission_response(
    value: object, *, expected: SeatAdmissionOperation
) -> SeatAdmissionResponse:
    """Decode one SAA packet only when its operation matches the request."""
    frame = _frame(value, magic=_RESPONSE_MAGIC, label="seat admission response")
    operation, reader = _Reader(frame[len(_RESPONSE_MAGIC) :]).byte()
    tag, reader = reader.byte()
    if _operation(operation) is not expected:
        raise SeatAdmissionProtocolError(
            "seat admission response operation differs from request"
        )
    if tag == _REFUSAL_TAG:
        error, reader = reader.byte()
        if reader.done():
            return SeatAdmissionRefusal(operation=expected, error=_error(error))
    elif tag == _SUCCESS_TAG:
        if expected is SeatAdmissionOperation.BEGIN:
            nonce, reader = reader.take(_NONCE_BYTES)
            if reader.done():
                return SeatAdmissionBeginSuccess(nonce=nonce)
        elif expected is SeatAdmissionOperation.ADMIT:
            admission, reader = reader.blob()
            signature, reader = reader.blob()
            card, reader = reader.blob()
            if reader.done():
                return SeatAdmissionAdmitSuccess(
                    admission_record=admission,
                    admission_signature=signature,
                    card_record=card,
                )
        elif expected is SeatAdmissionOperation.CANCEL:
            request_id, reader = reader.take(_IDENTIFIER_BYTES)
            if reader.done():
                return SeatAdmissionCancelSuccess(request_id=request_id)
        else:
            approval_record, reader = reader.blob()
            signature, reader = reader.blob()
            if reader.done():
                return SeatAdmissionApprovalSuccess(
                    approval_record=approval_record,
                    signature=signature,
                )
    raise SeatAdmissionProtocolError(
        "seat admission response has trailing or invalid data"
    )
