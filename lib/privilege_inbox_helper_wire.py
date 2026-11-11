"""Sealed SIHQ/SIHA packets for the fixed inbox approval helper."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Final

_MAX_PACKET_BYTES: Final = 65_536
_CONTROLLER_MAGIC: Final = b"SIHQ\x01"
_HELPER_MAGIC: Final = b"SIHA\x01"
_INIT_TAG: Final = 1
_CALL_TAG: Final = 1
_RESULT_TAG: Final = 2
_REFUSAL_TAG: Final = 3


class InboxHelperProtocolError(ValueError):
    """A sealed helper packet is malformed, noncanonical, or out of sequence."""


class InboxHelperOperation(IntEnum):
    """The helper's closed, controller-selected operation set."""

    BOOT = 1
    OBSERVATION = 2
    ADMISSION_PROBE = 3
    APPROVAL_SUBMIT = 4
    CANCEL = 5


@dataclass(frozen=True, slots=True)
class InboxHelperContext:
    """The immutable PIFD-derived context supplied once by the native controller."""

    approval_session_nonce: bytes
    challenge_record: bytes
    challenge_signature: bytes
    origin_record: bytes
    origin_signature: bytes
    route_id: bytes
    scope_id: bytes
    inbox_nonce: bytes
    request_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes
    target_broker_pin: bytes
    requester_broker_pin: bytes
    seat_broker_pin: bytes


@dataclass(frozen=True, slots=True)
class InboxHelperCall:
    """One helper request whose operation and payload remain controller constrained."""

    approval_session_nonce: bytes
    operation: InboxHelperOperation
    payload: bytes


@dataclass(frozen=True, slots=True)
class InboxHelperResult:
    """One controller response carrying only a canonical matching result payload."""

    approval_session_nonce: bytes
    operation: InboxHelperOperation
    payload: bytes


@dataclass(frozen=True, slots=True)
class InboxHelperRefusal:
    """One terminal native refusal for the helper's current operation."""

    approval_session_nonce: bytes
    operation: InboxHelperOperation
    error_code: int


def _fixed(value: object, *, length: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != length or not any(value):
        raise InboxHelperProtocolError(f"inbox helper {label} is invalid")
    return value


def _field(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > _MAX_PACKET_BYTES - 4:
        raise InboxHelperProtocolError(f"inbox helper {label} is invalid")
    return struct.pack(">I", len(value)) + value


def _take_field(frame: bytes, offset: int, *, label: str) -> tuple[bytes, int]:
    if offset + 4 > len(frame):
        raise InboxHelperProtocolError(f"inbox helper {label} is truncated")
    length = struct.unpack(">I", frame[offset : offset + 4])[0]
    start = offset + 4
    end = start + length
    if not 0 < length <= _MAX_PACKET_BYTES - start or end > len(frame):
        raise InboxHelperProtocolError(f"inbox helper {label} is invalid")
    return frame[start:end], end


def _operation(value: int) -> InboxHelperOperation:
    try:
        return InboxHelperOperation(value)
    except ValueError as error:
        raise InboxHelperProtocolError("inbox helper operation is invalid") from error


def encode_inbox_helper_context(value: InboxHelperContext) -> bytes:
    """Encode the one SIHQ INIT record, excluding every process/transport authority field."""
    encoded = b"".join(
        (
            _CONTROLLER_MAGIC,
            bytes((_INIT_TAG,)),
            _fixed(value.approval_session_nonce, length=32, label="session nonce"),
            _field(value.challenge_record, label="challenge record"),
            _field(value.challenge_signature, label="challenge signature"),
            _field(value.origin_record, label="origin record"),
            _field(value.origin_signature, label="origin signature"),
            _fixed(value.route_id, length=16, label="route ID"),
            _fixed(value.scope_id, length=16, label="scope ID"),
            _fixed(value.inbox_nonce, length=32, label="inbox nonce"),
            _fixed(value.request_id, length=16, label="request ID"),
            _fixed(
                value.target_preflight_nonce, length=32, label="target preflight nonce"
            ),
            _fixed(value.challenge_digest, length=32, label="challenge digest"),
            _field(value.target_broker_pin, label="target broker pin"),
            _field(value.requester_broker_pin, label="requester broker pin"),
            _field(value.seat_broker_pin, label="seat broker pin"),
        )
    )
    if len(encoded) > _MAX_PACKET_BYTES:
        raise InboxHelperProtocolError("inbox helper context exceeds the packet bound")
    return encoded


def decode_inbox_helper_context(frame: object) -> InboxHelperContext:
    """Decode exactly one SIHQ INIT context without accepting a result as initial state."""
    if not isinstance(frame, bytes) or len(frame) > _MAX_PACKET_BYTES:
        raise InboxHelperProtocolError("inbox helper context is invalid")
    if not frame.startswith(_CONTROLLER_MAGIC + bytes((_INIT_TAG,))):
        raise InboxHelperProtocolError("inbox helper context has the wrong tag")
    offset = len(_CONTROLLER_MAGIC) + 1
    if offset + 32 > len(frame):
        raise InboxHelperProtocolError("inbox helper context is truncated")
    nonce = _fixed(frame[offset : offset + 32], length=32, label="session nonce")
    offset += 32
    challenge_record, offset = _take_field(frame, offset, label="challenge record")
    challenge_signature, offset = _take_field(
        frame, offset, label="challenge signature"
    )
    origin_record, offset = _take_field(frame, offset, label="origin record")
    origin_signature, offset = _take_field(frame, offset, label="origin signature")
    if offset + 144 > len(frame):
        raise InboxHelperProtocolError("inbox helper context has trailing bytes")
    target_broker_pin, pin_offset = _take_field(
        frame, offset + 144, label="target broker pin"
    )
    requester_broker_pin, pin_offset = _take_field(
        frame, pin_offset, label="requester broker pin"
    )
    seat_broker_pin, pin_offset = _take_field(
        frame, pin_offset, label="seat broker pin"
    )
    if pin_offset != len(frame):
        raise InboxHelperProtocolError("inbox helper context has trailing bytes")
    context = InboxHelperContext(
        approval_session_nonce=nonce,
        challenge_record=challenge_record,
        challenge_signature=challenge_signature,
        origin_record=origin_record,
        origin_signature=origin_signature,
        route_id=_fixed(frame[offset : offset + 16], length=16, label="route ID"),
        scope_id=_fixed(frame[offset + 16 : offset + 32], length=16, label="scope ID"),
        inbox_nonce=_fixed(
            frame[offset + 32 : offset + 64], length=32, label="inbox nonce"
        ),
        request_id=_fixed(
            frame[offset + 64 : offset + 80], length=16, label="request ID"
        ),
        target_preflight_nonce=_fixed(
            frame[offset + 80 : offset + 112], length=32, label="target preflight nonce"
        ),
        challenge_digest=_fixed(
            frame[offset + 112 : offset + 144], length=32, label="challenge digest"
        ),
        target_broker_pin=target_broker_pin,
        requester_broker_pin=requester_broker_pin,
        seat_broker_pin=seat_broker_pin,
    )
    if encode_inbox_helper_context(context) != frame:
        raise InboxHelperProtocolError("inbox helper context is noncanonical")
    return context


def encode_inbox_helper_call(value: InboxHelperCall) -> bytes:
    """Encode one SIHA CALL; the payload remains opaque to this transport codec."""
    return b"".join(
        (
            _HELPER_MAGIC,
            bytes((_CALL_TAG,)),
            _fixed(value.approval_session_nonce, length=32, label="session nonce"),
            bytes((_operation(int(value.operation)),)),
            _field(value.payload, label="call payload"),
        )
    )


def decode_inbox_helper_call(
    frame: object, *, expected_nonce: bytes
) -> InboxHelperCall:
    """Decode one helper call for precisely the native-created approval session."""
    nonce = _fixed(expected_nonce, length=32, label="expected session nonce")
    if not isinstance(frame, bytes) or len(frame) > _MAX_PACKET_BYTES:
        raise InboxHelperProtocolError("inbox helper call is invalid")
    if not frame.startswith(_HELPER_MAGIC + bytes((_CALL_TAG,))):
        raise InboxHelperProtocolError("inbox helper call has the wrong tag")
    offset = len(_HELPER_MAGIC) + 1
    if offset + 33 > len(frame):
        raise InboxHelperProtocolError("inbox helper call is truncated")
    actual_nonce = _fixed(frame[offset : offset + 32], length=32, label="session nonce")
    if actual_nonce != nonce:
        raise InboxHelperProtocolError("inbox helper call has the wrong session nonce")
    operation = _operation(frame[offset + 32])
    payload, end = _take_field(frame, offset + 33, label="call payload")
    if end != len(frame):
        raise InboxHelperProtocolError("inbox helper call has trailing bytes")
    call = InboxHelperCall(actual_nonce, operation, payload)
    if encode_inbox_helper_call(call) != frame:
        raise InboxHelperProtocolError("inbox helper call is noncanonical")
    return call


def encode_inbox_helper_result(value: InboxHelperResult) -> bytes:
    """Encode one controller SIHQ result for the matching helper operation."""
    return b"".join(
        (
            _CONTROLLER_MAGIC,
            bytes((_RESULT_TAG,)),
            _fixed(value.approval_session_nonce, length=32, label="session nonce"),
            bytes((_operation(int(value.operation)),)),
            _field(value.payload, label="result payload"),
        )
    )


def encode_inbox_helper_refusal(value: InboxHelperRefusal) -> bytes:
    """Encode one terminal controller SIHQ refusal for the matching operation."""
    if not 0 <= value.error_code <= 255:
        raise InboxHelperProtocolError("inbox helper refusal code is invalid")
    return b"".join(
        (
            _CONTROLLER_MAGIC,
            bytes((_REFUSAL_TAG,)),
            _fixed(value.approval_session_nonce, length=32, label="session nonce"),
            bytes((_operation(int(value.operation)), value.error_code)),
        )
    )


def decode_inbox_helper_reply(
    frame: object, *, expected_nonce: bytes, expected_operation: InboxHelperOperation
) -> InboxHelperResult | InboxHelperRefusal:
    """Decode one exact matching controller result or terminal refusal."""
    nonce = _fixed(expected_nonce, length=32, label="expected session nonce")
    if not isinstance(frame, bytes) or len(frame) > _MAX_PACKET_BYTES:
        raise InboxHelperProtocolError("inbox helper reply is invalid")
    if (
        not frame.startswith(_CONTROLLER_MAGIC)
        or len(frame) < len(_CONTROLLER_MAGIC) + 34
    ):
        raise InboxHelperProtocolError("inbox helper reply is truncated")
    tag = frame[len(_CONTROLLER_MAGIC)]
    offset = len(_CONTROLLER_MAGIC) + 1
    actual_nonce = _fixed(frame[offset : offset + 32], length=32, label="session nonce")
    operation = _operation(frame[offset + 32])
    if actual_nonce != nonce or operation is not expected_operation:
        raise InboxHelperProtocolError(
            "inbox helper reply does not match the pending call"
        )
    if tag == _RESULT_TAG:
        payload, end = _take_field(frame, offset + 33, label="result payload")
        if end != len(frame):
            raise InboxHelperProtocolError("inbox helper result has trailing bytes")
        result = InboxHelperResult(actual_nonce, operation, payload)
        if encode_inbox_helper_result(result) != frame:
            raise InboxHelperProtocolError("inbox helper result is noncanonical")
        return result
    if tag == _REFUSAL_TAG and len(frame) == offset + 34:
        return InboxHelperRefusal(actual_nonce, operation, frame[offset + 33])
    raise InboxHelperProtocolError("inbox helper reply has an invalid tag")
