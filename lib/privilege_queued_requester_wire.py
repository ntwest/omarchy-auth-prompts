"""Canonical PIRQ/PIRA and PIRW/PIRX records for original requesters.

These codecs only validate bounded bytes.  They neither connect to the broker
nor create an authority-bearing request context.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, final

from privilege_direct_queued_wire import (
    DirectQueuedProtocolError,
    DirectQueuedRefusal,
    QueuedCommandMode,
)
from privilege_requester_proof_wire import (
    RequesterProofProtocolError,
    decode_invocation_record,
    encode_invocation_record,
)
from privilege_route_client import BrokerErrorCode

if TYPE_CHECKING:
    from privilege_protocol import Invocation

_PIRQ_MAGIC = b"PIRQ\x01"
_PIRA_MAGIC = b"PIRA\x01"
_PIRW_MAGIC = b"PIRW\x01"
_PIRX_MAGIC = b"PIRX\x01"
_MAX_FRAME_BYTES = 65_536
_ROUTE_ID_BYTES = 16
_REQUEST_ID_BYTES = 16
_TICKET_BYTES = 32
_DIGEST_BYTES = 32
_MAX_PIV_BYTES = _MAX_FRAME_BYTES - len(_PIRQ_MAGIC) - _ROUTE_ID_BYTES - 4 - 1


class QueuedCommandStatus(IntEnum):
    """The broker's complete queue state set for one accepted receipt."""

    pending = 0
    not_started = 1
    committed = 2
    exited = 3
    signaled = 4
    unknown = 5


class QueuedCommandPhase(IntEnum):
    """Read-only native readiness; only the original owner can confirm its turn."""

    waiting = 0
    prepared = 1
    turn_confirmed = 2


@dataclass(frozen=True, slots=True)
class QueuedCommandReadiness:
    request_id: bytes
    route_id: bytes
    phase: QueuedCommandPhase
    remaining_lifetime_ns: int


@dataclass(frozen=True, slots=True)
class QueueCommandRequest:
    """One canonical original-requester queue submission."""

    route_id: bytes
    invocation: Invocation
    mode: QueuedCommandMode


@dataclass(frozen=True, slots=True)
class QueueCommandReceipt:
    """The broker-issued receipt required for later query operations."""

    request_id: bytes
    ticket: bytes
    route_id: bytes
    invocation_digest: bytes
    mode: QueuedCommandMode


@dataclass(frozen=True, slots=True)
class QueryQueuedCommandRequest:
    """One receipt-bound original-requester query."""

    request_id: bytes
    ticket: bytes
    route_id: bytes


@dataclass(frozen=True, slots=True)
class QueuedCommandTerminal:
    """One status snapshot, with a native code only for terminal outcomes."""

    request_id: bytes
    route_id: bytes
    status: QueuedCommandStatus
    code: int | None = None


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise DirectQueuedProtocolError("queued requester frame is truncated")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def byte(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _identifier(value: object, *, label: str, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise DirectQueuedProtocolError(
            f"{label} is not a nonzero {size}-byte identifier"
        )
    return value


def _mode(value: object) -> QueuedCommandMode:
    if not isinstance(value, QueuedCommandMode):
        raise DirectQueuedProtocolError("queued command mode is invalid")
    return value


def _status(value: object) -> QueuedCommandStatus:
    if not isinstance(value, QueuedCommandStatus):
        raise DirectQueuedProtocolError("queued command status is invalid")
    return value


def _phase(value: object) -> QueuedCommandPhase:
    if not isinstance(value, QueuedCommandPhase):
        raise DirectQueuedProtocolError("PIRY phase is invalid")
    return value


def _code(value: object, *, required: bool) -> int | None:
    if not required:
        if value is not None:
            raise DirectQueuedProtocolError("non-terminal queued status carries a code")
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFF:
        raise DirectQueuedProtocolError("queued terminal code is outside uint8")
    return value


def _frame(frame: object, magic: bytes) -> _Reader:
    if (
        not isinstance(frame, bytes)
        or not len(magic) < len(frame) <= _MAX_FRAME_BYTES
        or not frame.startswith(magic)
    ):
        raise DirectQueuedProtocolError(
            "queued requester frame has the wrong header or length"
        )
    return _Reader(frame[len(magic) :])


def _error_byte(code: BrokerErrorCode) -> bytes:
    try:
        return bytes((list(BrokerErrorCode).index(code),))
    except ValueError as error:
        raise DirectQueuedProtocolError(
            "queued requester refusal code is invalid"
        ) from error


def _decode_error(reader: _Reader) -> BrokerErrorCode:
    try:
        return list(BrokerErrorCode)[reader.byte()]
    except IndexError as error:
        raise DirectQueuedProtocolError(
            "queued requester refusal code is invalid"
        ) from error


def encode_queue_command_request(value: QueueCommandRequest) -> bytes:
    """Encode PIRQ with the shared canonical PIV record."""
    route_id = _identifier(value.route_id, label="PIRQ route ID", size=_ROUTE_ID_BYTES)
    mode = _mode(value.mode)
    try:
        invocation = encode_invocation_record(value.invocation)
    except RequesterProofProtocolError as error:
        raise DirectQueuedProtocolError("PIRQ invocation is invalid") from error
    if len(invocation) > _MAX_PIV_BYTES:
        raise DirectQueuedProtocolError("PIRQ invocation exceeds the native bound")
    return (
        _PIRQ_MAGIC
        + route_id
        + len(invocation).to_bytes(4, "big")
        + invocation
        + bytes((mode,))
    )


def decode_queue_command_request(frame: object) -> QueueCommandRequest:
    """Decode a complete PIRQ record without assigning transport authority."""
    reader = _frame(frame, _PIRQ_MAGIC)
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRQ route ID", size=_ROUTE_ID_BYTES
    )
    length = reader.u32()
    if not 0 < length <= _MAX_PIV_BYTES:
        raise DirectQueuedProtocolError("PIRQ invocation has an invalid length")
    invocation_record = reader.take(length)
    try:
        invocation = decode_invocation_record(invocation_record)
    except RequesterProofProtocolError as error:
        raise DirectQueuedProtocolError("PIRQ invocation is invalid") from error
    try:
        mode = QueuedCommandMode(reader.byte())
    except ValueError as error:
        raise DirectQueuedProtocolError("PIRQ mode is invalid") from error
    if not reader.done():
        raise DirectQueuedProtocolError("PIRQ request has trailing bytes")
    return QueueCommandRequest(route_id=route_id, invocation=invocation, mode=mode)


def encode_queue_command_reply(value: QueueCommandReceipt | BrokerErrorCode) -> bytes:
    """Encode PIRA success or a closed native refusal."""
    if isinstance(value, BrokerErrorCode):
        return _PIRA_MAGIC + b"\x01" + _error_byte(value)
    request_id = _identifier(
        value.request_id, label="PIRA request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(value.ticket, label="PIRA ticket", size=_TICKET_BYTES)
    route_id = _identifier(value.route_id, label="PIRA route ID", size=_ROUTE_ID_BYTES)
    digest = _identifier(
        value.invocation_digest, label="PIRA invocation digest", size=_DIGEST_BYTES
    )
    mode = _mode(value.mode)
    return (
        _PIRA_MAGIC + b"\0" + request_id + ticket + route_id + digest + bytes((mode,))
    )


def decode_queue_command_reply(frame: object) -> QueueCommandReceipt:
    """Decode PIRA, raising DirectQueuedRefusal for an explicit native refusal."""
    reader = _frame(frame, _PIRA_MAGIC)
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError("PIRA refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError("PIRA reply tag is invalid")
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES), label="PIRA request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(
        reader.take(_TICKET_BYTES), label="PIRA ticket", size=_TICKET_BYTES
    )
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRA route ID", size=_ROUTE_ID_BYTES
    )
    digest = _identifier(
        reader.take(_DIGEST_BYTES), label="PIRA invocation digest", size=_DIGEST_BYTES
    )
    try:
        mode = QueuedCommandMode(reader.byte())
    except ValueError as error:
        raise DirectQueuedProtocolError("PIRA mode is invalid") from error
    if not reader.done():
        raise DirectQueuedProtocolError("PIRA reply has trailing bytes")
    return QueueCommandReceipt(
        request_id=request_id,
        ticket=ticket,
        route_id=route_id,
        invocation_digest=digest,
        mode=mode,
    )


def encode_query_queued_command_request(value: QueryQueuedCommandRequest) -> bytes:
    """Encode receipt-bound PIRW without descriptors."""
    request_id = _identifier(
        value.request_id, label="PIRW request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(value.ticket, label="PIRW ticket", size=_TICKET_BYTES)
    route_id = _identifier(value.route_id, label="PIRW route ID", size=_ROUTE_ID_BYTES)
    return _PIRW_MAGIC + request_id + ticket + route_id


def decode_query_queued_command_request(frame: object) -> QueryQueuedCommandRequest:
    """Decode a complete receipt-bound PIRW request."""
    reader = _frame(frame, _PIRW_MAGIC)
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES), label="PIRW request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(
        reader.take(_TICKET_BYTES), label="PIRW ticket", size=_TICKET_BYTES
    )
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRW route ID", size=_ROUTE_ID_BYTES
    )
    if not reader.done():
        raise DirectQueuedProtocolError("PIRW request has trailing bytes")
    return QueryQueuedCommandRequest(
        request_id=request_id, ticket=ticket, route_id=route_id
    )


def encode_query_queued_command_reply(
    value: QueuedCommandTerminal | BrokerErrorCode,
) -> bytes:
    """Encode PIRX success or a closed native refusal."""
    if isinstance(value, BrokerErrorCode):
        return _PIRX_MAGIC + b"\x01" + _error_byte(value)
    request_id = _identifier(
        value.request_id, label="PIRX request ID", size=_REQUEST_ID_BYTES
    )
    route_id = _identifier(value.route_id, label="PIRX route ID", size=_ROUTE_ID_BYTES)
    status = _status(value.status)
    code = _code(
        value.code,
        required=status in {QueuedCommandStatus.exited, QueuedCommandStatus.signaled},
    )
    suffix = b"" if code is None else bytes((code,))
    return _PIRX_MAGIC + b"\0" + request_id + route_id + bytes((status,)) + suffix


def decode_query_queued_command_reply(frame: object) -> QueuedCommandTerminal:
    """Decode PIRX, retaining non-terminal and unknown states exactly."""
    reader = _frame(frame, _PIRX_MAGIC)
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError("PIRX refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError("PIRX reply tag is invalid")
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES), label="PIRX request ID", size=_REQUEST_ID_BYTES
    )
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRX route ID", size=_ROUTE_ID_BYTES
    )
    try:
        status = QueuedCommandStatus(reader.byte())
    except ValueError as error:
        raise DirectQueuedProtocolError("PIRX status is invalid") from error
    code = _code(
        reader.byte()
        if status in {QueuedCommandStatus.exited, QueuedCommandStatus.signaled}
        else None,
        required=status in {QueuedCommandStatus.exited, QueuedCommandStatus.signaled},
    )
    if not reader.done():
        raise DirectQueuedProtocolError("PIRX reply has trailing bytes")
    return QueuedCommandTerminal(
        request_id=request_id, route_id=route_id, status=status, code=code
    )


def encode_queued_readiness_request(value: QueryQueuedCommandRequest) -> bytes:
    """Encode the same validated receipt tuple for a read-only PIRT query."""
    return b"PIRT\x01" + encode_query_queued_command_request(value)[len(_PIRW_MAGIC) :]


def encode_queued_turn_confirmation(value: QueryQueuedCommandRequest) -> bytes:
    """Confirm once that the original owner received matching TATA success."""
    return b"PITA\x01" + encode_query_queued_command_request(value)[len(_PIRW_MAGIC) :]


def _read_readiness_ids(reader: _Reader, *, label: str) -> tuple[bytes, bytes]:
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError(f"{label} refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError(f"{label} reply tag is invalid")
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES), label=f"{label} request", size=_REQUEST_ID_BYTES
    )
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label=f"{label} route", size=_ROUTE_ID_BYTES
    )
    return request_id, route_id


def encode_queued_readiness_reply(
    value: QueuedCommandReadiness | BrokerErrorCode,
) -> bytes:
    """Encode native readiness without treating it as execution authorization."""
    if isinstance(value, BrokerErrorCode):
        return b"PIRY\x01\1" + _error_byte(value)
    request_id = _identifier(
        value.request_id, label="PIRY request", size=_REQUEST_ID_BYTES
    )
    route_id = _identifier(value.route_id, label="PIRY route", size=_ROUTE_ID_BYTES)
    phase = _phase(value.phase)
    remaining = value.remaining_lifetime_ns
    if type(remaining) is not int or not 0 < remaining < (1 << 64):
        raise DirectQueuedProtocolError("PIRY remaining lifetime is invalid")
    return (
        b"PIRY\x01\0"
        + request_id
        + route_id
        + bytes((phase,))
        + remaining.to_bytes(8, "big")
    )


def decode_queued_readiness_reply(frame: object) -> QueuedCommandReadiness:
    """Decode one bound native phase and its nonrenewing remaining deadline."""
    reader = _frame(frame, b"PIRY\x01")
    request_id, route_id = _read_readiness_ids(reader, label="PIRY")
    try:
        phase = QueuedCommandPhase(reader.byte())
    except ValueError as error:
        raise DirectQueuedProtocolError("PIRY phase is invalid") from error
    remaining = int.from_bytes(reader.take(8), "big")
    if not remaining or not reader.done():
        raise DirectQueuedProtocolError("PIRY lifetime or trailing bytes are invalid")
    return QueuedCommandReadiness(request_id, route_id, phase, remaining)


def decode_queued_turn_confirmation_reply(frame: object) -> tuple[bytes, bytes]:
    """Require one exact PITY echo; this cannot stand in for the prior TATA."""
    reader = _frame(frame, b"PITY\x01")
    result = _read_readiness_ids(reader, label="PITY")
    if not reader.done():
        raise DirectQueuedProtocolError("PITY reply has trailing bytes")
    return result
