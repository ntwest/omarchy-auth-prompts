"""Canonical, route-only PRPC v1 packets over an already authenticated transport.

This module has no socket, SSH, process, or retry logic.  Its caller supplies one
authenticated packet exchange, then decides how a received broker refusal is
presented.  Status recovery is intentionally outside this route codec.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Protocol, final

_REQUEST_MAGIC = b"PRPC\x01"
_RESPONSE_MAGIC = b"PRPS\x01"
_HEADER_BYTES = len(_REQUEST_MAGIC) + 1
_LENGTH_BYTES = 4
_ROUTE_ID_BYTES = 16
_SCOPE_ID_BYTES = 16
_LIFETIME_BYTES = 8
_MAX_FRAME_BYTES = 65_536
_MAX_ARGUMENTS = 64
_MAX_ARGUMENT_BYTES = 4_096
_MAX_ARGUMENT_BYTES_TOTAL = 16_384
_MAX_ACTIVE_ROUTES = 8
_MAX_SIGNED_I64 = (1 << 63) - 1


class RouteProtocolError(ValueError):
    """A caller request or broker route frame is malformed or unbound."""


class BrokerErrorCode(StrEnum):
    """The closed native broker error set encoded by the PRPS route reply."""

    invalid_input = "invalid_input"
    unsupported_operation = "unsupported_operation"
    denied = "denied"
    expired = "expired"
    cancelled = "cancelled"
    unavailable = "unavailable"
    unknown_execution_outcome = "unknown_execution_outcome"


class BrokerRouteRefusal(RouteProtocolError):
    """The broker explicitly refused one route operation; callers must not retry it."""

    code: BrokerErrorCode

    def __init__(self, code: BrokerErrorCode) -> None:
        super().__init__(f"broker refused route operation: {code.value}")
        self.code = code


# One trailing byte on an open narrows the lease to the selected key. Absent means the route set.
_OPEN_SELECTED_ONLY = b"\x01"


class _Operation(IntEnum):
    open = 1
    launch = 2
    classify = 3
    list = 7
    close = 9


@dataclass(frozen=True, slots=True)
class OpenRoute:
    """Open a finite route for one selected enrolled hardware key."""

    route_id: bytes
    requested_lifetime_ns: int
    selected_key: bytes
    only_selected_key: bool = False


@dataclass(frozen=True, slots=True)
class LaunchRoute:
    """Launch one new unprivileged requester tree inside a route."""

    route_id: bytes
    argv: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class RouteLease:
    """A bounded broker route lease returned by open, list, or close."""

    route_id: bytes
    remaining_lifetime_ns: int
    selected_key: bytes


@dataclass(frozen=True, slots=True)
class RouteScope:
    """A newly created scoped requester tree returned by launch."""

    route_id: bytes
    scope_id: bytes
    remaining_lifetime_ns: int


class RouteDisposition(StrEnum):
    """The broker's lifecycle classification for the kernel-authenticated caller."""

    local = "local"
    remote = "remote"
    refuse = "refuse"


@dataclass(frozen=True, slots=True)
class RouteClassification:
    """A local, remote-bound, or refused scope classification."""

    disposition: RouteDisposition
    route_id: bytes | None


class PacketExchange(Protocol):
    """One authenticated packet exchange with no reconnect or retry behavior."""

    def exchange(self, message: bytes) -> bytes:
        """Return exactly one PRPS frame for one supplied PRPC request."""
        ...


def _require_identifier(value: bytes, *, label: str) -> None:
    if len(value) != _ROUTE_ID_BYTES:
        raise RouteProtocolError(f"{label} must have exactly {_ROUTE_ID_BYTES} bytes")


def _require_field(value: bytes, *, label: str) -> None:
    if not value or len(value) > _MAX_FRAME_BYTES or b"\0" in value:
        raise RouteProtocolError(f"{label} is not a bounded non-NUL field")


def _encode_u32(value: int, *, label: str) -> bytes:
    if not 0 <= value <= 0xFFFF_FFFF:
        raise RouteProtocolError(f"{label} is outside the unsigned 32-bit range")
    return value.to_bytes(4, "big")


def _encode_u64(value: int, *, label: str) -> bytes:
    if not 0 <= value <= _MAX_SIGNED_I64:
        raise RouteProtocolError(f"{label} is outside the signed 64-bit range")
    return value.to_bytes(8, "big")


def _encode_field(value: bytes, *, label: str) -> bytes:
    _require_field(value, label=label)
    return _encode_u32(len(value), label=f"{label} length") + value


def _request_prefix(operation: _Operation) -> bytes:
    return _REQUEST_MAGIC + bytes((operation,))


def _bounded_request_frame(frame: bytes) -> bytes:
    if not 0 < len(frame) <= _MAX_FRAME_BYTES:
        raise RouteProtocolError("outbound PRPC frame exceeds the broker byte limit")
    return frame


def encode_open(request: OpenRoute) -> bytes:
    """Encode the native broker's open request without making a transport call."""
    _require_identifier(request.route_id, label="route ID")
    if request.requested_lifetime_ns <= 0:
        raise RouteProtocolError("requested lifetime must be positive")
    return _bounded_request_frame(
        _request_prefix(_Operation.open)
        + request.route_id
        + _encode_u64(request.requested_lifetime_ns, label="requested lifetime")
        + _encode_field(request.selected_key, label="selected key")
        + (_OPEN_SELECTED_ONLY if request.only_selected_key else b"")
    )


def encode_launch(request: LaunchRoute) -> bytes:
    """Encode a bounded argv without joining it into a shell command."""
    _require_identifier(request.route_id, label="route ID")
    if not request.argv or len(request.argv) > _MAX_ARGUMENTS:
        raise RouteProtocolError("launch argv has an invalid argument count")
    aggregate = 0
    encoded = bytearray(_request_prefix(_Operation.launch) + request.route_id)
    encoded.extend(_encode_u32(len(request.argv), label="argument count"))
    for index, argument in enumerate(request.argv):
        if len(argument) > _MAX_ARGUMENT_BYTES:
            raise RouteProtocolError(
                f"argument {index} exceeds {_MAX_ARGUMENT_BYTES} bytes"
            )
        aggregate += len(argument)
        if aggregate > _MAX_ARGUMENT_BYTES_TOTAL:
            raise RouteProtocolError("launch argv exceeds the aggregate byte limit")
        encoded.extend(_encode_field(argument, label=f"argument {index}"))
    return _bounded_request_frame(bytes(encoded))


def _encode_identifier_request(operation: _Operation, route_id: bytes) -> bytes:
    _require_identifier(route_id, label="route ID")
    return _bounded_request_frame(_request_prefix(operation) + route_id)


@dataclass(frozen=True, slots=True)
class _FrameReader:
    contents: bytes
    offset: int = 0

    def remaining(self) -> int:
        return len(self.contents) - self.offset

    def take(self, count: int) -> tuple[bytes, _FrameReader]:
        if count < 0 or count > self.remaining():
            raise RouteProtocolError("broker frame ended before a required field")
        end = self.offset + count
        return self.contents[self.offset : end], _FrameReader(self.contents, end)

    def u32(self) -> tuple[int, _FrameReader]:
        raw, following = self.take(4)
        return int.from_bytes(raw, "big"), following

    def u64(self) -> tuple[int, _FrameReader]:
        raw, following = self.take(8)
        value = int.from_bytes(raw, "big")
        if value > _MAX_SIGNED_I64:
            raise RouteProtocolError("broker lifetime exceeds the signed 64-bit range")
        return value, following

    def field(self, *, label: str) -> tuple[bytes, _FrameReader]:
        count, following = self.u32()
        if count == 0 or count > _MAX_FRAME_BYTES:
            raise RouteProtocolError(f"broker {label} has an invalid length")
        value, following = following.take(count)
        _require_field(value, label=f"broker {label}")
        return value, following


def _decode_reply(frame: bytes, *, expected: _Operation) -> bytes:
    if not _HEADER_BYTES + _LENGTH_BYTES <= len(frame) <= _MAX_FRAME_BYTES:
        raise RouteProtocolError("broker reply has an invalid frame length")
    if frame[: len(_RESPONSE_MAGIC)] != _RESPONSE_MAGIC:
        raise RouteProtocolError("broker reply has the wrong magic")
    if frame[len(_RESPONSE_MAGIC)] != expected:
        raise RouteProtocolError("broker reply has a different operation")
    reader = _FrameReader(frame, _HEADER_BYTES)
    length, reader = reader.u32()
    if length != reader.remaining():
        raise RouteProtocolError("broker reply payload length is not canonical")
    payload, following = reader.take(length)
    if following.remaining() != 0:
        raise RouteProtocolError("broker reply has trailing bytes")
    if len(payload) == 2 and payload[0] == 0xFF:
        try:
            code = BrokerErrorCode(list(BrokerErrorCode)[payload[1]])
        except (IndexError, ValueError) as error:
            raise RouteProtocolError(
                "broker reply has an unknown error code"
            ) from error
        raise BrokerRouteRefusal(code)
    return payload


def _decode_lease(payload: bytes, *, closed: bool) -> RouteLease:
    reader = _FrameReader(payload)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    lifetime, reader = reader.u64()
    selected_key, reader = reader.field(label="selected key")
    if reader.remaining() != 0 or (closed and lifetime != 0):
        raise RouteProtocolError("broker route lease is not canonical")
    return RouteLease(
        route_id, remaining_lifetime_ns=lifetime, selected_key=selected_key
    )


def _decode_scope(payload: bytes) -> RouteScope:
    reader = _FrameReader(payload)
    route_id, reader = reader.take(_ROUTE_ID_BYTES)
    scope_id, reader = reader.take(_SCOPE_ID_BYTES)
    lifetime, reader = reader.u64()
    if reader.remaining() != 0:
        raise RouteProtocolError("broker scope reply has trailing bytes")
    return RouteScope(route_id, scope_id=scope_id, remaining_lifetime_ns=lifetime)


def _decode_classification(payload: bytes) -> RouteClassification:
    reader = _FrameReader(payload)
    disposition, reader = reader.take(1)
    if disposition == b"\x00" and reader.remaining() == 0:
        return RouteClassification(RouteDisposition.local, None)
    if disposition == b"\x01":
        route_id, reader = reader.take(_ROUTE_ID_BYTES)
        if reader.remaining() == 0:
            return RouteClassification(RouteDisposition.remote, route_id)
    if disposition == b"\x02":
        if reader.remaining() == 0:
            return RouteClassification(RouteDisposition.refuse, None)
        route_id, reader = reader.take(_ROUTE_ID_BYTES)
        if reader.remaining() == 0:
            return RouteClassification(RouteDisposition.refuse, route_id)
    raise RouteProtocolError("broker scope classification is not canonical")


def _decode_list(payload: bytes) -> tuple[RouteLease, ...]:
    reader = _FrameReader(payload)
    count, reader = reader.u32()
    if count > _MAX_ACTIVE_ROUTES:
        raise RouteProtocolError("broker route list exceeds its maximum length")
    leases: list[RouteLease] = []
    for _ in range(count):
        route_id, reader = reader.take(_ROUTE_ID_BYTES)
        lifetime, reader = reader.u64()
        selected_key, reader = reader.field(label="selected key")
        leases.append(
            RouteLease(
                route_id, remaining_lifetime_ns=lifetime, selected_key=selected_key
            )
        )
    if reader.remaining() != 0:
        raise RouteProtocolError("broker route list has trailing bytes")
    return tuple(leases)


@final
class RouteClient:
    """Route operations over an injected authenticated packet exchange, exactly once each."""

    def __init__(self, *, transport: PacketExchange) -> None:
        self._transport = transport

    def open(self, request: OpenRoute) -> RouteLease:
        """Open a finite route and bind the returned lease to the requested route ID."""
        reply = _decode_lease(
            _decode_reply(
                self._transport.exchange(encode_open(request)), expected=_Operation.open
            ),
            closed=False,
        )
        if reply.route_id != request.route_id:
            raise RouteProtocolError("broker open reply names a different route")
        return reply

    def launch(self, request: LaunchRoute) -> RouteScope:
        """Launch a fresh requester tree and bind its returned scope to the route ID."""
        reply = _decode_scope(
            _decode_reply(
                self._transport.exchange(encode_launch(request)),
                expected=_Operation.launch,
            )
        )
        if reply.route_id != request.route_id:
            raise RouteProtocolError("broker launch reply names a different route")
        return reply

    def classify(self) -> RouteClassification:
        """Classify this kernel-authenticated caller without local fallback behavior."""
        return _decode_classification(
            _decode_reply(
                self._transport.exchange(_request_prefix(_Operation.classify)),
                expected=_Operation.classify,
            )
        )

    def list_routes(self) -> tuple[RouteLease, ...]:
        """List at most the broker-defined maximum number of route leases."""
        return _decode_list(
            _decode_reply(
                self._transport.exchange(_request_prefix(_Operation.list)),
                expected=_Operation.list,
            )
        )

    def close(self, route_id: bytes) -> RouteLease:
        """Close a route and require the broker to return that exact closed route."""
        reply = _decode_lease(
            _decode_reply(
                self._transport.exchange(
                    _encode_identifier_request(_Operation.close, route_id)
                ),
                expected=_Operation.close,
            ),
            closed=True,
        )
        if reply.route_id != route_id:
            raise RouteProtocolError("broker close reply names a different route")
        return reply
