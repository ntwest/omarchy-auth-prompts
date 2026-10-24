"""Canonical PRAQ/PRAA v1 packets for a scoped relay's origin preflight.

This module only encodes and decodes the local broker wire format.  It does
not open a socket, identify a process, or decide whether a requester proof is
valid.  The root broker obtains the relay's process and cgroup from the kernel.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

_REQUEST_MAGIC = b"PRAQ\x01"
_RESPONSE_MAGIC = b"PRAA\x01"
_ACTIVATE_OPERATION = 0
_PREFLIGHT_OPERATION = 1
_SUCCESS_TAG = 0
_REFUSAL_TAG = 0xFF
_IDENTIFIER_BYTES = 16
_NONCE_BYTES = 32
_DIGEST_BYTES = 32
_MAX_FRAME_BYTES = 65_536


class OriginRelayProtocolError(ValueError):
    """A PRAQ/PRAA packet is malformed, unsupported, or noncanonical."""


class OriginRelayErrorCode(IntEnum):
    """The closed native broker error set carried by a PRAA refusal."""

    invalid_input = 0
    unsupported_operation = 1
    denied = 2
    expired = 3
    cancelled = 4
    unavailable = 5
    unknown_execution_outcome = 6


class OriginRelayOperation(IntEnum):
    """The two local operations accepted by the scoped relay broker wire."""

    activate = _ACTIVATE_OPERATION
    preflight = _PREFLIGHT_OPERATION


class OriginRelayRefusal(OriginRelayProtocolError):
    """The broker explicitly rejected one origin relay operation."""

    operation: OriginRelayOperation
    code: OriginRelayErrorCode

    def __init__(
        self, operation: OriginRelayOperation, code: OriginRelayErrorCode
    ) -> None:
        super().__init__(f"broker refused origin relay {operation.name}: {code.name}")
        self.operation = operation
        self.code = code


@dataclass(frozen=True, slots=True)
class OriginRelayActivateRequest:
    """Activate the requesting route for this kernel-authenticated scoped child."""

    route_id: bytes


@dataclass(frozen=True, slots=True)
class OriginRelayPreflightRequest:
    """Request a target nonce bound to the child and one invocation digest."""

    request_id: bytes
    invocation_digest: bytes


OriginRelayRequest = OriginRelayActivateRequest | OriginRelayPreflightRequest


@dataclass(frozen=True, slots=True)
class OriginRelayActivateSuccess:
    """The broker confirmed activation of this exact enrolled route."""

    route_id: bytes


@dataclass(frozen=True, slots=True)
class OriginRelayPreflightSuccess:
    """Exact target-issued fields that the requester must bind into its POR."""

    request_id: bytes
    route_id: bytes
    target_nonce: bytes
    target_boot_identity: bytes
    policy_generation: int
    invocation_digest: bytes


OriginRelayReply = OriginRelayActivateSuccess | OriginRelayPreflightSuccess


@dataclass(frozen=True, slots=True)
class _Reader:
    contents: bytes
    offset: int = 0

    def take(self, count: int) -> tuple[bytes, _Reader]:
        if count < 0 or count > len(self.contents) - self.offset:
            raise OriginRelayProtocolError("origin relay packet is truncated")
        end = self.offset + count
        return self.contents[self.offset : end], _Reader(self.contents, end)

    def byte(self) -> tuple[int, _Reader]:
        value, following = self.take(1)
        return value[0], following

    def u32(self) -> tuple[int, _Reader]:
        value, following = self.take(4)
        return int.from_bytes(value, "big"), following

    def u64(self) -> tuple[int, _Reader]:
        value, following = self.take(8)
        return int.from_bytes(value, "big"), following

    def done(self) -> bool:
        return self.offset == len(self.contents)


def _require_bytes(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes):
        raise OriginRelayProtocolError(f"{label} must be bytes")
    return value


def _require_identifier(value: object, *, label: str, size: int) -> bytes:
    identifier = _require_bytes(value, label=label)
    if len(identifier) != size or not any(identifier):
        raise OriginRelayProtocolError(
            f"{label} must be a nonzero {size}-byte identifier"
        )
    return identifier


def _require_digest(value: object) -> bytes:
    digest = _require_bytes(value, label="invocation digest")
    if len(digest) != _DIGEST_BYTES:
        raise OriginRelayProtocolError("invocation digest must have exactly 32 bytes")
    return digest


def _require_boot_identity(value: object) -> bytes:
    identity = _require_bytes(value, label="target boot identity")
    if not identity:
        raise OriginRelayProtocolError("target boot identity must not be empty")
    return identity


def _require_policy_generation(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF
    ):
        raise OriginRelayProtocolError(
            "policy generation is outside the unsigned 64-bit range"
        )
    return value


def _require_frame(frame: object, *, magic: bytes, label: str, minimum: int) -> bytes:
    packet = _require_bytes(frame, label=label)
    if not minimum <= len(packet) <= _MAX_FRAME_BYTES:
        raise OriginRelayProtocolError(f"{label} has an invalid frame length")
    if packet[: len(magic)] != magic:
        raise OriginRelayProtocolError(f"{label} has the wrong magic")
    return packet


def _operation(value: int) -> OriginRelayOperation:
    try:
        return OriginRelayOperation(value)
    except ValueError as error:
        raise OriginRelayProtocolError(
            "origin relay packet has an unsupported operation"
        ) from error


def _require_operation(value: object) -> OriginRelayOperation:
    if not isinstance(value, OriginRelayOperation):
        raise OriginRelayProtocolError(
            "origin relay packet has an unsupported operation"
        )
    return value


def _require_error_code(value: object) -> OriginRelayErrorCode:
    if not isinstance(value, OriginRelayErrorCode):
        raise OriginRelayProtocolError("origin relay refusal has an unknown error code")
    return value


def _bounded(frame: bytes, *, label: str) -> bytes:
    if len(frame) > _MAX_FRAME_BYTES:
        raise OriginRelayProtocolError(f"{label} exceeds the broker byte limit")
    return frame


def encode_origin_relay_request(request: object) -> bytes:
    """Encode one activation or preflight request without opening a transport."""
    if isinstance(request, OriginRelayActivateRequest):
        return _bounded(
            _REQUEST_MAGIC
            + bytes((OriginRelayOperation.activate,))
            + _require_identifier(
                request.route_id, label="route ID", size=_IDENTIFIER_BYTES
            ),
            label="outbound origin relay request",
        )
    if isinstance(request, OriginRelayPreflightRequest):
        return _bounded(
            _REQUEST_MAGIC
            + bytes((OriginRelayOperation.preflight,))
            + _require_identifier(
                request.request_id, label="request ID", size=_IDENTIFIER_BYTES
            )
            + _require_digest(request.invocation_digest),
            label="outbound origin relay request",
        )
    raise OriginRelayProtocolError("origin relay request has an unsupported type")


def decode_origin_relay_request(frame: bytes) -> OriginRelayRequest:
    """Decode one exact PRAQ request after the local transport rejected FDs."""
    packet = _require_frame(
        frame,
        magic=_REQUEST_MAGIC,
        label="origin relay request",
        minimum=len(_REQUEST_MAGIC) + 1,
    )
    operation, reader = _Reader(packet, len(_REQUEST_MAGIC)).byte()
    if _operation(operation) is OriginRelayOperation.activate:
        route_id, reader = reader.take(_IDENTIFIER_BYTES)
        if not reader.done():
            raise OriginRelayProtocolError("origin relay activation has trailing bytes")
        return OriginRelayActivateRequest(
            _require_identifier(route_id, label="route ID", size=_IDENTIFIER_BYTES)
        )
    request_id, reader = reader.take(_IDENTIFIER_BYTES)
    digest, reader = reader.take(_DIGEST_BYTES)
    if not reader.done():
        raise OriginRelayProtocolError("origin relay preflight has trailing bytes")
    return OriginRelayPreflightRequest(
        _require_identifier(request_id, label="request ID", size=_IDENTIFIER_BYTES),
        _require_digest(digest),
    )


def encode_origin_relay_response(reply: object) -> bytes:
    """Encode one exact PRAA success or typed refusal."""
    if isinstance(reply, OriginRelayActivateSuccess):
        return _bounded(
            _RESPONSE_MAGIC
            + bytes((OriginRelayOperation.activate, _SUCCESS_TAG))
            + _require_identifier(
                reply.route_id, label="route ID", size=_IDENTIFIER_BYTES
            ),
            label="outbound origin relay response",
        )
    if isinstance(reply, OriginRelayPreflightSuccess):
        boot_identity = _require_boot_identity(reply.target_boot_identity)
        return _bounded(
            _RESPONSE_MAGIC
            + bytes((OriginRelayOperation.preflight, _SUCCESS_TAG))
            + _require_identifier(
                reply.request_id, label="request ID", size=_IDENTIFIER_BYTES
            )
            + _require_identifier(
                reply.route_id, label="route ID", size=_IDENTIFIER_BYTES
            )
            + _require_identifier(
                reply.target_nonce, label="target nonce", size=_NONCE_BYTES
            )
            + len(boot_identity).to_bytes(4, "big")
            + boot_identity
            + _require_policy_generation(reply.policy_generation).to_bytes(8, "big")
            + _require_digest(reply.invocation_digest),
            label="outbound origin relay response",
        )
    if isinstance(reply, OriginRelayRefusal):
        operation = _require_operation(reply.operation)
        code = _require_error_code(reply.code)
        return _bounded(
            _RESPONSE_MAGIC + bytes((operation, _REFUSAL_TAG, code)),
            label="outbound origin relay response",
        )
    raise OriginRelayProtocolError("origin relay response has an unsupported type")


def decode_origin_relay_response(frame: bytes) -> OriginRelayReply:
    """Decode one exact PRAA reply, raising a typed exception for refusal."""
    packet = _require_frame(
        frame,
        magic=_RESPONSE_MAGIC,
        label="origin relay response",
        minimum=len(_RESPONSE_MAGIC) + 2,
    )
    operation_value, reader = _Reader(packet, len(_RESPONSE_MAGIC)).byte()
    operation = _operation(operation_value)
    tag, reader = reader.byte()
    if tag == _REFUSAL_TAG:
        code_value, reader = reader.byte()
        if not reader.done():
            raise OriginRelayProtocolError("origin relay refusal has trailing bytes")
        try:
            code = OriginRelayErrorCode(code_value)
        except ValueError as error:
            raise OriginRelayProtocolError(
                "origin relay refusal has an unknown error code"
            ) from error
        raise OriginRelayRefusal(operation, code)
    if tag != _SUCCESS_TAG:
        raise OriginRelayProtocolError("origin relay response has an unsupported tag")
    if operation is OriginRelayOperation.activate:
        route_id, reader = reader.take(_IDENTIFIER_BYTES)
        if not reader.done():
            raise OriginRelayProtocolError("origin relay activation has trailing bytes")
        return OriginRelayActivateSuccess(
            _require_identifier(route_id, label="route ID", size=_IDENTIFIER_BYTES)
        )
    request_id, reader = reader.take(_IDENTIFIER_BYTES)
    route_id, reader = reader.take(_IDENTIFIER_BYTES)
    nonce, reader = reader.take(_NONCE_BYTES)
    boot_size, reader = reader.u32()
    if boot_size == 0:
        raise OriginRelayProtocolError("target boot identity must not be empty")
    boot_identity, reader = reader.take(boot_size)
    policy_generation, reader = reader.u64()
    digest, reader = reader.take(_DIGEST_BYTES)
    if not reader.done():
        raise OriginRelayProtocolError(
            "origin relay preflight response has trailing bytes"
        )
    return OriginRelayPreflightSuccess(
        request_id=_require_identifier(
            request_id, label="request ID", size=_IDENTIFIER_BYTES
        ),
        route_id=_require_identifier(
            route_id, label="route ID", size=_IDENTIFIER_BYTES
        ),
        target_nonce=_require_identifier(
            nonce, label="target nonce", size=_NONCE_BYTES
        ),
        target_boot_identity=_require_boot_identity(boot_identity),
        policy_generation=_require_policy_generation(policy_generation),
        invocation_digest=_require_digest(digest),
    )
