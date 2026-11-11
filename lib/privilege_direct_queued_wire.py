"""Canonical PIRO/PIOS and PIPB/PIPV records for direct queued commands.

These structural codecs neither open a broker connection nor verify signatures.
They carry no descriptors and confer no authority.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, final

from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import PublicKey
from privilege_requester_proof_wire import (
    RequesterProofProtocolError,
    decode_invocation_record,
)
from privilege_route_client import BrokerErrorCode
from privilege_target_exchange import (
    TargetExchangeProtocolError,
    decode_origin_proof_record,
    decode_target_prepare_success_tuple,
    encode_target_prepare_success_tuple,
)

if TYPE_CHECKING:
    from privilege_protocol import Invocation
    from privilege_target_exchange import SignedTargetChallenge

_PIRO_MAGIC = b"PIRO\x01"
_PIOS_MAGIC = b"PIOS\x01"
_PIPB_MAGIC = b"PIPB\x01"
_PIPV_MAGIC = b"PIPV\x01"
_PIRN_MAGIC = b"PIRN\x01"
_PIRD_MAGIC = b"PIRD\x01"
_MAX_FRAME_BYTES = 65_536
_MAX_ORIGIN_RECORD_BYTES = 2_048
_MAX_BROKER_PIN_BYTES = 512
_ROUTE_ID_BYTES = 16
_REQUEST_ID_BYTES = 16
_TICKET_BYTES = 32
_NONCE_BYTES = 32
_DIGEST_BYTES = 32
_MAX_SIGNED_I64 = (1 << 63) - 1


class DirectQueuedProtocolError(ValueError):
    """A direct queued command frame is malformed or has mismatched bindings."""


class DirectQueuedRefusal(DirectQueuedProtocolError):
    """The native broker explicitly refused the direct queued operation."""

    code: BrokerErrorCode

    def __init__(self, code: BrokerErrorCode) -> None:
        super().__init__(f"broker refused direct queued operation: {code.value}")
        self.code = code


@dataclass(frozen=True, slots=True)
class QueuedOriginProofRequest:
    """The target-issued preflight notice carried with one queued owner ticket."""

    route_id: bytes
    request_id: bytes
    ticket: bytes
    notice: OriginRelayPreflightSuccess


@dataclass(frozen=True, slots=True)
class QueuedOriginProofSuccess:
    """A canonical POR sidecar returned for the queued original owner."""

    proof: OriginProof
    sidecar: OriginProofSidecar
    requester_broker: PublicKey


@dataclass(frozen=True, slots=True)
class PreparedCommandBinding:
    """The target facts bound to an accepted prepared command."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class ReadQueuedDispatchRequest:
    """A controller's route-bound request for its released queued command."""

    route_id: bytes


class QueuedCommandMode(IntEnum):
    """Whether a queued command terminates locally or needs onward mediation."""

    direct = 0
    onward = 1


@dataclass(frozen=True, slots=True)
class QueuedCommandDispatch:
    """A canonical queued command delivered to its registered controller."""

    request_id: bytes
    ticket: bytes
    route_id: bytes
    invocation: Invocation
    canonical_invocation: bytes
    invocation_digest: bytes
    target_broker_pin: bytes
    requester_broker_pin: bytes
    mode: QueuedCommandMode
    remaining_lifetime_ns: int


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise DirectQueuedProtocolError("direct queued frame is truncated")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def byte(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def field(self, *, maximum: int) -> bytes:
        length = self.u32()
        if not 0 < length <= maximum:
            raise DirectQueuedProtocolError("direct queued field has an invalid length")
        return self.take(length)

    def remaining(self) -> bytes:
        return self.take(len(self._contents) - self._offset)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _identifier(value: object, *, label: str, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise DirectQueuedProtocolError(
            f"{label} is not a nonzero {size}-byte identifier"
        )
    return value


def _fixed_bytes(value: object, *, label: str, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise DirectQueuedProtocolError(f"{label} is not a {size}-byte string")
    return value


def _field(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise DirectQueuedProtocolError(
            f"{label} is not a bounded nonempty byte string"
        )
    return value


def _generation(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF
    ):
        raise DirectQueuedProtocolError("target policy generation is outside uint64")
    return value


def _remaining_lifetime(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= _MAX_SIGNED_I64
    ):
        raise DirectQueuedProtocolError(
            "queued command remaining lifetime is outside signed int64"
        )
    return value


def _queued_mode(value: object) -> QueuedCommandMode:
    if not isinstance(value, QueuedCommandMode):
        raise DirectQueuedProtocolError("queued command mode is invalid")
    return value


def _frame(frame: object, magic: bytes) -> _Reader:
    if (
        not isinstance(frame, bytes)
        or not len(magic) < len(frame) <= _MAX_FRAME_BYTES
        or not frame.startswith(magic)
    ):
        raise DirectQueuedProtocolError(
            "direct queued frame has the wrong header or length"
        )
    return _Reader(frame[len(magic) :])


def _complete(contents: bytes, *, label: str) -> bytes:
    if len(contents) > _MAX_FRAME_BYTES:
        raise DirectQueuedProtocolError(
            f"{label} exceeds the direct queued frame bound"
        )
    return contents


def _error_byte(code: BrokerErrorCode) -> bytes:
    try:
        return bytes((list(BrokerErrorCode).index(code),))
    except ValueError as error:
        raise DirectQueuedProtocolError(
            "direct queued refusal code is invalid"
        ) from error


def _decode_error(reader: _Reader) -> BrokerErrorCode:
    try:
        return list(BrokerErrorCode)[reader.byte()]
    except IndexError as error:
        raise DirectQueuedProtocolError(
            "direct queued refusal code is invalid"
        ) from error


def encode_queued_origin_proof_request(value: QueuedOriginProofRequest) -> bytes:
    """Encode PIRO without opening a socket or verifying the resulting POR."""
    route_id = _identifier(value.route_id, label="PIRO route ID", size=_ROUTE_ID_BYTES)
    request_id = _identifier(
        value.request_id, label="PIRO request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(value.ticket, label="PIRO ticket", size=_TICKET_BYTES)
    nonce = _identifier(
        value.notice.target_nonce, label="PIRO target nonce", size=_NONCE_BYTES
    )
    boot_identity = _fixed_bytes(
        value.notice.target_boot_identity,
        label="PIRO target boot identity",
        size=_NONCE_BYTES,
    )
    generation = _generation(value.notice.policy_generation)
    digest = _identifier(
        value.notice.invocation_digest,
        label="PIRO invocation digest",
        size=_DIGEST_BYTES,
    )
    if value.notice.route_id != route_id or value.notice.request_id != request_id:
        raise DirectQueuedProtocolError("PIRO outer and notice identifiers differ")
    return _complete(
        b"".join(
            (
                _PIRO_MAGIC,
                route_id,
                request_id,
                ticket,
                nonce,
                len(boot_identity).to_bytes(4, "big"),
                boot_identity,
                generation.to_bytes(8, "big"),
                digest,
            )
        ),
        label="PIRO request",
    )


def decode_queued_origin_proof_request(frame: object) -> QueuedOriginProofRequest:
    """Decode one complete canonical PIRO request."""
    reader = _frame(frame, _PIRO_MAGIC)
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRO route ID", size=_ROUTE_ID_BYTES
    )
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES),
        label="PIRO request ID",
        size=_REQUEST_ID_BYTES,
    )
    ticket = _identifier(
        reader.take(_TICKET_BYTES), label="PIRO ticket", size=_TICKET_BYTES
    )
    nonce = _identifier(
        reader.take(_NONCE_BYTES), label="PIRO target nonce", size=_NONCE_BYTES
    )
    boot_identity = _fixed_bytes(
        reader.field(maximum=_NONCE_BYTES),
        label="PIRO target boot identity",
        size=_NONCE_BYTES,
    )
    generation = _generation(reader.u64())
    digest = _identifier(
        reader.take(_DIGEST_BYTES),
        label="PIRO invocation digest",
        size=_DIGEST_BYTES,
    )
    if not reader.done():
        raise DirectQueuedProtocolError("PIRO request has trailing bytes")
    return QueuedOriginProofRequest(
        route_id=route_id,
        request_id=request_id,
        ticket=ticket,
        notice=OriginRelayPreflightSuccess(
            request_id=request_id,
            route_id=route_id,
            target_nonce=nonce,
            target_boot_identity=boot_identity,
            policy_generation=generation,
            invocation_digest=digest,
        ),
    )


def encode_queued_origin_proof_reply(
    value: QueuedOriginProofSuccess | BrokerErrorCode,
) -> bytes:
    """Encode PIOS while preserving the unverified canonical POR sidecar."""
    if isinstance(value, BrokerErrorCode):
        return _PIOS_MAGIC + b"\x01" + _error_byte(value)
    record = _field(
        value.sidecar.record, label="PIOS POR record", maximum=_MAX_ORIGIN_RECORD_BYTES
    )
    signature = _field(
        value.sidecar.signature, label="PIOS POR signature", maximum=_MAX_FRAME_BYTES
    )
    pin = _field(
        value.requester_broker.value,
        label="PIOS requester broker pin",
        maximum=_MAX_BROKER_PIN_BYTES,
    )
    try:
        proof = decode_origin_proof_record(record)
    except TargetExchangeProtocolError as error:
        raise DirectQueuedProtocolError("PIOS POR record is invalid") from error
    if proof != value.proof or proof.requester_broker != value.requester_broker:
        raise DirectQueuedProtocolError("PIOS POR fields do not match the outer pin")
    return _complete(
        b"".join(
            (
                _PIOS_MAGIC,
                b"\0",
                len(record).to_bytes(4, "big"),
                record,
                len(signature).to_bytes(4, "big"),
                signature,
                len(pin).to_bytes(4, "big"),
                pin,
            )
        ),
        label="PIOS reply",
    )


def decode_queued_origin_proof_reply(frame: object) -> QueuedOriginProofSuccess:
    """Decode PIOS, raising a typed refusal without verifying its signature."""
    reader = _frame(frame, _PIOS_MAGIC)
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError("PIOS refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError("PIOS reply tag is invalid")
    record = reader.field(maximum=_MAX_ORIGIN_RECORD_BYTES)
    signature = reader.field(maximum=_MAX_FRAME_BYTES)
    pin = reader.field(maximum=_MAX_BROKER_PIN_BYTES)
    if not reader.done():
        raise DirectQueuedProtocolError("PIOS reply has trailing bytes")
    try:
        proof = decode_origin_proof_record(record)
    except TargetExchangeProtocolError as error:
        raise DirectQueuedProtocolError("PIOS POR record is invalid") from error
    requester_broker = PublicKey(pin)
    if proof.requester_broker != requester_broker:
        raise DirectQueuedProtocolError(
            "PIOS POR requester broker does not match outer pin"
        )
    return QueuedOriginProofSuccess(
        proof=proof,
        sidecar=OriginProofSidecar(record=record, signature=signature),
        requester_broker=requester_broker,
    )


def encode_direct_queued_prepare_bind_request(
    route_id: bytes,
    request_id: bytes,
    ticket: bytes,
    challenge: SignedTargetChallenge,
) -> bytes:
    """Encode PIPB with the exact public signed-PREPARE tuple."""
    outer_route = _identifier(route_id, label="PIPB route ID", size=_ROUTE_ID_BYTES)
    outer_request = _identifier(
        request_id, label="PIPB request ID", size=_REQUEST_ID_BYTES
    )
    queue_ticket = _identifier(ticket, label="PIPB ticket", size=_TICKET_BYTES)
    try:
        tuple_body = encode_target_prepare_success_tuple(challenge)
    except TargetExchangeProtocolError as error:
        raise DirectQueuedProtocolError(
            "PIPB signed PREPARE tuple is invalid"
        ) from error
    if (
        challenge.challenge.route_id != outer_route
        or challenge.challenge.request_id != outer_request
    ):
        raise DirectQueuedProtocolError("PIPB outer identifiers do not match challenge")
    return _complete(
        _PIPB_MAGIC + outer_route + outer_request + queue_ticket + tuple_body,
        label="PIPB request",
    )


def decode_direct_queued_prepare_bind_request(
    frame: object,
) -> tuple[bytes, bytes, bytes, SignedTargetChallenge]:
    """Decode one complete PIPB request and its public signed-PREPARE tuple."""
    reader = _frame(frame, _PIPB_MAGIC)
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIPB route ID", size=_ROUTE_ID_BYTES
    )
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES),
        label="PIPB request ID",
        size=_REQUEST_ID_BYTES,
    )
    ticket = _identifier(
        reader.take(_TICKET_BYTES), label="PIPB ticket", size=_TICKET_BYTES
    )
    try:
        challenge = decode_target_prepare_success_tuple(reader.remaining())
    except TargetExchangeProtocolError as error:
        raise DirectQueuedProtocolError(
            "PIPB signed PREPARE tuple is invalid"
        ) from error
    if (
        challenge.challenge.route_id != route_id
        or challenge.challenge.request_id != request_id
    ):
        raise DirectQueuedProtocolError("PIPB outer identifiers do not match challenge")
    return route_id, request_id, ticket, challenge


def encode_direct_queued_prepare_bind_reply(
    value: PreparedCommandBinding | BrokerErrorCode,
) -> bytes:
    """Encode PIPV without comparing the binding to a local prepared challenge."""
    if isinstance(value, BrokerErrorCode):
        return _PIPV_MAGIC + b"\x01" + _error_byte(value)
    request_id = _identifier(
        value.request_id, label="PIPV request ID", size=_REQUEST_ID_BYTES
    )
    route_id = _identifier(value.route_id, label="PIPV route ID", size=_ROUTE_ID_BYTES)
    nonce = _identifier(
        value.target_preflight_nonce, label="PIPV target nonce", size=_NONCE_BYTES
    )
    digest = _identifier(
        value.challenge_digest, label="PIPV challenge digest", size=_DIGEST_BYTES
    )
    return _complete(
        _PIPV_MAGIC + b"\0" + request_id + route_id + nonce + digest,
        label="PIPV reply",
    )


def decode_direct_queued_prepare_bind_reply(frame: object) -> PreparedCommandBinding:
    """Decode PIPV, raising a typed refusal rather than a partial success."""
    reader = _frame(frame, _PIPV_MAGIC)
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError("PIPV refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError("PIPV reply tag is invalid")
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES),
        label="PIPV request ID",
        size=_REQUEST_ID_BYTES,
    )
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIPV route ID", size=_ROUTE_ID_BYTES
    )
    nonce = _identifier(
        reader.take(_NONCE_BYTES), label="PIPV target nonce", size=_NONCE_BYTES
    )
    digest = _identifier(
        reader.take(_DIGEST_BYTES), label="PIPV challenge digest", size=_DIGEST_BYTES
    )
    if not reader.done():
        raise DirectQueuedProtocolError("PIPV reply has trailing bytes")
    return PreparedCommandBinding(
        request_id=request_id,
        route_id=route_id,
        target_preflight_nonce=nonce,
        challenge_digest=digest,
    )


def encode_read_queued_dispatch_request(value: ReadQueuedDispatchRequest) -> bytes:
    """Encode PIRN without opening a controller or Broker connection."""
    route_id = _identifier(value.route_id, label="PIRN route ID", size=_ROUTE_ID_BYTES)
    return _PIRN_MAGIC + route_id


def decode_read_queued_dispatch_request(frame: object) -> ReadQueuedDispatchRequest:
    """Decode one complete route-bound PIRN request."""
    reader = _frame(frame, _PIRN_MAGIC)
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRN route ID", size=_ROUTE_ID_BYTES
    )
    if not reader.done():
        raise DirectQueuedProtocolError("PIRN request has trailing bytes")
    return ReadQueuedDispatchRequest(route_id=route_id)


def encode_read_queued_dispatch_reply(
    value: QueuedCommandDispatch | BrokerErrorCode,
) -> bytes:
    """Encode PIRD structurally without deciding whether its digest is trustworthy."""
    if isinstance(value, BrokerErrorCode):
        return _PIRD_MAGIC + b"\x01" + _error_byte(value)
    request_id = _identifier(
        value.request_id, label="PIRD request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(value.ticket, label="PIRD ticket", size=_TICKET_BYTES)
    route_id = _identifier(value.route_id, label="PIRD route ID", size=_ROUTE_ID_BYTES)
    canonical_invocation = _field(
        value.canonical_invocation,
        label="PIRD canonical invocation",
        maximum=_MAX_FRAME_BYTES,
    )
    try:
        invocation = decode_invocation_record(canonical_invocation)
    except RequesterProofProtocolError as error:
        raise DirectQueuedProtocolError("PIRD invocation is invalid") from error
    if invocation != value.invocation:
        raise DirectQueuedProtocolError("PIRD invocation does not match its canonical record")
    digest = _identifier(
        value.invocation_digest, label="PIRD invocation digest", size=_DIGEST_BYTES
    )
    target_pin = _field(
        value.target_broker_pin,
        label="PIRD target broker pin",
        maximum=_MAX_BROKER_PIN_BYTES,
    )
    requester_pin = _field(
        value.requester_broker_pin,
        label="PIRD requester broker pin",
        maximum=_MAX_BROKER_PIN_BYTES,
    )
    mode = _queued_mode(value.mode)
    remaining_lifetime = _remaining_lifetime(value.remaining_lifetime_ns)
    return _complete(
        b"".join(
            (
                _PIRD_MAGIC,
                b"\0",
                request_id,
                ticket,
                route_id,
                len(canonical_invocation).to_bytes(4, "big"),
                canonical_invocation,
                digest,
                len(target_pin).to_bytes(4, "big"),
                target_pin,
                len(requester_pin).to_bytes(4, "big"),
                requester_pin,
                bytes((mode,)),
                remaining_lifetime.to_bytes(8, "big"),
            )
        ),
        label="PIRD reply",
    )


def decode_read_queued_dispatch_reply(frame: object) -> QueuedCommandDispatch:
    """Decode PIRD or raise its typed native refusal without binding the digest."""
    reader = _frame(frame, _PIRD_MAGIC)
    tag = reader.byte()
    if tag == 1:
        code = _decode_error(reader)
        if not reader.done():
            raise DirectQueuedProtocolError("PIRD refusal has trailing bytes")
        raise DirectQueuedRefusal(code)
    if tag != 0:
        raise DirectQueuedProtocolError("PIRD reply tag is invalid")
    request_id = _identifier(
        reader.take(_REQUEST_ID_BYTES), label="PIRD request ID", size=_REQUEST_ID_BYTES
    )
    ticket = _identifier(reader.take(_TICKET_BYTES), label="PIRD ticket", size=_TICKET_BYTES)
    route_id = _identifier(
        reader.take(_ROUTE_ID_BYTES), label="PIRD route ID", size=_ROUTE_ID_BYTES
    )
    canonical_invocation = reader.field(maximum=_MAX_FRAME_BYTES)
    try:
        invocation = decode_invocation_record(canonical_invocation)
    except RequesterProofProtocolError as error:
        raise DirectQueuedProtocolError("PIRD invocation is invalid") from error
    digest = _identifier(
        reader.take(_DIGEST_BYTES), label="PIRD invocation digest", size=_DIGEST_BYTES
    )
    target_pin = reader.field(maximum=_MAX_BROKER_PIN_BYTES)
    requester_pin = reader.field(maximum=_MAX_BROKER_PIN_BYTES)
    try:
        mode = QueuedCommandMode(reader.byte())
    except ValueError as error:
        raise DirectQueuedProtocolError("PIRD command mode is invalid") from error
    remaining_lifetime = _remaining_lifetime(reader.u64())
    if not reader.done():
        raise DirectQueuedProtocolError("PIRD reply has trailing bytes")
    return QueuedCommandDispatch(
        request_id=request_id,
        ticket=ticket,
        route_id=route_id,
        invocation=invocation,
        canonical_invocation=canonical_invocation,
        invocation_digest=digest,
        target_broker_pin=target_pin,
        requester_broker_pin=requester_pin,
        mode=mode,
        remaining_lifetime_ns=remaining_lifetime,
    )
