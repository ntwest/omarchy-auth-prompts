"""Canonical bounded PIF freshness packets with no transport authority."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

from privilege_protocol_v2 import approval_record_v2_for_challenge
from privilege_target_exchange import (
    TargetAdmissionProbeRequest,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    decode_target_exchange_request,
    decode_target_exchange_response,
    decode_target_prepare_success_tuple,
    encode_target_prepare_success_tuple,
)

_MAX_PACKET_BYTES: Final = 65_536
_BINDING_BYTES: Final = 176
_REQUEST_MAGIC_BY_OPERATION: Final = {
    TargetExchangeOperation.SEAT_BOOT_PROOF: b"PIFB\x01",
    TargetExchangeOperation.SEAT_OBSERVATION: b"PIFO\x01",
    TargetExchangeOperation.ADMISSION_PROBE: b"PIFA\x01",
}
_RESPONSE_MAGIC: Final = b"PIFC\x01"
_RESPONSE_OPERATIONS: Final = frozenset(
    {
        TargetExchangeOperation.CANCEL,
        TargetExchangeOperation.SEAT_BOOT_PROOF,
        TargetExchangeOperation.SEAT_OBSERVATION,
        TargetExchangeOperation.ADMISSION_PROBE,
    }
)


class InboxFreshnessProtocolError(ValueError):
    """A PIF freshness frame is malformed, noncanonical, or cross-bound."""


@dataclass(frozen=True, slots=True)
class InboxBinding:
    """The complete immutable tuple carried by every freshness PIF frame."""

    route_id: bytes
    scope_id: bytes
    inbox_nonce: bytes
    approval_session_nonce: bytes
    request_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class InboxTargetRequest:
    """One canonical PTXQ request for a fixed freshness operation."""

    binding: InboxBinding
    operation: TargetExchangeOperation
    request: bytes


@dataclass(frozen=True, slots=True)
class InboxTargetResponse:
    """One canonical PTXA response for a fixed freshness operation."""

    binding: InboxBinding
    operation: TargetExchangeOperation
    response: bytes


@dataclass(frozen=True, slots=True)
class InboxApprovalEnvelope:
    """The PIFM/PIFD signed challenge bundle for one exact inbox binding."""

    binding: InboxBinding
    challenge: bytes
    origin_record: bytes
    origin_signature: bytes
    requester_broker_pin: bytes


@dataclass(frozen=True, slots=True)
class InboxApprovalReply:
    """The PIFU/PIFR seat approval bundle for one exact inbox binding."""

    binding: InboxBinding
    approval_record: bytes
    approval_signature: bytes


def _nonzero(value: object, *, length: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != length or not any(value):
        raise InboxFreshnessProtocolError(f"inbox freshness {label} is invalid")
    return value


def _binding_bytes(binding: InboxBinding) -> bytes:
    return b"".join(
        (
            _nonzero(binding.route_id, length=16, label="route ID"),
            _nonzero(binding.scope_id, length=16, label="scope ID"),
            _nonzero(binding.inbox_nonce, length=32, label="inbox nonce"),
            _nonzero(
                binding.approval_session_nonce,
                length=32,
                label="approval session nonce",
            ),
            _nonzero(binding.request_id, length=16, label="request ID"),
            _nonzero(
                binding.target_preflight_nonce,
                length=32,
                label="target preflight nonce",
            ),
            _nonzero(binding.challenge_digest, length=32, label="challenge digest"),
        )
    )


def _decode_binding(frame: bytes) -> InboxBinding:
    if len(frame) != _BINDING_BYTES:
        raise InboxFreshnessProtocolError("inbox freshness binding is truncated")
    return InboxBinding(
        route_id=_nonzero(frame[:16], length=16, label="route ID"),
        scope_id=_nonzero(frame[16:32], length=16, label="scope ID"),
        inbox_nonce=_nonzero(frame[32:64], length=32, label="inbox nonce"),
        approval_session_nonce=_nonzero(
            frame[64:96], length=32, label="approval session nonce"
        ),
        request_id=_nonzero(frame[96:112], length=16, label="request ID"),
        target_preflight_nonce=_nonzero(
            frame[112:144], length=32, label="target preflight nonce"
        ),
        challenge_digest=_nonzero(frame[144:176], length=32, label="challenge digest"),
    )


def _blob(value: object) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > _MAX_PACKET_BYTES - 4:
        raise InboxFreshnessProtocolError("inbox freshness target record is invalid")
    return struct.pack(">I", len(value)) + value


def _decode_frame(value: object, *, magic: bytes) -> tuple[InboxBinding, bytes]:
    if not isinstance(value, bytes) or len(value) > _MAX_PACKET_BYTES:
        raise InboxFreshnessProtocolError("inbox freshness frame is invalid")
    if not value.startswith(magic):
        raise InboxFreshnessProtocolError("inbox freshness frame has the wrong magic")
    offset = len(magic)
    binding_end = offset + _BINDING_BYTES
    if len(value) < binding_end + 4:
        raise InboxFreshnessProtocolError("inbox freshness frame is truncated")
    binding = _decode_binding(value[offset:binding_end])
    length = struct.unpack(">I", value[binding_end : binding_end + 4])[0]
    payload_start = binding_end + 4
    if not 0 < length <= _MAX_PACKET_BYTES - payload_start:
        raise InboxFreshnessProtocolError(
            "inbox freshness target record has an invalid length"
        )
    payload_end = payload_start + length
    if payload_end != len(value):
        raise InboxFreshnessProtocolError("inbox freshness frame has trailing bytes")
    return binding, value[payload_start:payload_end]


def _decode_fields(value: bytes, *, count: int) -> tuple[bytes, ...]:
    fields: list[bytes] = []
    offset = 0
    for _ in range(count):
        if offset + 4 > len(value):
            raise InboxFreshnessProtocolError("inbox freshness field is truncated")
        length = struct.unpack(">I", value[offset : offset + 4])[0]
        start = offset + 4
        end = start + length
        if not 0 < length <= _MAX_PACKET_BYTES - start or end > len(value):
            raise InboxFreshnessProtocolError("inbox freshness field is invalid")
        fields.append(value[start:end])
        offset = end
    if offset != len(value):
        raise InboxFreshnessProtocolError("inbox freshness fields have trailing bytes")
    return tuple(fields)


def _envelope(value: InboxApprovalEnvelope, *, magic: bytes) -> bytes:
    _validate_envelope(value)
    return b"".join(
        (
            magic,
            _binding_bytes(value.binding),
            _blob(value.challenge),
            _blob(value.origin_record),
            _blob(value.origin_signature),
            _blob(value.requester_broker_pin),
        )
    )


def _validate_envelope(value: InboxApprovalEnvelope) -> None:
    """Require the PIF challenge field to be the canonical signed PREPARE tuple."""
    _binding_bytes(value.binding)
    try:
        challenge = decode_target_prepare_success_tuple(value.challenge)
        canonical = encode_target_prepare_success_tuple(challenge)
    except TargetExchangeProtocolError as error:
        raise InboxFreshnessProtocolError(
            "inbox approval challenge is invalid"
        ) from error
    if (
        canonical != value.challenge
        or challenge.challenge.request_id != value.binding.request_id
        or challenge.challenge.route_id != value.binding.route_id
        or challenge.challenge.target_preflight_nonce
        != value.binding.target_preflight_nonce
        or approval_record_v2_for_challenge(challenge.challenge).challenge_digest
        != value.binding.challenge_digest
        or challenge.origin_record != value.origin_record
        or challenge.origin_signature != value.origin_signature
        or challenge.origin_signer.value != value.requester_broker_pin
    ):
        raise InboxFreshnessProtocolError("inbox approval challenge changed binding")


def encode_inbox_approval_envelope(value: InboxApprovalEnvelope) -> bytes:
    """Encode F-originated PIFM without any caller-supplied transport identity."""
    return _envelope(value, magic=b"PIFM\x01")


def encode_inbox_approval_delivery(value: InboxApprovalEnvelope) -> bytes:
    """Encode relay-directed PIFD for the same immutable challenge bundle."""
    return _envelope(value, magic=b"PIFD\x01")


def _decode_envelope(value: object, *, magic: bytes) -> InboxApprovalEnvelope:
    if not isinstance(value, bytes) or len(value) < len(magic) + _BINDING_BYTES:
        raise InboxFreshnessProtocolError("inbox approval envelope is invalid")
    if not value.startswith(magic):
        raise InboxFreshnessProtocolError("inbox approval envelope has the wrong magic")
    offset = len(magic)
    binding = _decode_binding(value[offset : offset + _BINDING_BYTES])
    challenge, origin_record, origin_signature, pin = _decode_fields(
        value[offset + _BINDING_BYTES :], count=4
    )
    decoded = InboxApprovalEnvelope(
        binding, challenge, origin_record, origin_signature, pin
    )
    _validate_envelope(decoded)
    if _envelope(decoded, magic=magic) != value:
        raise InboxFreshnessProtocolError("inbox approval envelope is noncanonical")
    return decoded


def decode_inbox_approval_envelope(value: object) -> InboxApprovalEnvelope:
    """Decode only the F-originated PIFM direction."""
    return _decode_envelope(value, magic=b"PIFM\x01")


def decode_inbox_approval_delivery(value: object) -> InboxApprovalEnvelope:
    """Decode only the relay-directed PIFD direction."""
    return _decode_envelope(value, magic=b"PIFD\x01")


def _approval_reply(value: InboxApprovalReply, *, magic: bytes) -> bytes:
    return (
        magic
        + _binding_bytes(value.binding)
        + _blob(value.approval_record)
        + _blob(value.approval_signature)
    )


def encode_inbox_approval_reply(value: InboxApprovalReply) -> bytes:
    """Encode relay-originated PIFU only."""
    return _approval_reply(value, magic=b"PIFU\x01")


def encode_inbox_approval_reply_delivery(value: InboxApprovalReply) -> bytes:
    """Encode F-facing PIFR only."""
    return _approval_reply(value, magic=b"PIFR\x01")


def _decode_approval_reply(value: object, *, magic: bytes) -> InboxApprovalReply:
    if not isinstance(value, bytes) or len(value) < len(magic) + _BINDING_BYTES:
        raise InboxFreshnessProtocolError("inbox approval reply is invalid")
    if not value.startswith(magic):
        raise InboxFreshnessProtocolError("inbox approval reply has the wrong magic")
    offset = len(magic)
    binding = _decode_binding(value[offset : offset + _BINDING_BYTES])
    record, signature = _decode_fields(value[offset + _BINDING_BYTES :], count=2)
    decoded = InboxApprovalReply(binding, record, signature)
    if _approval_reply(decoded, magic=magic) != value:
        raise InboxFreshnessProtocolError("inbox approval reply is noncanonical")
    return decoded


def decode_inbox_approval_reply(value: object) -> InboxApprovalReply:
    """Decode only relay-originated PIFU."""
    return _decode_approval_reply(value, magic=b"PIFU\x01")


def decode_inbox_approval_reply_delivery(value: object) -> InboxApprovalReply:
    """Decode only F-facing PIFR."""
    return _decode_approval_reply(value, magic=b"PIFR\x01")


def _request_operation(
    request: bytes, *, binding: InboxBinding
) -> TargetExchangeOperation:
    try:
        decoded = decode_target_exchange_request(
            request, TargetExchangePacketMetadata()
        )
    except TargetExchangeProtocolError as error:
        raise InboxFreshnessProtocolError("inbox freshness PTXQ is invalid") from error
    encoded_operation = request[5] if len(request) > 5 else -1
    try:
        operation = TargetExchangeOperation(encoded_operation)
    except ValueError as error:
        raise InboxFreshnessProtocolError(
            "inbox freshness PTXQ operation is invalid"
        ) from error
    if not decoded or operation not in _REQUEST_MAGIC_BY_OPERATION:
        raise InboxFreshnessProtocolError(
            "inbox freshness PTXQ operation is not permitted"
        )
    if operation is TargetExchangeOperation.ADMISSION_PROBE and (
        not isinstance(decoded, TargetAdmissionProbeRequest)
        or decoded.request_id != binding.request_id
        or decoded.route_id != binding.route_id
    ):
        raise InboxFreshnessProtocolError(
            "inbox freshness admission probe does not match its binding"
        )
    return operation


def _response_operation(response: bytes) -> TargetExchangeOperation:
    encoded_operation = response[5] if len(response) > 5 else -1
    try:
        operation = TargetExchangeOperation(encoded_operation)
    except ValueError as error:
        raise InboxFreshnessProtocolError(
            "inbox freshness PTXA operation is invalid"
        ) from error
    if operation not in _RESPONSE_OPERATIONS:
        raise InboxFreshnessProtocolError(
            "inbox freshness PTXA operation is not permitted"
        )
    try:
        decode_target_exchange_response(
            response, TargetExchangePacketMetadata(), operation
        )
    except TargetExchangeProtocolError as error:
        raise InboxFreshnessProtocolError("inbox freshness PTXA is invalid") from error
    return operation


def encode_inbox_target_request(value: InboxTargetRequest) -> bytes:
    """Encode PIFB, PIFO, or PIFA with its one allowed canonical PTXQ operation."""
    binding = _binding_bytes(value.binding)
    operation = _request_operation(value.request, binding=value.binding)
    if value.operation is not operation:
        raise InboxFreshnessProtocolError(
            "inbox freshness request operation does not match PTXQ"
        )
    return _REQUEST_MAGIC_BY_OPERATION[operation] + binding + _blob(value.request)


def decode_inbox_target_request(
    value: object, *, expected_binding: InboxBinding | None = None
) -> InboxTargetRequest:
    """Decode one PIF request and reject a valid PTXQ for the wrong PIF tag."""
    if not isinstance(value, bytes) or len(value) < 5:
        raise InboxFreshnessProtocolError("inbox freshness request is invalid")
    magic = value[:5]
    matching = [
        operation
        for operation, candidate_magic in _REQUEST_MAGIC_BY_OPERATION.items()
        if candidate_magic == magic
    ]
    if len(matching) != 1:
        raise InboxFreshnessProtocolError(
            "inbox freshness request has an unknown magic"
        )
    binding, request = _decode_frame(value, magic=magic)
    if expected_binding is not None and binding != expected_binding:
        raise InboxFreshnessProtocolError(
            "inbox freshness request binding does not match"
        )
    operation = _request_operation(request, binding=binding)
    if operation is not matching[0]:
        raise InboxFreshnessProtocolError(
            "inbox freshness request operation does not match PIF"
        )
    decoded = InboxTargetRequest(binding=binding, operation=operation, request=request)
    if encode_inbox_target_request(decoded) != value:
        raise InboxFreshnessProtocolError("inbox freshness request is noncanonical")
    return decoded


def encode_inbox_target_response(value: InboxTargetResponse) -> bytes:
    """Encode PIFC with one permitted canonical PTXA result or refusal."""
    operation = _response_operation(value.response)
    if value.operation is not operation:
        raise InboxFreshnessProtocolError(
            "inbox freshness response operation does not match PTXA"
        )
    return (
        _RESPONSE_MAGIC
        + _binding_bytes(value.binding)
        + bytes((int(operation),))
        + _blob(value.response)
    )


def decode_inbox_target_response(value: object) -> InboxTargetResponse:
    """Decode one PIFC result and require its explicit and embedded operations to agree."""
    if not isinstance(value, bytes) or len(value) > _MAX_PACKET_BYTES:
        raise InboxFreshnessProtocolError("inbox freshness response is invalid")
    if not value.startswith(_RESPONSE_MAGIC):
        raise InboxFreshnessProtocolError(
            "inbox freshness response has the wrong magic"
        )
    binding_start = len(_RESPONSE_MAGIC)
    binding_end = binding_start + _BINDING_BYTES
    if len(value) < binding_end + 5:
        raise InboxFreshnessProtocolError("inbox freshness response is truncated")
    binding = _decode_binding(value[binding_start:binding_end])
    try:
        declared = TargetExchangeOperation(value[binding_end])
    except ValueError as error:
        raise InboxFreshnessProtocolError(
            "inbox freshness response operation is invalid"
        ) from error
    length = struct.unpack(">I", value[binding_end + 1 : binding_end + 5])[0]
    response_start = binding_end + 5
    response_end = response_start + length
    if not 0 < length <= _MAX_PACKET_BYTES - response_start or response_end != len(
        value
    ):
        raise InboxFreshnessProtocolError(
            "inbox freshness response has an invalid length"
        )
    response = value[response_start:response_end]
    operation = _response_operation(response)
    if declared is not operation:
        raise InboxFreshnessProtocolError(
            "inbox freshness response operation does not match PTXA"
        )
    decoded = InboxTargetResponse(
        binding=binding, operation=operation, response=response
    )
    if encode_inbox_target_response(decoded) != value:
        raise InboxFreshnessProtocolError("inbox freshness response is noncanonical")
    return decoded
