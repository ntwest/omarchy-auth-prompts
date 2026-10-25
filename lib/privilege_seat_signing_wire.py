"""Canonical SSQ1/SSA1 packets for the inactive root seat-signing service."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import final

from privilege_protocol import MAX_FRAME_BYTES
from privilege_seat_wire import (
    SeatFreshnessChallenge,
    SeatWireProtocolError,
    SignedSeatBootProof,
    SignedSeatObservation,
    decode_seat_boot_proof_record,
    decode_seat_freshness_challenge,
    decode_seat_observation_record,
    encode_seat_boot_proof_record,
    encode_seat_freshness_challenge,
    encode_seat_observation_record,
)

_REQUEST_MAGIC = b"SSQ\x01"
_RESPONSE_MAGIC = b"SSA\x01"
_SUCCESS_TAG = 0
_REFUSAL_TAG = 0xFF
_MAX_BOOT_PROOF_BYTES = 4_096
_MAX_OBSERVATION_BYTES = 2_048
_MAX_FRESHNESS_BYTES = 4_096


class SeatSigningProtocolError(ValueError):
    """An SSQ1 or SSA1 packet is malformed, unsafe, or noncanonical."""


class SeatSigningOperation(IntEnum):
    """The closed request operations of the root signing socket."""

    BOOT_PROOF = 1
    OBSERVATION = 2


class SeatSigningError(IntEnum):
    """The native Error values allowed in an operation-bound SSA refusal."""

    INVALID_INPUT = 0
    UNSUPPORTED_OPERATION = 1
    DENIED = 2
    EXPIRED = 3
    CANCELLED = 4
    UNAVAILABLE = 5
    UNKNOWN_EXECUTION_OUTCOME = 6


@dataclass(frozen=True, slots=True)
class SeatSigningMetadata:
    """Kernel packet facts that the decoder must require from its transport."""

    file_descriptors: int = 0
    packet_truncated: bool = False
    control_truncated: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.file_descriptors, bool) or self.file_descriptors < 0:
            raise SeatSigningProtocolError("seat signing packet metadata is invalid")


_CLEAN_METADATA = SeatSigningMetadata()


@dataclass(frozen=True, slots=True)
class SeatSigningBootProofRequest:
    """Exact signed target challenge bytes for one requested SBP signature."""

    target_challenge_record: bytes
    target_challenge_signature: bytes


@dataclass(frozen=True, slots=True)
class SeatSigningObservationRequest:
    """One target-issued SOFQ request for a retained verified exchange."""

    challenge: SeatFreshnessChallenge


type SeatSigningRequest = SeatSigningBootProofRequest | SeatSigningObservationRequest


@dataclass(frozen=True, slots=True)
class SeatSigningBootProofSuccess:
    """One canonical signed seat boot proof."""

    proof: SignedSeatBootProof


@dataclass(frozen=True, slots=True)
class SeatSigningObservationSuccess:
    """One canonical signed unlocked seat observation."""

    observation: SignedSeatObservation


@dataclass(frozen=True, slots=True)
class SeatSigningRefusal:
    """A root service refusal bound to the requested signing operation."""

    operation: SeatSigningOperation
    error: SeatSigningError


type SeatSigningResponse = (
    SeatSigningBootProofSuccess | SeatSigningObservationSuccess | SeatSigningRefusal
)


@final
class _Reader:
    def __init__(self, packet: bytes) -> None:
        self._packet = packet
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._packet) - self._offset:
            raise SeatSigningProtocolError("seat signing packet is truncated")
        end = self._offset + count
        value = self._packet[self._offset : end]
        self._offset = end
        return value

    def byte(self) -> int:
        return self.take(1)[0]

    def field(self, *, maximum: int) -> bytes:
        length = int.from_bytes(self.take(4), "big")
        if not 0 < length <= maximum:
            raise SeatSigningProtocolError("seat signing field has an invalid length")
        return self.take(length)

    def done(self) -> bool:
        return self._offset == len(self._packet)


def _field(value: object, *, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= maximum:
        raise SeatSigningProtocolError(
            "seat signing field is not bounded nonempty bytes"
        )
    return len(value).to_bytes(4, "big") + value


def _metadata_is_safe(metadata: SeatSigningMetadata) -> bool:
    return (
        metadata.file_descriptors == 0
        and not metadata.packet_truncated
        and not metadata.control_truncated
    )


def _packet(packet: object, *, magic: bytes) -> _Reader:
    if (
        not isinstance(packet, bytes)
        or not len(magic) + 1 <= len(packet) <= MAX_FRAME_BYTES
    ):
        raise SeatSigningProtocolError("seat signing packet has an invalid length")
    reader = _Reader(packet)
    if reader.take(len(magic)) != magic:
        raise SeatSigningProtocolError("seat signing packet has the wrong magic")
    return reader


def _operation(value: int) -> SeatSigningOperation:
    try:
        return SeatSigningOperation(value)
    except ValueError as error:
        raise SeatSigningProtocolError("seat signing operation is invalid") from error


def _error(value: int) -> SeatSigningError:
    try:
        return SeatSigningError(value)
    except ValueError as error:
        raise SeatSigningProtocolError(
            "seat signing refusal error is invalid"
        ) from error


def _boot_request(value: SeatSigningBootProofRequest) -> bytes:
    return _field(value.target_challenge_record, maximum=MAX_FRAME_BYTES) + _field(
        value.target_challenge_signature, maximum=MAX_FRAME_BYTES
    )


def _observation_request(value: SeatSigningObservationRequest) -> bytes:
    try:
        encoded = encode_seat_freshness_challenge(value.challenge)
    except (AttributeError, SeatWireProtocolError) as error:
        raise SeatSigningProtocolError(
            "seat signing freshness challenge is invalid"
        ) from error
    return _field(encoded, maximum=_MAX_FRESHNESS_BYTES)


def encode_seat_signing_request(request: object) -> bytes:
    """Encode one bounded SSQ1 root-seat signing request."""
    if isinstance(request, SeatSigningBootProofRequest):
        encoded = (
            _REQUEST_MAGIC
            + bytes((SeatSigningOperation.BOOT_PROOF,))
            + _boot_request(request)
        )
    elif isinstance(request, SeatSigningObservationRequest):
        encoded = (
            _REQUEST_MAGIC
            + bytes((SeatSigningOperation.OBSERVATION,))
            + _observation_request(request)
        )
    else:
        raise SeatSigningProtocolError("seat signing request has an invalid type")
    if len(encoded) > MAX_FRAME_BYTES:
        raise SeatSigningProtocolError("seat signing request exceeds the packet limit")
    return encoded


def decode_seat_signing_request(
    packet: bytes, *, metadata: SeatSigningMetadata = _CLEAN_METADATA
) -> SeatSigningRequest:
    """Decode one complete SSQ1 request after rejecting unsafe transport facts."""
    if not _metadata_is_safe(metadata):
        raise SeatSigningProtocolError("seat signing request transport is unsafe")
    reader = _packet(packet, magic=_REQUEST_MAGIC)
    operation = _operation(reader.byte())
    if operation is SeatSigningOperation.BOOT_PROOF:
        request: SeatSigningRequest = SeatSigningBootProofRequest(
            target_challenge_record=reader.field(maximum=MAX_FRAME_BYTES),
            target_challenge_signature=reader.field(maximum=MAX_FRAME_BYTES),
        )
    else:
        try:
            request = SeatSigningObservationRequest(
                decode_seat_freshness_challenge(
                    reader.field(maximum=_MAX_FRESHNESS_BYTES)
                )
            )
        except SeatWireProtocolError as error:
            raise SeatSigningProtocolError(
                "seat signing freshness challenge is invalid"
            ) from error
    if not reader.done():
        raise SeatSigningProtocolError("seat signing request has trailing data")
    if encode_seat_signing_request(request) != packet:
        raise SeatSigningProtocolError("seat signing request is noncanonical")
    return request


def _boot_success(value: SeatSigningBootProofSuccess) -> bytes:
    try:
        record = encode_seat_boot_proof_record(value.proof.proof)
    except (AttributeError, SeatWireProtocolError) as error:
        raise SeatSigningProtocolError("seat signing boot proof is invalid") from error
    return _field(record, maximum=_MAX_BOOT_PROOF_BYTES) + _field(
        value.proof.signature, maximum=MAX_FRAME_BYTES
    )


def _observation_success(value: SeatSigningObservationSuccess) -> bytes:
    try:
        record = encode_seat_observation_record(value.observation.observation)
    except (AttributeError, SeatWireProtocolError) as error:
        raise SeatSigningProtocolError("seat signing observation is invalid") from error
    return _field(record, maximum=_MAX_OBSERVATION_BYTES) + _field(
        value.observation.signature, maximum=MAX_FRAME_BYTES
    )


def encode_seat_signing_response(response: object) -> bytes:
    """Encode one operation-bound SSA1 success or refusal."""
    if isinstance(response, SeatSigningBootProofSuccess):
        encoded = (
            _RESPONSE_MAGIC
            + bytes((SeatSigningOperation.BOOT_PROOF, _SUCCESS_TAG))
            + _boot_success(response)
        )
    elif isinstance(response, SeatSigningObservationSuccess):
        encoded = (
            _RESPONSE_MAGIC
            + bytes((SeatSigningOperation.OBSERVATION, _SUCCESS_TAG))
            + _observation_success(response)
        )
    elif isinstance(response, SeatSigningRefusal):
        operation = _operation(int(response.operation))
        error = _error(int(response.error))
        encoded = _RESPONSE_MAGIC + bytes((operation, _REFUSAL_TAG, error))
    else:
        raise SeatSigningProtocolError("seat signing response has an invalid type")
    if len(encoded) > MAX_FRAME_BYTES:
        raise SeatSigningProtocolError("seat signing response exceeds the packet limit")
    return encoded


def decode_seat_signing_response(
    packet: bytes,
    *,
    expected: SeatSigningOperation,
    metadata: SeatSigningMetadata = _CLEAN_METADATA,
) -> SeatSigningResponse:
    """Decode one SSA1 reply and require the operation sent by the caller."""
    if not _metadata_is_safe(metadata):
        raise SeatSigningProtocolError("seat signing response transport is unsafe")
    expected_operation = _operation(int(expected))
    reader = _packet(packet, magic=_RESPONSE_MAGIC)
    operation = _operation(reader.byte())
    tag = reader.byte()
    if operation is not expected_operation:
        raise SeatSigningProtocolError("seat signing response operation does not match")
    if tag == _REFUSAL_TAG:
        response: SeatSigningResponse = SeatSigningRefusal(
            operation, _error(reader.byte())
        )
    elif tag == _SUCCESS_TAG and operation is SeatSigningOperation.BOOT_PROOF:
        try:
            response = SeatSigningBootProofSuccess(
                SignedSeatBootProof(
                    proof=decode_seat_boot_proof_record(
                        reader.field(maximum=_MAX_BOOT_PROOF_BYTES)
                    ),
                    signature=reader.field(maximum=MAX_FRAME_BYTES),
                )
            )
        except SeatWireProtocolError as error:
            raise SeatSigningProtocolError(
                "seat signing boot proof is invalid"
            ) from error
    elif tag == _SUCCESS_TAG:
        try:
            response = SeatSigningObservationSuccess(
                SignedSeatObservation(
                    observation=decode_seat_observation_record(
                        reader.field(maximum=_MAX_OBSERVATION_BYTES)
                    ),
                    signature=reader.field(maximum=MAX_FRAME_BYTES),
                )
            )
        except SeatWireProtocolError as error:
            raise SeatSigningProtocolError(
                "seat signing observation is invalid"
            ) from error
    else:
        raise SeatSigningProtocolError("seat signing response tag is invalid")
    if not reader.done():
        raise SeatSigningProtocolError("seat signing response has trailing data")
    if encode_seat_signing_response(response) != packet:
        raise SeatSigningProtocolError("seat signing response is noncanonical")
    return response


def is_seat_signing_request(packet: bytes) -> bool:
    """Return whether bytes carry an SSQ1 prefix without claiming full validity."""
    return len(packet) >= len(_REQUEST_MAGIC) and packet.startswith(_REQUEST_MAGIC)


def is_seat_signing_response(packet: bytes) -> bool:
    """Return whether bytes carry an SSA1 prefix without claiming full validity."""
    return len(packet) >= len(_RESPONSE_MAGIC) and packet.startswith(_RESPONSE_MAGIC)
