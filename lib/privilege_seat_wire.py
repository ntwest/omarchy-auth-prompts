"""Canonical SBP, SOB, and SOFQ records used by PTX seat operations.

This module is a structural codec only.  It neither verifies a signature nor
contacts a seat, target, SSH endpoint, security key, or privileged service.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import final

from privilege_protocol import MAX_FRAME_BYTES, PublicKey

_SBP_MAGIC = b"SBP\x01\xb9"
_SOB_MAGIC = b"SOB\x01\xb6"
_SOFQ_MAGIC = b"SOFQ\x01"
_MAX_IDENTITY_BYTES = 512
_BOOT_IDENTITY_BYTES = 32
_MAX_SBP_RECORD_BYTES = 4_096


class SeatWireProtocolError(ValueError):
    """An SBP, SOB, or SOFQ record is malformed or noncanonical."""


class SeatObservationState(IntEnum):
    """The closed native state set carried by SOB v1."""

    UNLOCKED = 0
    LOCKED = 1
    UNCERTAIN = 2


@dataclass(frozen=True, slots=True)
class SeatObservationContext:
    """Target-retained bindings that a seat record must reproduce exactly."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    seat_broker: PublicKey
    seat_boot_identity: bytes


@dataclass(frozen=True, slots=True)
class SeatFreshnessChallenge:
    """A target-issued one-use SOFQ freshness challenge."""

    context: SeatObservationContext
    freshness_nonce: bytes
    sequence: int


@dataclass(frozen=True, slots=True)
class SeatObservation:
    """One canonical SOB v1 state observation before its signature."""

    context: SeatObservationContext
    freshness_nonce: bytes
    sequence: int
    state: SeatObservationState


@dataclass(frozen=True, slots=True)
class SignedSeatObservation:
    """An SOB v1 record together with its detached seat signature."""

    observation: SeatObservation
    signature: bytes


@dataclass(frozen=True, slots=True)
class SeatBootProof:
    """One SBP v1 binding of a target challenge to the seat boot identity."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    target_broker: PublicKey
    target_route: PublicKey
    seat_broker: PublicKey
    seat_route: PublicKey
    target_boot_identity: bytes
    seat_boot_identity: bytes


@dataclass(frozen=True, slots=True)
class SignedSeatBootProof:
    """An SBP v1 record together with its detached seat signature."""

    proof: SeatBootProof
    signature: bytes


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise SeatWireProtocolError("seat record is truncated")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def blob(self, *, maximum: int) -> bytes:
        length = self.u32()
        if not 0 < length <= maximum:
            raise SeatWireProtocolError("seat record blob has an invalid length")
        return self.take(length)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _bytes(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise SeatWireProtocolError(f"{label} is not a bounded nonempty byte string")
    return value


def _identifier(value: object, *, label: str, size: int) -> bytes:
    identifier = _bytes(value, label=label, maximum=size)
    if len(identifier) != size or not any(identifier):
        raise SeatWireProtocolError(f"{label} is not a nonzero {size}-byte identifier")
    return identifier


def _identity(value: object, *, label: str) -> bytes:
    if not isinstance(value, PublicKey):
        raise SeatWireProtocolError(f"{label} is not a public key")
    return _bytes(value.value, label=label, maximum=_MAX_IDENTITY_BYTES)


def _boot_identity(value: object, *, label: str, require_nonzero: bool) -> bytes:
    if not isinstance(value, bytes) or len(value) != _BOOT_IDENTITY_BYTES:
        raise SeatWireProtocolError(f"{label} is not a 32-byte boot identity")
    if require_nonzero and not any(value):
        raise SeatWireProtocolError(f"{label} is zero")
    return value


def _sequence(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF
    ):
        raise SeatWireProtocolError("seat freshness sequence is outside uint64")
    return value


def _blob(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _encode_context(context: SeatObservationContext) -> bytes:
    return b"".join(
        (
            _identifier(context.request_id, label="seat request ID", size=16),
            _identifier(context.route_id, label="seat route ID", size=16),
            _identifier(
                context.target_preflight_nonce, label="seat preflight nonce", size=32
            ),
            _blob(_identity(context.seat_broker, label="seat broker")),
            _blob(
                _boot_identity(
                    context.seat_boot_identity,
                    label="seat boot identity",
                    require_nonzero=False,
                )
            ),
        )
    )


def _decode_context(reader: _Reader) -> SeatObservationContext:
    context = SeatObservationContext(
        request_id=_identifier(reader.take(16), label="seat request ID", size=16),
        route_id=_identifier(reader.take(16), label="seat route ID", size=16),
        target_preflight_nonce=_identifier(
            reader.take(32), label="seat preflight nonce", size=32
        ),
        seat_broker=PublicKey(reader.blob(maximum=_MAX_IDENTITY_BYTES)),
        seat_boot_identity=reader.blob(maximum=_BOOT_IDENTITY_BYTES),
    )
    _encode_context(context)
    return context


def encode_seat_freshness_challenge(challenge: SeatFreshnessChallenge) -> bytes:
    """Encode the native SOFQ v1 freshness-request record."""
    freshness = _identifier(
        challenge.freshness_nonce, label="seat freshness nonce", size=32
    )
    encoded = (
        _SOFQ_MAGIC
        + _encode_context(challenge.context)
        + freshness
        + struct.pack(">Q", _sequence(challenge.sequence))
    )
    if len(encoded) > MAX_FRAME_BYTES:
        raise SeatWireProtocolError("SOFQ record exceeds the frame bound")
    return encoded


def decode_seat_freshness_challenge(record: bytes) -> SeatFreshnessChallenge:
    """Decode one complete canonical SOFQ v1 freshness-request record."""
    if not 5 <= len(record) <= MAX_FRAME_BYTES:
        raise SeatWireProtocolError("SOFQ record has an invalid length")
    reader = _Reader(record)
    if reader.take(len(_SOFQ_MAGIC)) != _SOFQ_MAGIC:
        raise SeatWireProtocolError("SOFQ record has the wrong magic")
    challenge = SeatFreshnessChallenge(
        context=_decode_context(reader),
        freshness_nonce=_identifier(
            reader.take(32), label="seat freshness nonce", size=32
        ),
        sequence=_sequence(reader.u64()),
    )
    if not reader.done() or encode_seat_freshness_challenge(challenge) != record:
        raise SeatWireProtocolError("SOFQ record is noncanonical")
    return challenge


def encode_seat_observation_record(observation: SeatObservation) -> bytes:
    """Encode the native SOB v1 detached-signature record."""
    try:
        state = SeatObservationState(observation.state)
    except ValueError as error:
        raise SeatWireProtocolError("seat observation state is invalid") from error
    challenge = SeatFreshnessChallenge(
        context=observation.context,
        freshness_nonce=observation.freshness_nonce,
        sequence=observation.sequence,
    )
    sofq = encode_seat_freshness_challenge(challenge)
    encoded = _SOB_MAGIC + sofq[len(_SOFQ_MAGIC) :] + bytes((int(state),))
    if len(encoded) > MAX_FRAME_BYTES:
        raise SeatWireProtocolError("SOB record exceeds the frame bound")
    return encoded


def decode_seat_observation_record(record: bytes) -> SeatObservation:
    """Decode one complete canonical SOB v1 detached-signature record."""
    if not 6 <= len(record) <= MAX_FRAME_BYTES:
        raise SeatWireProtocolError("SOB record has an invalid length")
    reader = _Reader(record)
    if reader.take(len(_SOB_MAGIC)) != _SOB_MAGIC:
        raise SeatWireProtocolError("SOB record has the wrong magic or purpose")
    challenge = SeatFreshnessChallenge(
        context=_decode_context(reader),
        freshness_nonce=_identifier(
            reader.take(32), label="seat freshness nonce", size=32
        ),
        sequence=_sequence(reader.u64()),
    )
    try:
        state = SeatObservationState(reader.take(1)[0])
    except ValueError as error:
        raise SeatWireProtocolError("SOB observation state is invalid") from error
    observation = SeatObservation(
        context=challenge.context,
        freshness_nonce=challenge.freshness_nonce,
        sequence=challenge.sequence,
        state=state,
    )
    if not reader.done() or encode_seat_observation_record(observation) != record:
        raise SeatWireProtocolError("SOB record is noncanonical")
    return observation


def encode_seat_boot_proof_record(proof: SeatBootProof) -> bytes:
    """Encode the native SBP v1 detached-signature record."""
    encoded = b"".join(
        (
            _SBP_MAGIC,
            _identifier(proof.request_id, label="SBP request ID", size=16),
            _identifier(proof.route_id, label="SBP route ID", size=16),
            _identifier(
                proof.target_preflight_nonce, label="SBP preflight nonce", size=32
            ),
            _blob(_identity(proof.target_broker, label="SBP target broker")),
            _blob(_identity(proof.target_route, label="SBP target route")),
            _blob(_identity(proof.seat_broker, label="SBP seat broker")),
            _blob(_identity(proof.seat_route, label="SBP seat route")),
            _blob(
                _boot_identity(
                    proof.target_boot_identity,
                    label="SBP target boot identity",
                    require_nonzero=True,
                )
            ),
            _blob(
                _boot_identity(
                    proof.seat_boot_identity,
                    label="SBP seat boot identity",
                    require_nonzero=True,
                )
            ),
        )
    )
    if len(encoded) > _MAX_SBP_RECORD_BYTES:
        raise SeatWireProtocolError("SBP record exceeds the record bound")
    return encoded


def decode_seat_boot_proof_record(record: bytes) -> SeatBootProof:
    """Decode one complete canonical SBP v1 detached-signature record."""
    if not 5 <= len(record) <= _MAX_SBP_RECORD_BYTES:
        raise SeatWireProtocolError("SBP record has an invalid length")
    reader = _Reader(record)
    if reader.take(len(_SBP_MAGIC)) != _SBP_MAGIC:
        raise SeatWireProtocolError("SBP record has the wrong magic or purpose")
    proof = SeatBootProof(
        request_id=_identifier(reader.take(16), label="SBP request ID", size=16),
        route_id=_identifier(reader.take(16), label="SBP route ID", size=16),
        target_preflight_nonce=_identifier(
            reader.take(32), label="SBP preflight nonce", size=32
        ),
        target_broker=PublicKey(reader.blob(maximum=_MAX_IDENTITY_BYTES)),
        target_route=PublicKey(reader.blob(maximum=_MAX_IDENTITY_BYTES)),
        seat_broker=PublicKey(reader.blob(maximum=_MAX_IDENTITY_BYTES)),
        seat_route=PublicKey(reader.blob(maximum=_MAX_IDENTITY_BYTES)),
        target_boot_identity=reader.blob(maximum=_BOOT_IDENTITY_BYTES),
        seat_boot_identity=reader.blob(maximum=_BOOT_IDENTITY_BYTES),
    )
    if not reader.done() or encode_seat_boot_proof_record(proof) != record:
        raise SeatWireProtocolError("SBP record is noncanonical")
    return proof
