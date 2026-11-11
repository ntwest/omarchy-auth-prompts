"""Canonical target proof that a prepared approval is still live.

The target signs this small record only while its held controller remains in
the pre-commit state.  The seat supplies an unpredictable nonce, so a signed
record from a previous popup attempt cannot open a later card.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from privilege_protocol import PublicKey


_MAGIC = b"TAP\x01"
_RECORD_BYTES = len(_MAGIC) + 16 + 16 + 32 + 32 + 32 + 8
_MAX_REMAINING_LIFETIME_NS = (1 << 63) - 1


class TargetAdmissionProbeError(ValueError):
    """A target admission proof is malformed or not canonical."""


def _identifier(value: object, *, label: str, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise TargetAdmissionProbeError(f"{label} is not a nonzero {size}-byte value")
    return value


def _remaining_lifetime(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= _MAX_REMAINING_LIFETIME_NS
    ):
        raise TargetAdmissionProbeError("target remaining lifetime is invalid")
    return value


@dataclass(frozen=True, slots=True)
class TargetAdmissionProbeRequest:
    """One seat nonce bound to the target's retained pending invocation."""

    request_id: bytes
    route_id: bytes
    seat_nonce: bytes

    def __post_init__(self) -> None:
        _identifier(self.request_id, label="request ID", size=16)
        _identifier(self.route_id, label="route ID", size=16)
        _identifier(self.seat_nonce, label="seat nonce", size=32)


@dataclass(frozen=True, slots=True)
class TargetAdmissionProbe:
    """The signed, target-derived state of one live pre-commit request."""

    request_id: bytes
    route_id: bytes
    seat_nonce: bytes
    challenge_digest: bytes
    target_boot_identity: bytes
    remaining_lifetime_ns: int

    def __post_init__(self) -> None:
        _identifier(self.request_id, label="request ID", size=16)
        _identifier(self.route_id, label="route ID", size=16)
        _identifier(self.seat_nonce, label="seat nonce", size=32)
        _identifier(self.challenge_digest, label="challenge digest", size=32)
        _identifier(self.target_boot_identity, label="target boot identity", size=32)
        _remaining_lifetime(self.remaining_lifetime_ns)


@dataclass(frozen=True, slots=True)
class SignedTargetAdmissionProbe:
    """One detached target-broker signature over a canonical admission proof."""

    probe: TargetAdmissionProbe
    record: bytes
    signature: bytes
    signer: PublicKey


def encode_target_admission_probe_request(value: TargetAdmissionProbeRequest) -> bytes:
    """Encode the fixed PTX request payload for one seat nonce."""
    return value.request_id + value.route_id + value.seat_nonce


def decode_target_admission_probe_request(value: object) -> TargetAdmissionProbeRequest:
    """Decode exactly one fixed-width target admission request payload."""
    if not isinstance(value, bytes) or len(value) != 64:
        raise TargetAdmissionProbeError(
            "target admission request has an invalid length"
        )
    return TargetAdmissionProbeRequest(
        request_id=value[:16],
        route_id=value[16:32],
        seat_nonce=value[32:],
    )


def encode_target_admission_probe(value: TargetAdmissionProbe) -> bytes:
    """Encode one canonical, separately signed target admission proof."""
    return b"".join(
        (
            _MAGIC,
            value.request_id,
            value.route_id,
            value.seat_nonce,
            value.challenge_digest,
            value.target_boot_identity,
            struct.pack(">Q", value.remaining_lifetime_ns),
        )
    )


def decode_target_admission_probe(value: object) -> TargetAdmissionProbe:
    """Decode a complete canonical target admission proof."""
    if not isinstance(value, bytes) or len(value) != _RECORD_BYTES:
        raise TargetAdmissionProbeError("target admission proof has an invalid length")
    if value[: len(_MAGIC)] != _MAGIC:
        raise TargetAdmissionProbeError("target admission proof has the wrong magic")
    offset = len(_MAGIC)
    probe = TargetAdmissionProbe(
        request_id=value[offset : offset + 16],
        route_id=value[offset + 16 : offset + 32],
        seat_nonce=value[offset + 32 : offset + 64],
        challenge_digest=value[offset + 64 : offset + 96],
        target_boot_identity=value[offset + 96 : offset + 128],
        remaining_lifetime_ns=struct.unpack(">Q", value[offset + 128 :])[0],
    )
    if encode_target_admission_probe(probe) != value:
        raise TargetAdmissionProbeError("target admission proof is noncanonical")
    return probe
