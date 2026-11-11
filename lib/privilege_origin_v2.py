"""Verify a signed POR sidecar against one already trusted v2 challenge.

This module is deliberately before the seat's hardware-signing boundary.  It
parses the exact requester-broker POR record, delegates its Ed25519 signature
check to the fixed offline verifier, and cross-checks every origin field which
the v2 target challenge attests.  It does not open a key, transport a request,
or present a popup.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, final

from privilege_protocol import (
    MAX_FRAME_BYTES,
    BrokerPurpose,
    CryptoError,
    PublicKey,
    verify_broker_record,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    ProtocolV2Error,
    encode_challenge_v2,
    origin_proof_binding_digest,
)

if TYPE_CHECKING:
    from privilege_challenge import BrokerRecordVerifier

_ORIGIN_MAGIC = b"POR\x01"
_INVOCATION_MAGIC = b"PIV\x01"
_MAX_U32 = 0xFFFF_FFFF
_MAX_I32 = 0x7FFF_FFFF


@dataclass(frozen=True, slots=True)
class OriginProofSidecar:
    """The untrusted exact POR bytes and requester-broker signature."""

    record: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class OriginProof:
    """The canonical fields authenticated by one POR v1 record."""

    route_id: bytes
    request_id: bytes
    target_preflight_nonce: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    invocation_digest: bytes
    requester_broker: PublicKey


@dataclass(frozen=True, slots=True)
class OriginProofEnrollment:
    """The root-enrolled requester broker and route for one seat connection."""

    requester_broker: PublicKey
    route_id: bytes

    def __post_init__(self) -> None:
        if (
            not self.requester_broker.value
            or len(self.route_id) != 16
            or not any(self.route_id)
        ):
            raise ValueError("invalid immutable origin-proof enrollment")


@final
class _Reader:
    def __init__(self, value: bytes) -> None:
        self._value = value
        self._position = 0

    def take(self, size: int) -> bytes:
        if size < 0 or size > len(self._value) - self._position:
            raise ValueError("truncated POR record")
        end = self._position + size
        result = self._value[self._position : end]
        self._position = end
        return result

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def field(self) -> bytes:
        value = self.take(self.u32())
        if not value or len(value) > MAX_FRAME_BYTES:
            raise ValueError("POR field is empty or oversized")
        return value

    def done(self) -> bool:
        return self._position == len(self._value)


def _parse_origin_record(value: object) -> OriginProof:
    if not isinstance(value, bytes) or not value or len(value) > MAX_FRAME_BYTES:
        raise ValueError("POR record is invalid")
    reader = _Reader(value)
    if reader.take(len(_ORIGIN_MAGIC)) != _ORIGIN_MAGIC:
        raise ValueError("POR record has an unsupported magic")
    route_id = reader.take(16)
    request_id = reader.take(16)
    target_nonce = reader.take(32)
    caller_uid = reader.u64()
    caller_pid = reader.u64()
    caller_start_identity = reader.u64()
    invocation_digest = reader.field()
    requester_broker = reader.field()
    if (
        not reader.done()
        or not any(route_id)
        or not any(request_id)
        or not any(target_nonce)
        or caller_uid == 0
        or caller_uid > _MAX_U32
        or caller_pid == 0
        or caller_pid > _MAX_I32
        or caller_start_identity == 0
        or len(invocation_digest) != hashlib.sha256().digest_size
    ):
        raise ValueError("POR record has invalid fields")
    return OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=target_nonce,
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        invocation_digest=invocation_digest,
        requester_broker=PublicKey(requester_broker),
    )


def invocation_digest_v1(challenge: ChallengeV2) -> bytes:
    """Return the PIV v1 digest over the immutable invocation in a v2 challenge."""
    encode_challenge_v2(challenge)
    invocation = challenge.invocation
    record = b"".join(
        (
            _INVOCATION_MAGIC,
            struct.pack(">I", len(invocation.argv)),
            *(
                struct.pack(">I", len(argument)) + argument
                for argument in invocation.argv
            ),
            struct.pack(">I", len(invocation.executable_path))
            + invocation.executable_path,
            struct.pack(">I", len(invocation.executable_identity))
            + invocation.executable_identity,
            struct.pack(">I", len(invocation.working_directory))
            + invocation.working_directory,
            struct.pack(">I", len(invocation.environment_policy))
            + invocation.environment_policy,
            b"\x00",
            struct.pack(">I", len(invocation.output_machine))
            + invocation.output_machine,
            struct.pack(">I", invocation.output_uid),
        )
    )
    if len(record) > MAX_FRAME_BYTES:
        raise ProtocolV2Error("PIV record exceeds the frame limit")
    return hashlib.sha256(record).digest()


@final
class OriginProofVerifier:
    """Accept only a canonical POR verified for the enrolled broker and v2 challenge."""

    def __init__(
        self,
        *,
        enrollment: OriginProofEnrollment,
        native_verify: BrokerRecordVerifier = verify_broker_record,
    ) -> None:
        self._enrollment = enrollment
        self._native_verify = native_verify

    def verify(self, challenge: object, sidecar: object) -> OriginProof | None:
        """Return a verified origin proof, or refuse before a hardware PIN can open."""
        if (
            not isinstance(challenge, ChallengeV2)
            or not isinstance(sidecar, OriginProofSidecar)
            or not sidecar.record
            or not sidecar.signature
        ):
            return None
        try:
            encode_challenge_v2(challenge)
            proof = _parse_origin_record(sidecar.record)
            if not self._matches(challenge, proof, sidecar):
                return None
            verified = self._native_verify(
                sidecar.record,
                sidecar.signature,
                self._enrollment.requester_broker,
                BrokerPurpose.ORIGIN,
            )
            if (
                verified.key != self._enrollment.requester_broker
                or verified.purpose is not BrokerPurpose.ORIGIN
                or verified.record != sidecar.record
            ):
                return None
        except CryptoError, ProtocolV2Error, ValueError:
            return None
        return proof

    def _matches(
        self, challenge: ChallengeV2, proof: OriginProof, sidecar: OriginProofSidecar
    ) -> bool:
        return (
            proof.requester_broker == self._enrollment.requester_broker
            and proof.route_id == self._enrollment.route_id == challenge.route_id
            and proof.request_id == challenge.request_id
            and proof.target_preflight_nonce == challenge.target_preflight_nonce
            and proof.caller_uid == challenge.attested_original_caller_uid
            and proof.caller_pid == challenge.attested_original_caller_pid
            and proof.caller_start_identity
            == challenge.attested_original_caller_start_identity
            and proof.invocation_digest == invocation_digest_v1(challenge)
            and challenge.origin_proof_binding
            == origin_proof_binding_digest(sidecar.record, sidecar.signature)
        )
