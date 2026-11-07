"""Verify one signed PST v1 recovery result without transport or retry behavior."""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, final

from privilege_protocol import PublicKey

_MAGIC = b"PST\x01"
_CHALLENGE_TAG = 1
_PROOF_TAG = 2
_OUTCOME_TAG = 3
_MAX_RECORD_BYTES = 2_048
_BOOT_IDENTITY_BYTES = 32
_MAX_BROKER_BYTES = 512
_MAX_RESPONSE_DEADLINE_NS = 600_000_000_000
_MAX_PENDING_CHALLENGES = 16


class StatusProtocolError(ValueError):
    """A PST v1 record is malformed, noncanonical, or outside its fixed limits."""


class StatusSignaturePurpose(Enum):
    """The sole signature namespace accepted by recovery-status verification."""

    UNRELATED = 0
    RECOVERY_STATUS_V1 = 5


class RecoveryStatusKind(Enum):
    """The closed execution-state set carried by an authenticated status record."""

    UNKNOWN = 0
    NOT_STARTED = 1
    COMMITTED = 2
    EXITED = 3
    SIGNALED = 4


@dataclass(frozen=True, slots=True)
class SignedStatusEnvelope:
    """Untrusted transport bytes for exactly one separately signed PST record."""

    record: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class VerifiedStatusRecord:
    """The exact record returned by the native status-signature verifier."""

    record: bytes
    key: PublicKey
    purpose: StatusSignaturePurpose


class NativeStatusRecordVerifier(Protocol):
    """The fixed native verifier boundary for the dedicated PST namespace."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: StatusSignaturePurpose,
    ) -> VerifiedStatusRecord:
        """Return only the native-verified record and signing identity."""
        raise NotImplementedError


class StatusClock(Protocol):
    """The local monotonic clock that bounds a verified challenge's accepted lifetime."""

    def now_ns(self) -> int:
        """Return a monotonic timestamp in nanoseconds."""
        raise NotImplementedError


@final
class _MonotonicClock:
    def now_ns(self) -> int:
        return time.monotonic_ns()


@dataclass(frozen=True, slots=True)
class StatusChallengeEnrollment:
    """Root-enrolled stable constraints for one target's recovery-status records.

    The signed broker key is stable across a reboot. The target boot identity is
    not enrolled here because each signed challenge supplies its current value.
    A terminal outcome remains bound to that exact challenge. A committed result
    remains conservative and this verifier never retries an invocation.

    A None generation is reserved for StatusRecoveryClient's self-requesting
    route: its live native requester proof verifies the target's current fence.
    It is not a mode for standalone signature verification.
    """

    target_broker: PublicKey
    route_id: bytes
    requester_broker: bytes
    requester_uid: int
    policy_generation: int | None
    maximum_response_deadline_ns: int = _MAX_RESPONSE_DEADLINE_NS
    maximum_pending: int = _MAX_PENDING_CHALLENGES

    def __post_init__(self) -> None:
        if (
            not self.target_broker.value
            or len(self.route_id) != 16
            or not self.requester_broker
            or self.requester_uid <= 0
            or (
                self.policy_generation is None
                and self.requester_broker != self.target_broker.value
            )
            or (
                self.policy_generation is not None
                and (
                    isinstance(self.policy_generation, bool)
                    or self.policy_generation < 0
                )
            )
            or not 0 < self.maximum_response_deadline_ns <= _MAX_RESPONSE_DEADLINE_NS
            or not 0 < self.maximum_pending <= _MAX_PENDING_CHALLENGES
        ):
            raise ValueError("invalid recovery-status enrollment")


@dataclass(frozen=True, slots=True)
class StatusChallengeRecord:
    """The fixed fields in a PST challenge signed by the target broker."""

    request_id: bytes
    route_id: bytes
    target_nonce: bytes
    target_boot_identity: bytes
    policy_generation: int
    target_broker: bytes
    requester_broker: bytes
    requester_uid: int
    response_deadline_ns: int


@dataclass(frozen=True, slots=True)
class VerifiedStatusChallenge:
    """A native-verified, enrolled target challenge eligible for one outcome."""

    record: StatusChallengeRecord
    encoded: bytes
    challenge_digest: bytes

    @property
    def request_id(self) -> bytes:
        return self.record.request_id

    @property
    def route_id(self) -> bytes:
        return self.record.route_id

    @property
    def target_nonce(self) -> bytes:
        return self.record.target_nonce


@dataclass(frozen=True, slots=True)
class RecoveredStatus:
    """One status result; unauthenticated input is always unknown and terminal to this client."""

    kind: RecoveryStatusKind
    code: int | None
    authenticated: bool


@dataclass(frozen=True, slots=True)
class _PendingChallenge:
    challenge: VerifiedStatusChallenge
    expires_at_ns: int


@final
class _Reader:
    def __init__(self, record: bytes) -> None:
        self._record = record
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or self._offset + count > len(self._record):
            raise StatusProtocolError("truncated PST record")
        result = self._record[self._offset : self._offset + count]
        self._offset += count
        return result

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def field(self, *, maximum: int) -> bytes:
        size = self.u32()
        if not 0 < size <= maximum:
            raise StatusProtocolError("PST field has an invalid length")
        return self.take(size)

    def done(self) -> bool:
        return self._offset == len(self._record)


def _nonzero(value: bytes, *, size: int, label: str) -> None:
    if len(value) != size or not any(value):
        raise StatusProtocolError(f"PST {label} has an invalid value")


def _nonempty_bytes(value: object) -> bool:
    return isinstance(value, bytes) and bool(value)


def _u32(value: int, *, label: str) -> bytes:
    if not 0 <= value <= 0xFFFF_FFFF:
        raise StatusProtocolError(f"PST {label} is outside uint32")
    return value.to_bytes(4, "big")


def _u64(value: int, *, label: str) -> bytes:
    if not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF:
        raise StatusProtocolError(f"PST {label} is outside uint64")
    return value.to_bytes(8, "big")


def _field(value: bytes, *, maximum: int, label: str) -> bytes:
    if not value or len(value) > maximum:
        raise StatusProtocolError(f"PST {label} has an invalid length")
    return _u32(len(value), label=f"{label} length") + value


def _binding(record: StatusChallengeRecord) -> bytes:
    _nonzero(record.request_id, size=16, label="request ID")
    _nonzero(record.route_id, size=16, label="route ID")
    _nonzero(record.target_nonce, size=32, label="target nonce")
    return record.request_id + record.route_id + record.target_nonce


def encode_status_challenge(
    *,
    request_id: bytes,
    route_id: bytes,
    target_nonce: bytes,
    target_boot_identity: bytes,
    policy_generation: int,
    target_broker: bytes,
    requester_broker: bytes,
    requester_uid: int,
    response_deadline_ns: int,
) -> bytes:
    """Encode the exact PST v1 target challenge grammar used by the native session."""
    record = StatusChallengeRecord(
        request_id=request_id,
        route_id=route_id,
        target_nonce=target_nonce,
        target_boot_identity=target_boot_identity,
        policy_generation=policy_generation,
        target_broker=target_broker,
        requester_broker=requester_broker,
        requester_uid=requester_uid,
        response_deadline_ns=response_deadline_ns,
    )
    if len(record.target_boot_identity) != _BOOT_IDENTITY_BYTES:
        raise StatusProtocolError("PST target boot identity has an invalid length")
    if record.requester_uid <= 0 or not 0 < record.response_deadline_ns <= _MAX_RESPONSE_DEADLINE_NS:
        raise StatusProtocolError("PST status challenge has an invalid identity or deadline")
    encoded = b"".join(
        (
            _MAGIC,
            bytes((_CHALLENGE_TAG,)),
            _binding(record),
            _field(record.target_boot_identity, maximum=_BOOT_IDENTITY_BYTES, label="target boot identity"),
            _u64(record.policy_generation, label="policy generation"),
            _field(record.target_broker, maximum=_MAX_BROKER_BYTES, label="target broker"),
            _field(record.requester_broker, maximum=_MAX_BROKER_BYTES, label="requester broker"),
            _u32(record.requester_uid, label="requester UID"),
            _u64(record.response_deadline_ns, label="response deadline"),
        )
    )
    if len(encoded) > _MAX_RECORD_BYTES:
        raise StatusProtocolError("PST status challenge exceeds its record limit")
    return encoded


def decode_status_challenge(encoded: bytes) -> StatusChallengeRecord:
    """Decode exactly one canonical PST v1 target challenge."""
    reader = _Reader(encoded)
    if not 5 <= len(encoded) <= _MAX_RECORD_BYTES or reader.take(4) != _MAGIC:
        raise StatusProtocolError("PST status challenge has the wrong magic or size")
    if reader.take(1) != bytes((_CHALLENGE_TAG,)):
        raise StatusProtocolError("PST record is not a status challenge")
    record = StatusChallengeRecord(
        request_id=reader.take(16),
        route_id=reader.take(16),
        target_nonce=reader.take(32),
        target_boot_identity=reader.field(maximum=_BOOT_IDENTITY_BYTES),
        policy_generation=reader.u64(),
        target_broker=reader.field(maximum=_MAX_BROKER_BYTES),
        requester_broker=reader.field(maximum=_MAX_BROKER_BYTES),
        requester_uid=reader.u32(),
        response_deadline_ns=reader.u64(),
    )
    if not reader.done() or encode_status_challenge(
        request_id=record.request_id,
        route_id=record.route_id,
        target_nonce=record.target_nonce,
        target_boot_identity=record.target_boot_identity,
        policy_generation=record.policy_generation,
        target_broker=record.target_broker,
        requester_broker=record.requester_broker,
        requester_uid=record.requester_uid,
        response_deadline_ns=record.response_deadline_ns,
    ) != encoded:
        raise StatusProtocolError("PST status challenge is noncanonical")
    return record


def encode_status_proof(challenge: VerifiedStatusChallenge) -> bytes:
    """Encode the exact PST proof for a previously verified target challenge.

    This only constructs bytes. A requester broker must sign them under the
    dedicated recovery-status namespace after checking its live caller.
    """
    record = challenge.record
    encoded = encode_status_challenge(
        request_id=record.request_id,
        route_id=record.route_id,
        target_nonce=record.target_nonce,
        target_boot_identity=record.target_boot_identity,
        policy_generation=record.policy_generation,
        target_broker=record.target_broker,
        requester_broker=record.requester_broker,
        requester_uid=record.requester_uid,
        response_deadline_ns=record.response_deadline_ns,
    )
    digest = hashlib.sha256(encoded).digest()
    if challenge.encoded != encoded or challenge.challenge_digest != digest:
        raise StatusProtocolError("PST verified challenge bytes do not match its fields")
    result = b"".join(
        (
            _MAGIC,
            bytes((_PROOF_TAG,)),
            _binding(record),
            digest,
            _field(record.requester_broker, maximum=_MAX_BROKER_BYTES, label="requester broker"),
            _u32(record.requester_uid, label="requester UID"),
        )
    )
    if len(result) > _MAX_RECORD_BYTES:
        raise StatusProtocolError("PST status proof exceeds its record limit")
    return result


def encode_status_outcome(
    *, challenge: VerifiedStatusChallenge, kind: RecoveryStatusKind, code: int | None = None
) -> bytes:
    """Encode a test fixture outcome bound to the exact signed target challenge digest."""
    if kind is RecoveryStatusKind.UNKNOWN:
        outcome = b"\x00"
    elif kind is RecoveryStatusKind.NOT_STARTED:
        outcome = b"\x01"
    elif kind is RecoveryStatusKind.COMMITTED:
        outcome = b"\x02"
    elif kind is RecoveryStatusKind.EXITED and code is not None and 0 <= code <= 255:
        outcome = b"\x03" + _u32(code, label="exit code")
    elif kind is RecoveryStatusKind.SIGNALED and code is not None and 1 <= code <= 64:
        outcome = b"\x04" + _u32(code, label="signal")
    else:
        raise StatusProtocolError("PST outcome kind and code do not match")
    if kind in (RecoveryStatusKind.UNKNOWN, RecoveryStatusKind.NOT_STARTED, RecoveryStatusKind.COMMITTED) and code is not None:
        raise StatusProtocolError("PST nonterminal outcome must not carry a code")
    result = b"".join(
        (
            _MAGIC,
            bytes((_OUTCOME_TAG,)),
            challenge.request_id,
            challenge.route_id,
            challenge.target_nonce,
            challenge.challenge_digest,
            outcome,
        )
    )
    if len(result) > _MAX_RECORD_BYTES:
        raise StatusProtocolError("PST status outcome exceeds its record limit")
    return result


def _decode_status_outcome(
    encoded: bytes, *, challenge: VerifiedStatusChallenge
) -> RecoveredStatus:
    reader = _Reader(encoded)
    if not 5 <= len(encoded) <= _MAX_RECORD_BYTES or reader.take(4) != _MAGIC:
        raise StatusProtocolError("PST status outcome has the wrong magic or size")
    if reader.take(1) != bytes((_OUTCOME_TAG,)):
        raise StatusProtocolError("PST record is not a status outcome")
    request_id = reader.take(16)
    route_id = reader.take(16)
    nonce = reader.take(32)
    digest = reader.take(32)
    if (
        request_id != challenge.request_id
        or route_id != challenge.route_id
        or nonce != challenge.target_nonce
        or digest != challenge.challenge_digest
    ):
        raise StatusProtocolError("PST status outcome does not bind the verified challenge")
    tag = reader.take(1)
    if tag == b"\x00" and reader.done():
        return RecoveredStatus(RecoveryStatusKind.UNKNOWN, None, True)
    if tag == b"\x01" and reader.done():
        return RecoveredStatus(RecoveryStatusKind.NOT_STARTED, None, True)
    if tag == b"\x02" and reader.done():
        return RecoveredStatus(RecoveryStatusKind.COMMITTED, None, True)
    if tag == b"\x03":
        code = reader.u32()
        if reader.done() and code <= 255:
            return RecoveredStatus(RecoveryStatusKind.EXITED, code, True)
    if tag == b"\x04":
        code = reader.u32()
        if reader.done() and 1 <= code <= 64:
            return RecoveredStatus(RecoveryStatusKind.SIGNALED, code, True)
    raise StatusProtocolError("PST status outcome has an invalid terminal state")


@final
class StatusRecoveryVerifier:
    """Accept one verified challenge and at most one matching signed outcome for it."""

    def __init__(
        self,
        *,
        enrollment: StatusChallengeEnrollment,
        native_verify: NativeStatusRecordVerifier,
        clock: StatusClock | None = None,
    ) -> None:
        self._enrollment = enrollment
        self._native_verify = native_verify
        self._clock = _MonotonicClock() if clock is None else clock
        self._pending: dict[bytes, _PendingChallenge] = {}

    @staticmethod
    def unknown() -> RecoveredStatus:
        """Return the only result allowed for malformed or unauthenticated recovery data."""
        return RecoveredStatus(RecoveryStatusKind.UNKNOWN, None, False)

    def verify_challenge(
        self, envelope: object, *, broker_pin: object, request_id: object
    ) -> VerifiedStatusChallenge | None:
        """Verify and retain one exact target challenge before accepting an outcome."""
        if (
            not isinstance(envelope, SignedStatusEnvelope)
            or not isinstance(broker_pin, PublicKey)
            or broker_pin != self._enrollment.target_broker
            or not isinstance(request_id, bytes)
            or len(request_id) != 16
            or not _nonempty_bytes(envelope.record)
            or not _nonempty_bytes(envelope.signature)
        ):
            return None
        try:
            verified = self._native_verify(
                envelope.record,
                envelope.signature,
                self._enrollment.target_broker,
                StatusSignaturePurpose.RECOVERY_STATUS_V1,
            )
            if (
                verified.record != envelope.record
                or verified.key != self._enrollment.target_broker
                or verified.purpose is not StatusSignaturePurpose.RECOVERY_STATUS_V1
            ):
                return None
            record = decode_status_challenge(verified.record)
            if record.request_id != request_id or not self._challenge_matches_enrollment(record):
                return None
        except (StatusProtocolError, TypeError, ValueError):
            return None
        challenge = VerifiedStatusChallenge(
            record=record,
            encoded=verified.record,
            challenge_digest=hashlib.sha256(verified.record).digest(),
        )
        now = self._clock.now_ns()
        self._prune_expired(now)
        if (
            challenge.challenge_digest in self._pending
            or len(self._pending) >= self._enrollment.maximum_pending
        ):
            return None
        self._pending[challenge.challenge_digest] = _PendingChallenge(
            challenge=challenge,
            expires_at_ns=now + record.response_deadline_ns,
        )
        return challenge

    def verify_outcome(
        self, envelope: object, *, challenge: object
    ) -> RecoveredStatus:
        """Verify one outcome once; every refusal remains unknown and triggers no retry."""
        if not isinstance(challenge, VerifiedStatusChallenge):
            return self.unknown()
        pending = self._pending.pop(challenge.challenge_digest, None)
        if (
            pending is None
            or pending.challenge != challenge
            or self._clock.now_ns() >= pending.expires_at_ns
            or not isinstance(envelope, SignedStatusEnvelope)
        ):
            return self.unknown()
        if not _nonempty_bytes(envelope.record) or not _nonempty_bytes(envelope.signature):
            return self.unknown()
        try:
            verified = self._native_verify(
                envelope.record,
                envelope.signature,
                self._enrollment.target_broker,
                StatusSignaturePurpose.RECOVERY_STATUS_V1,
            )
            if (
                verified.record != envelope.record
                or verified.key != self._enrollment.target_broker
                or verified.purpose is not StatusSignaturePurpose.RECOVERY_STATUS_V1
            ):
                return self.unknown()
            return _decode_status_outcome(verified.record, challenge=challenge)
        except (StatusProtocolError, TypeError, ValueError):
            return self.unknown()

    def _challenge_matches_enrollment(self, record: StatusChallengeRecord) -> bool:
        enrollment = self._enrollment
        return (
            record.route_id == enrollment.route_id
            and len(record.target_boot_identity) == _BOOT_IDENTITY_BYTES
            and any(record.target_boot_identity)
            and (
                record.policy_generation > 0
                if enrollment.policy_generation is None
                else record.policy_generation == enrollment.policy_generation
            )
            and record.target_broker == enrollment.target_broker.value
            and record.requester_broker == enrollment.requester_broker
            and record.requester_uid == enrollment.requester_uid
            and 0 < record.response_deadline_ns <= enrollment.maximum_response_deadline_ns
        )

    def _prune_expired(self, now_ns: int) -> None:
        expired = [
            digest
            for digest, pending in self._pending.items()
            if now_ns >= pending.expires_at_ns
        ]
        for digest in expired:
            del self._pending[digest]
