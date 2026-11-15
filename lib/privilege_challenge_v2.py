"""Verify a version-two or version-four target challenge before a seat can request a PIN.

This module accepts only a target broker signature in the dedicated challenge-v2
namespace.  It does not verify the origin sidecar, open a key, or start a
transport; the seat must do those later checks before signing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, final

from privilege_protocol import (
    MAX_APPROVAL_DEADLINE_NS,
    BrokerPurpose,
    CryptoError,
    PublicKey,
    VerifiedBrokerRecord,
    verify_broker_record,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    ProtocolV2Error,
    SignaturePurposeV2,
    decode_challenge_v2,
    encode_challenge_v2,
    is_challenge_v4,
    validate_allowed_keys,
)

_VERSION_V4_BYTES = (4).to_bytes(4, "big")


class BrokerRecordVerifierV2(Protocol):
    """The fixed native verifier boundary for a v2 target challenge."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        """Return only the exact native-verified target-broker record."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class SignedChallengeV2Envelope:
    """Untrusted transport bytes for one signed target challenge-v2 record."""

    frame: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class ChallengeV2Enrollment:
    """Immutable target route constraints checked before a seat can sign."""

    target_broker: PublicKey
    route_id: bytes
    requester: bytes
    target: bytes
    seat: bytes
    selected_key: bytes
    administrator_policy: bytes
    policy_generation: int
    requesting_uid: int = 1_000
    execution_uid: int = 0
    maximum_approval_deadline_ns: int = 600_000_000_000
    allowed_keys: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if self.allowed_keys:
            validate_allowed_keys(tuple(sorted(self.allowed_keys)))
        if (
            not self.target_broker.value
            or len(self.route_id) != 16
            or not any(self.route_id)
            or not self.requester
            or not self.target
            or not self.seat
            or not self.selected_key
            or not self.administrator_policy
            or self.policy_generation < 0
            or self.requesting_uid != 1_000
            or self.execution_uid != 0
            or not 0 < self.maximum_approval_deadline_ns <= MAX_APPROVAL_DEADLINE_NS
        ):
            raise ValueError("invalid immutable version-two challenge enrollment")


@final
class NativeChallengeV2Verifier:
    """Accept only one canonical, enrolled target-broker challenge-v2 record."""

    def __init__(
        self,
        *,
        enrollment: ChallengeV2Enrollment,
        native_verify: BrokerRecordVerifierV2 = verify_broker_record,
    ) -> None:
        self._enrollment = enrollment
        self._native_verify = native_verify

    def verify(self, envelope: object, *, broker_pin: object) -> ChallengeV2 | None:
        """Return a complete v2 challenge only after native and enrollment checks."""
        if (
            not isinstance(envelope, SignedChallengeV2Envelope)
            or not isinstance(broker_pin, PublicKey)
            or broker_pin != self._enrollment.target_broker
            or not envelope.frame
            or not envelope.signature
        ):
            return None
        try:
            purpose = (
                BrokerPurpose.CHALLENGE_V4
                if envelope.frame[4:8] == _VERSION_V4_BYTES
                else BrokerPurpose.CHALLENGE_V2
            )
            verified = self._native_verify(
                envelope.frame,
                envelope.signature,
                self._enrollment.target_broker,
                purpose,
            )
            if (
                verified.key != self._enrollment.target_broker
                or verified.purpose is not purpose
                or verified.record != envelope.frame
            ):
                return None
            challenge = decode_challenge_v2(verified.record)
            if encode_challenge_v2(challenge) != envelope.frame or not self._matches(
                challenge
            ):
                return None
        except CryptoError, ProtocolV2Error, ValueError:
            return None
        return challenge

    def _key_selection_matches(self, challenge: ChallengeV2) -> bool:
        enrollment = self._enrollment
        if not is_challenge_v4(challenge):
            return (
                challenge.purpose is SignaturePurposeV2.CHALLENGE_V2
                and challenge.selected_key == enrollment.selected_key
            )
        route_keys = tuple(sorted(enrollment.allowed_keys))
        listed = challenge.allowed_keys
        return (
            challenge.purpose is SignaturePurposeV2.CHALLENGE_V4
            and bool(route_keys)
            and challenge.hint_key in listed
            and (
                (len(listed) == 1 and listed[0] in route_keys)
                or listed == route_keys
            )
        )

    def _matches(self, challenge: ChallengeV2) -> bool:
        enrollment = self._enrollment
        return (
            self._key_selection_matches(challenge)
            and challenge.route_id == enrollment.route_id
            and challenge.requester == enrollment.requester
            and challenge.target == enrollment.target
            and challenge.seat == enrollment.seat
            and challenge.administrator_policy == enrollment.administrator_policy
            and challenge.policy_generation == enrollment.policy_generation
            and challenge.attested_original_caller_uid == enrollment.requesting_uid
            and challenge.execution_uid == enrollment.execution_uid
            and any(challenge.origin_proof_binding)
            and 0
            < challenge.approval_deadline_ns
            <= enrollment.maximum_approval_deadline_ns
        )
