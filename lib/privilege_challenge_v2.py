"""Verify a version-two target challenge before a seat can request a PIN.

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
)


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

    def __post_init__(self) -> None:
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
            verified = self._native_verify(
                envelope.frame,
                envelope.signature,
                self._enrollment.target_broker,
                BrokerPurpose.CHALLENGE_V2,
            )
            if (
                verified.key != self._enrollment.target_broker
                or verified.purpose is not BrokerPurpose.CHALLENGE_V2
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

    def _matches(self, challenge: ChallengeV2) -> bool:
        enrollment = self._enrollment
        return (
            challenge.protocol_version == 2
            and challenge.purpose is SignaturePurposeV2.CHALLENGE_V2
            and challenge.route_id == enrollment.route_id
            and challenge.requester == enrollment.requester
            and challenge.target == enrollment.target
            and challenge.seat == enrollment.seat
            and challenge.selected_key == enrollment.selected_key
            and challenge.administrator_policy == enrollment.administrator_policy
            and challenge.policy_generation == enrollment.policy_generation
            and challenge.attested_original_caller_uid == enrollment.requesting_uid
            and challenge.execution_uid == enrollment.execution_uid
            and any(challenge.origin_proof_binding)
            and 0
            < challenge.approval_deadline_ns
            <= enrollment.maximum_approval_deadline_ns
        )
