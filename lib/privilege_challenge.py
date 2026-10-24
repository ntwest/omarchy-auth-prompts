"""Verify one target-broker challenge before a seat can request a PIN."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, final

from privilege_protocol import (
    MAX_APPROVAL_DEADLINE_NS,
    BrokerPurpose,
    Challenge,
    CryptoError,
    ProtocolError,
    PublicKey,
    VerifiedBrokerRecord,
    decode_challenge,
    encode_challenge,
    verify_broker_record,
)


class BrokerRecordVerifier(Protocol):
    """The fixed native broker verifier boundary."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        """Return the exact record verified by the native helper."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class SignedChallengeEnvelope:
    """Untrusted transport bytes for one signed target challenge."""

    frame: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class ChallengeEnrollment:
    """Root-enrolled immutable constraints for one target route."""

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
            or not self.requester
            or not self.target
            or not self.seat
            or not self.selected_key
            or not self.administrator_policy
            or self.policy_generation < 0
            or self.requesting_uid < 0
            or self.execution_uid != 0
            or not 0 < self.maximum_approval_deadline_ns <= MAX_APPROVAL_DEADLINE_NS
        ):
            raise ValueError("invalid immutable challenge enrollment")


@final
class NativeChallengeVerifier:
    """Accept only one exact native-verified challenge for the enrolled route."""

    def __init__(
        self,
        *,
        enrollment: ChallengeEnrollment,
        native_verify: BrokerRecordVerifier = verify_broker_record,
    ) -> None:
        self._enrollment: ChallengeEnrollment = enrollment
        self._native_verify: BrokerRecordVerifier = native_verify

    def verify(
        self, envelope: object, *, broker_pin: object, purpose: BrokerPurpose
    ) -> Challenge | None:
        """Return a canonical target challenge only after exact native verification."""
        if (
            not isinstance(envelope, SignedChallengeEnvelope)
            or not isinstance(broker_pin, PublicKey)
            or broker_pin != self._enrollment.target_broker
            or purpose is not BrokerPurpose.CHALLENGE
            or not envelope.frame
            or not envelope.signature
        ):
            return None
        try:
            verified = self._native_verify(
                envelope.frame,
                envelope.signature,
                self._enrollment.target_broker,
                BrokerPurpose.CHALLENGE,
            )
            if (
                verified.key != self._enrollment.target_broker
                or verified.purpose is not BrokerPurpose.CHALLENGE
                or verified.record != envelope.frame
            ):
                return None
            challenge = decode_challenge(verified.record)
            if encode_challenge(challenge) != envelope.frame or not self._matches(challenge):
                return None
        except (CryptoError, ProtocolError, ValueError):
            return None
        return challenge

    def _matches(self, challenge: Challenge) -> bool:
        enrollment = self._enrollment
        return (
            challenge.protocol_version == 1
            and challenge.purpose is BrokerPurpose.CHALLENGE
            and challenge.route_id == enrollment.route_id
            and challenge.requester == enrollment.requester
            and challenge.target == enrollment.target
            and challenge.seat == enrollment.seat
            and challenge.selected_key == enrollment.selected_key
            and challenge.administrator_policy == enrollment.administrator_policy
            and challenge.policy_generation == enrollment.policy_generation
            and challenge.caller_uid == enrollment.requesting_uid
            and challenge.execution_uid == enrollment.execution_uid
            and 0 < challenge.approval_deadline_ns <= enrollment.maximum_approval_deadline_ns
        )
