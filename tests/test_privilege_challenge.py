"""Seat-side contracts for a native-verified target broker challenge."""

from __future__ import annotations

from dataclasses import dataclass, replace

import pytest
from privilege_challenge import (
    ChallengeEnrollment,
    NativeChallengeVerifier,
    SignedChallengeEnvelope,
)
from privilege_protocol import (
    BrokerPurpose,
    Challenge,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
    encode_challenge,
)

_TARGET_BROKER = PublicKey(b"target-broker-public-key")


def _challenge() -> Challenge:
    return Challenge(
        protocol_version=1,
        purpose=BrokerPurpose.CHALLENGE,
        request_id=b"r" * 16,
        nonce=b"n" * 32,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=b"o" * 16,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-broker",
        target=b"target-broker",
        seat=b"seat-broker",
        caller_uid=1000,
        caller_pid=123,
        caller_start_identity=456,
        execution_uid=0,
        selected_key=b"SHA256:fixture-0406",
        administrator_policy=b"ntw-root-policy-v1",
        invocation=Invocation(
            argv=(b"/usr/bin/id", b"-u"),
            executable_path=b"/usr/bin/id",
            executable_identity=b"id:fixture",
            working_directory=b"/",
            environment_policy=b"empty",
            output_machine=b"requester-broker",
            output_uid=1000,
        ),
    )


def _enrollment() -> ChallengeEnrollment:
    challenge = _challenge()
    return ChallengeEnrollment(
        target_broker=_TARGET_BROKER,
        route_id=challenge.route_id,
        requester=challenge.requester,
        target=challenge.target,
        seat=challenge.seat,
        selected_key=challenge.selected_key,
        administrator_policy=challenge.administrator_policy,
        policy_generation=challenge.policy_generation,
    )


@dataclass
class _NativeVerifier:
    key: PublicKey = _TARGET_BROKER
    purpose: BrokerPurpose = BrokerPurpose.CHALLENGE
    record: bytes | None = None
    failure: Exception | None = None
    calls: list[tuple[bytes, bytes, PublicKey, BrokerPurpose]] | None = None

    def __post_init__(self) -> None:
        if self.calls is None:
            self.calls = []

    def __call__(
        self, record: bytes, signature: bytes, key: PublicKey, purpose: BrokerPurpose
    ) -> VerifiedBrokerRecord:
        assert self.calls is not None
        self.calls.append((record, signature, key, purpose))
        if self.failure is not None:
            raise self.failure
        return VerifiedBrokerRecord(
            record=record if self.record is None else self.record,
            key=self.key,
            purpose=self.purpose,
        )


def _verifier(native: _NativeVerifier) -> NativeChallengeVerifier:
    return NativeChallengeVerifier(enrollment=_enrollment(), native_verify=native)


def _envelope(challenge: Challenge | None = None) -> SignedChallengeEnvelope:
    actual = _challenge() if challenge is None else challenge
    return SignedChallengeEnvelope(frame=encode_challenge(actual), signature=b"signature")


def test_native_verified_canonical_target_challenge_reaches_the_seat() -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)
    envelope = _envelope()

    result = verifier.verify(
        envelope, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE
    )

    assert result == _challenge()
    assert native.calls == [(envelope.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE)]


@pytest.mark.parametrize(
    "changed",
    [
        replace(_challenge(), route_id=b"x" * 16),
        replace(_challenge(), requester=b"wrong-requester"),
        replace(_challenge(), target=b"wrong-target"),
        replace(_challenge(), seat=b"wrong-seat"),
        replace(_challenge(), selected_key=b"SHA256:fixture-0407"),
        replace(_challenge(), administrator_policy=b"wrong-profile"),
        replace(_challenge(), policy_generation=8),
        replace(_challenge(), caller_uid=1001),
        replace(_challenge(), execution_uid=1000),
        replace(_challenge(), approval_deadline_ns=600_000_000_001),
    ],
)
def test_enrollment_mismatch_refuses_after_native_verification(changed: Challenge) -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)
    envelope = _envelope(changed)

    assert (
        verifier.verify(envelope, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE)
        is None
    )
    assert native.calls == [(envelope.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE)]


@pytest.mark.parametrize(
    ("broker_pin", "purpose"),
    [
        (PublicKey(b"wrong-target-broker"), BrokerPurpose.CHALLENGE),
        (_TARGET_BROKER, BrokerPurpose.ORIGIN),
        (_TARGET_BROKER, BrokerPurpose.APPROVAL),
    ],
)
def test_wrong_target_pin_or_namespace_refuses_before_native_verification(
    broker_pin: PublicKey, purpose: BrokerPurpose
) -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)

    assert verifier.verify(_envelope(), broker_pin=broker_pin, purpose=purpose) is None
    assert native.calls == []


def test_native_substitution_or_failure_refuses() -> None:
    envelope = _envelope()
    substituted = _NativeVerifier(record=encode_challenge(replace(_challenge(), route_id=b"x" * 16)))

    assert (
        _verifier(substituted).verify(
            envelope, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE
        )
        is None
    )
    assert (
        _verifier(_NativeVerifier(key=PublicKey(b"forged"))).verify(
            envelope, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE
        )
        is None
    )
    assert (
        _verifier(_NativeVerifier(purpose=BrokerPurpose.ORIGIN)).verify(
            envelope, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE
        )
        is None
    )


def test_mutable_or_noncanonical_envelope_refuses_without_a_popup_value() -> None:
    verifier = _verifier(_NativeVerifier())
    canonical = _envelope()
    mutated = SignedChallengeEnvelope(
        frame=canonical.frame + b"trailing", signature=canonical.signature
    )

    assert verifier.verify(object(), broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE) is None
    assert verifier.verify(mutated, broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE) is None


def test_native_error_refuses_without_decoding_transport_bytes() -> None:
    native = _NativeVerifier(failure=ValueError("native refusal"))
    verifier = _verifier(native)

    assert (
        verifier.verify(_envelope(), broker_pin=_TARGET_BROKER, purpose=BrokerPurpose.CHALLENGE)
        is None
    )
