"""Seat-side checks for signed PST v1 status recovery records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest
from privilege_protocol import PublicKey
from privilege_status import (
    RecoveredStatus,
    RecoveryStatusKind,
    SignedStatusEnvelope,
    StatusChallengeEnrollment,
    StatusRecoveryVerifier,
    StatusSignaturePurpose,
    VerifiedStatusRecord,
    decode_status_challenge,
    encode_status_challenge,
    encode_status_outcome,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_TARGET = PublicKey(b"target-broker-key")
_REQUEST = bytes(range(1, 17))
_ROUTE = bytes(range(33, 49))
_NONCE = bytes(range(65, 97))
_BOOT = bytes(range(32))
_REQUESTER = b"requester-broker-key"


def _challenge_record() -> bytes:
    return encode_status_challenge(
        request_id=_REQUEST,
        route_id=_ROUTE,
        target_nonce=_NONCE,
        target_boot_identity=_BOOT,
        policy_generation=7,
        target_broker=_TARGET.value,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        response_deadline_ns=120_000_000_000,
    )


def _enrollment() -> StatusChallengeEnrollment:
    return StatusChallengeEnrollment(
        target_broker=_TARGET,
        route_id=_ROUTE,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        policy_generation=7,
        maximum_response_deadline_ns=600_000_000_000,
    )


@dataclass
class _NativeVerifier:
    key: PublicKey = _TARGET
    purpose: StatusSignaturePurpose = StatusSignaturePurpose.RECOVERY_STATUS_V1
    record: bytes | None = None
    failure: Exception | None = None
    calls: list[tuple[bytes, bytes, PublicKey, StatusSignaturePurpose]] | None = None

    def __post_init__(self) -> None:
        if self.calls is None:
            self.calls = []

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: StatusSignaturePurpose,
    ) -> VerifiedStatusRecord:
        assert self.calls is not None
        self.calls.append((record, signature, key, purpose))
        if self.failure is not None:
            raise self.failure
        return VerifiedStatusRecord(
            record=record if self.record is None else self.record,
            key=self.key,
            purpose=self.purpose,
        )


@dataclass
class _Clock:
    value_ns: int = 1_000

    def now_ns(self) -> int:
        return self.value_ns


def _verifier(native: _NativeVerifier, *, clock: _Clock | None = None) -> StatusRecoveryVerifier:
    return StatusRecoveryVerifier(enrollment=_enrollment(), native_verify=native, clock=clock)


def _challenge_envelope(record: bytes | None = None) -> SignedStatusEnvelope:
    return SignedStatusEnvelope(record=_challenge_record() if record is None else record, signature=b"sig")


def _malformed_envelope(*, record: object, signature: object) -> SignedStatusEnvelope:
    envelope = object.__new__(SignedStatusEnvelope)
    object.__setattr__(envelope, "record", record)
    object.__setattr__(envelope, "signature", signature)
    return envelope


def test_verified_target_challenge_binds_the_recovery_request() -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)
    envelope = _challenge_envelope()

    challenge = verifier.verify_challenge(envelope, broker_pin=_TARGET, request_id=_REQUEST)

    assert challenge is not None
    assert challenge.request_id == _REQUEST
    assert challenge.route_id == _ROUTE
    assert challenge.target_nonce == _NONCE
    assert native.calls == [
        (envelope.record, b"sig", _TARGET, StatusSignaturePurpose.RECOVERY_STATUS_V1)
    ]


def test_self_requesting_target_accepts_a_nonzero_target_generation() -> None:
    """A native requester proof may fence a self-requesting target generation."""
    enrollment = StatusChallengeEnrollment(
        target_broker=_TARGET,
        route_id=_ROUTE,
        requester_broker=_TARGET.value,
        requester_uid=1000,
        policy_generation=None,
    )
    verifier = StatusRecoveryVerifier(
        enrollment=enrollment, native_verify=_NativeVerifier()
    )
    record = _changed_challenge(policy_generation=2, requester_broker=_TARGET.value)

    assert (
        verifier.verify_challenge(
            _challenge_envelope(record), broker_pin=_TARGET, request_id=_REQUEST
        )
        is not None
    )


def test_generation_delegation_requires_one_self_requesting_broker() -> None:
    """A distinct requester cannot delegate policy generation to a target proof."""
    with pytest.raises(ValueError, match="recovery-status enrollment"):
        StatusChallengeEnrollment(
            target_broker=_TARGET,
            route_id=_ROUTE,
            requester_broker=_REQUESTER,
            requester_uid=1000,
            policy_generation=None,
        )


def _changed_challenge(**changes: bytes | int) -> bytes:
    route_id = changes.get("route_id", _ROUTE)
    target_boot_identity = changes.get("target_boot_identity", _BOOT)
    policy_generation = changes.get("policy_generation", 7)
    target_broker = changes.get("target_broker", _TARGET.value)
    requester_broker = changes.get("requester_broker", _REQUESTER)
    requester_uid = changes.get("requester_uid", 1000)
    response_deadline_ns = changes.get("response_deadline_ns", 120_000_000_000)
    if (
        not isinstance(route_id, bytes)
        or not isinstance(target_boot_identity, bytes)
        or not isinstance(policy_generation, int)
        or not isinstance(target_broker, bytes)
        or not isinstance(requester_broker, bytes)
        or not isinstance(requester_uid, int)
        or not isinstance(response_deadline_ns, int)
    ):
        raise AssertionError("fixture field has the wrong type")
    return encode_status_challenge(
        request_id=_REQUEST,
        route_id=route_id,
        target_nonce=_NONCE,
        target_boot_identity=target_boot_identity,
        policy_generation=policy_generation,
        target_broker=target_broker,
        requester_broker=requester_broker,
        requester_uid=requester_uid,
        response_deadline_ns=response_deadline_ns,
    )


def _too_short_deadline() -> bytes:
    return _changed_challenge(response_deadline_ns=119_000_000_000)


@pytest.mark.parametrize(
    ("record_factory", "maximum_deadline"),
    [
        (lambda: _changed_challenge(route_id=b"x" * 16), 600_000_000_000),
        (lambda: _changed_challenge(policy_generation=8), 600_000_000_000),
        (lambda: _changed_challenge(target_broker=b"other-target"), 600_000_000_000),
        (lambda: _changed_challenge(requester_broker=b"other-requester"), 600_000_000_000),
        (lambda: _changed_challenge(requester_uid=1001), 600_000_000_000),
        (_too_short_deadline, 118_000_000_000),
    ],
)
def test_challenge_enrollment_mismatch_is_refused(
    record_factory: Callable[[], bytes], maximum_deadline: int
) -> None:
    native = _NativeVerifier()
    enrollment = StatusChallengeEnrollment(
        target_broker=_TARGET,
        route_id=_ROUTE,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        policy_generation=7,
        maximum_response_deadline_ns=maximum_deadline,
    )
    verifier = StatusRecoveryVerifier(enrollment=enrollment, native_verify=native)

    assert (
        verifier.verify_challenge(
            _challenge_envelope(record_factory()), broker_pin=_TARGET, request_id=_REQUEST
        )
        is None
    )


def test_signed_current_boot_identity_is_accepted_after_reboot() -> None:
    verifier = _verifier(_NativeVerifier())
    rebooted = _changed_challenge(target_boot_identity=b"rebooted-target-boot-identity-00")

    challenge = verifier.verify_challenge(
        _challenge_envelope(rebooted), broker_pin=_TARGET, request_id=_REQUEST
    )

    assert challenge is not None
    assert challenge.record.target_boot_identity == b"rebooted-target-boot-identity-00"
    outcome = encode_status_outcome(challenge=challenge, kind=RecoveryStatusKind.EXITED, code=0)
    assert verifier.verify_outcome(SignedStatusEnvelope(outcome, b"outcome"), challenge=challenge) == (
        RecoveredStatus(RecoveryStatusKind.EXITED, 0, True)
    )


def test_zero_boot_identity_is_refused_even_when_the_target_signature_verifies() -> None:
    verifier = _verifier(_NativeVerifier())
    zero_boot = _changed_challenge(target_boot_identity=bytes(32))

    assert (
        verifier.verify_challenge(
            _challenge_envelope(zero_boot), broker_pin=_TARGET, request_id=_REQUEST
        )
        is None
    )


def test_terminal_outcome_from_an_old_boot_cannot_answer_a_rebooted_challenge() -> None:
    verifier = _verifier(_NativeVerifier())
    old_challenge = verifier.verify_challenge(
        _challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST
    )
    rebooted_challenge = verifier.verify_challenge(
        _challenge_envelope(_changed_challenge(target_boot_identity=b"rebooted-target-boot-identity-00")),
        broker_pin=_TARGET,
        request_id=_REQUEST,
    )
    assert old_challenge is not None
    assert rebooted_challenge is not None
    old_terminal = encode_status_outcome(
        challenge=old_challenge, kind=RecoveryStatusKind.NOT_STARTED
    )

    assert verifier.verify_outcome(
        SignedStatusEnvelope(old_terminal, b"outcome"), challenge=rebooted_challenge
    ) == verifier.unknown()


def test_wrong_pin_or_native_substitution_refuses_the_challenge() -> None:
    envelope = _challenge_envelope()

    assert _verifier(_NativeVerifier()).verify_challenge(
        envelope, broker_pin=PublicKey(b"wrong-target"), request_id=_REQUEST
    ) is None
    assert _verifier(_NativeVerifier(key=PublicKey(b"wrong-target"))).verify_challenge(
        envelope, broker_pin=_TARGET, request_id=_REQUEST
    ) is None
    assert _verifier(
        _NativeVerifier(purpose=StatusSignaturePurpose.UNRELATED)
    ).verify_challenge(envelope, broker_pin=_TARGET, request_id=_REQUEST) is None
    assert _verifier(_NativeVerifier(failure=ValueError("refused"))).verify_challenge(
        envelope, broker_pin=_TARGET, request_id=_REQUEST
    ) is None


def test_challenge_for_a_different_request_is_refused_before_it_can_bind_an_outcome() -> None:
    native = _NativeVerifier()

    assert (
        _verifier(native).verify_challenge(
            _challenge_envelope(), broker_pin=_TARGET, request_id=b"different-request"
        )
        is None
    )
    assert native.calls == []


@pytest.mark.parametrize(
    ("record", "signature"),
    [
        (object(), b"signature"),
        (b"challenge", object()),
        (bytearray(b"challenge"), b"signature"),
        (b"challenge", bytearray(b"signature")),
    ],
)
def test_malformed_challenge_envelope_fields_refuse_before_native_verification(
    record: object, signature: object
) -> None:
    native = _NativeVerifier()

    assert (
        _verifier(native).verify_challenge(
            _malformed_envelope(record=record, signature=signature),
            broker_pin=_TARGET,
            request_id=_REQUEST,
        )
        is None
    )
    assert native.calls == []


@pytest.mark.parametrize(
    ("kind", "code"),
    [
        (RecoveryStatusKind.NOT_STARTED, None),
        (RecoveryStatusKind.COMMITTED, None),
        (RecoveryStatusKind.EXITED, 42),
        (RecoveryStatusKind.SIGNALED, 15),
    ],
)
def test_verified_outcome_binds_the_verified_challenge(
    kind: RecoveryStatusKind, code: int | None
) -> None:
    verifier = _verifier(_NativeVerifier())
    challenge = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert challenge is not None
    outcome = encode_status_outcome(challenge=challenge, kind=kind, code=code)

    recovered = verifier.verify_outcome(SignedStatusEnvelope(outcome, b"outcome"), challenge=challenge)

    assert recovered.kind is kind
    assert recovered.code == code
    assert recovered.authenticated


def test_unsigned_or_mismatched_outcome_is_unknown_without_retry() -> None:
    verifier = _verifier(_NativeVerifier())
    challenge = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert challenge is not None
    valid = encode_status_outcome(challenge=challenge, kind=RecoveryStatusKind.EXITED, code=0)
    changed = bytearray(valid)
    changed[5] ^= 1

    unsigned = verifier.verify_outcome(object(), challenge=challenge)
    mismatched = verifier.verify_outcome(SignedStatusEnvelope(bytes(changed), b"outcome"), challenge=challenge)

    assert unsigned == verifier.unknown()
    assert mismatched == verifier.unknown()


@pytest.mark.parametrize(
    ("record", "signature"),
    [
        (object(), b"signature"),
        (b"outcome", object()),
        (bytearray(b"outcome"), b"signature"),
        (b"outcome", bytearray(b"signature")),
    ],
)
def test_malformed_outcome_envelope_fields_return_unknown_without_native_verification(
    record: object, signature: object
) -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)
    challenge = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert challenge is not None

    assert verifier.verify_outcome(
        _malformed_envelope(record=record, signature=signature), challenge=challenge
    ) == verifier.unknown()
    assert native.calls == [
        (_challenge_record(), b"sig", _TARGET, StatusSignaturePurpose.RECOVERY_STATUS_V1)
    ]


def test_outcome_rejects_substituted_native_record_and_replayed_challenge() -> None:
    native = _NativeVerifier()
    verifier = _verifier(native)
    challenge = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert challenge is not None
    outcome = encode_status_outcome(challenge=challenge, kind=RecoveryStatusKind.COMMITTED)
    altered = bytearray(outcome)
    altered[5] ^= 1
    native.record = bytes(altered)

    assert verifier.verify_outcome(SignedStatusEnvelope(outcome, b"outcome"), challenge=challenge) == verifier.unknown()
    assert verifier.verify_outcome(SignedStatusEnvelope(outcome, b"outcome"), challenge=challenge) == verifier.unknown()


def test_expired_or_saturated_challenge_cannot_stay_pending_or_accept_an_outcome() -> None:
    clock = _Clock()
    native = _NativeVerifier()
    enrollment = StatusChallengeEnrollment(
        target_broker=_TARGET,
        route_id=_ROUTE,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        policy_generation=7,
        maximum_pending=1,
    )
    verifier = StatusRecoveryVerifier(enrollment=enrollment, native_verify=native, clock=clock)
    challenge = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert challenge is not None
    assert verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST) is None
    clock.value_ns += 120_000_000_000

    assert verifier.verify_outcome(
        SignedStatusEnvelope(
            encode_status_outcome(challenge=challenge, kind=RecoveryStatusKind.COMMITTED), b"outcome"
        ),
        challenge=challenge,
    ) == verifier.unknown()
    replacement = verifier.verify_challenge(_challenge_envelope(), broker_pin=_TARGET, request_id=_REQUEST)
    assert replacement is not None


def test_parser_refuses_noncanonical_status_challenge() -> None:
    record = _challenge_record()

    with pytest.raises(ValueError):
        decode_status_challenge(record + b"trailing")
