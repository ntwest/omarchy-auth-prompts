"""Seat-side refusal tests for a native-verified v2 target challenge."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

import pytest
from privilege_challenge_v2 import (
    ChallengeV2Enrollment,
    NativeChallengeV2Verifier,
    SignedChallengeV2Envelope,
)
from privilege_protocol import (
    BrokerPurpose,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
    verify_broker_record,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    encode_challenge_v2,
)

_KEY_0406 = b"SHA256:fixture-0406"
_KEY_0407 = b"SHA256:fixture-0407"

if TYPE_CHECKING:
    from pathlib import Path

_TARGET_BROKER = PublicKey(b"target-broker-public-key")


def _challenge() -> ChallengeV2:
    return ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=b"r" * 16,
        target_preflight_nonce=b"n" * 32,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=b"o" * 16,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-machine",
        target=b"target-machine",
        seat=b"seat-machine",
        attested_original_caller_uid=1000,
        attested_original_caller_pid=4242,
        attested_original_caller_start_identity=123456,
        execution_uid=0,
        selected_key=b"SHA256:fixture-0406",
        administrator_policy=b"administrator-policy",
        origin_proof_binding=b"b" * 32,
        invocation=Invocation(
            argv=(b"/usr/bin/id", b"--user"),
            executable_path=b"/usr/bin/id",
            executable_identity=b"dev:ino:mode",
            working_directory=b"/",
            environment_policy=b"stock-pkexec-v1",
            output_machine=b"requester-machine",
            output_uid=1000,
        ),
    )


def _enrollment() -> ChallengeV2Enrollment:
    challenge = _challenge()
    return ChallengeV2Enrollment(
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
    purpose: BrokerPurpose = BrokerPurpose.CHALLENGE_V2
    record: bytes | None = None
    failure: Exception | None = None
    calls: list[tuple[bytes, bytes, PublicKey, BrokerPurpose]] | None = None

    def __post_init__(self) -> None:
        if self.calls is None:
            self.calls = []

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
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


def _challenge_v4(**changes: object) -> ChallengeV2:
    base = replace(
        _challenge(),
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        selected_key=b"",
        allowed_keys=(_KEY_0406, _KEY_0407),
        hint_key=_KEY_0407,
    )
    return replace(base, **changes)


def _verifier_v4(native: _NativeVerifier) -> NativeChallengeV2Verifier:
    return NativeChallengeV2Verifier(
        enrollment=replace(_enrollment(), allowed_keys=(_KEY_0406, _KEY_0407)),
        native_verify=native,
    )


def _verifier(native: _NativeVerifier) -> NativeChallengeV2Verifier:
    return NativeChallengeV2Verifier(enrollment=_enrollment(), native_verify=native)


def _envelope(challenge: ChallengeV2 | None = None) -> SignedChallengeV2Envelope:
    actual = _challenge() if challenge is None else challenge
    return SignedChallengeV2Envelope(
        frame=encode_challenge_v2(actual), signature=b"signature"
    )


def test_native_verified_canonical_v2_target_challenge_is_accepted() -> None:
    native = _NativeVerifier()
    envelope = _envelope()

    result = _verifier(native).verify(envelope, broker_pin=_TARGET_BROKER)

    assert result == _challenge()
    assert native.calls == [
        (envelope.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE_V2)
    ]


@pytest.mark.parametrize(
    "changed",
    [
        replace(_challenge(), route_id=b"x" * 16),
        replace(_challenge(), requester=b"wrong-requester"),
        replace(_challenge(), target=b"wrong-target"),
        replace(_challenge(), seat=b"wrong-seat"),
        replace(_challenge(), selected_key=b"SHA256:fixture-0407"),
        replace(_challenge(), administrator_policy=b"wrong-policy"),
        replace(_challenge(), policy_generation=8),
        replace(_challenge(), attested_original_caller_uid=1001),
        replace(_challenge(), execution_uid=1000),
        replace(_challenge(), approval_deadline_ns=600_000_000_001),
        replace(_challenge(), origin_proof_binding=bytes(32)),
    ],
)
def test_enrollment_or_origin_binding_mismatch_refuses_after_native_verification(
    changed: ChallengeV2,
) -> None:
    native = _NativeVerifier()
    envelope = _envelope(changed)

    assert _verifier(native).verify(envelope, broker_pin=_TARGET_BROKER) is None
    assert native.calls == [
        (envelope.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE_V2)
    ]


def test_wrong_broker_pin_refuses_before_native_verification() -> None:
    native = _NativeVerifier()

    assert (
        _verifier(native).verify(_envelope(), broker_pin=PublicKey(b"wrong-broker"))
        is None
    )
    assert native.calls == []


@pytest.mark.parametrize(
    "native",
    [
        _NativeVerifier(
            record=encode_challenge_v2(replace(_challenge(), route_id=b"x" * 16))
        ),
        _NativeVerifier(key=PublicKey(b"forged-broker")),
        _NativeVerifier(purpose=BrokerPurpose.ORIGIN),
        _NativeVerifier(failure=ValueError("native refusal")),
    ],
)
def test_native_substitution_or_failure_refuses(native: _NativeVerifier) -> None:
    assert _verifier(native).verify(_envelope(), broker_pin=_TARGET_BROKER) is None


def test_noncanonical_or_wrong_transport_value_refuses_without_native_verification() -> (
    None
):
    native = _NativeVerifier()
    canonical = _envelope()
    trailing = SignedChallengeV2Envelope(
        frame=canonical.frame + b"trailing",
        signature=canonical.signature,
    )

    assert _verifier(native).verify(object(), broker_pin=_TARGET_BROKER) is None
    assert _verifier(native).verify(trailing, broker_pin=_TARGET_BROKER) is None
    assert native.calls == [
        (trailing.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE_V2)
    ]


def test_v2_broker_purpose_uses_the_native_challenge_v2_label() -> None:
    assert BrokerPurpose.CHALLENGE_V2.namespace == b"omarchy-privilege-challenge-v2"
    assert BrokerPurpose.CHALLENGE_V2.helper_label == "challenge-v2"


def test_native_adapter_invokes_the_dedicated_challenge_v2_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    envelope = _envelope()
    argument_file = tmp_path / "purpose"
    response = b"".join(
        (
            b"PVFY\x01\x06",
            len(_TARGET_BROKER.value).to_bytes(4, "big"),
            _TARGET_BROKER.value,
            len(envelope.frame).to_bytes(4, "big"),
            envelope.frame,
        )
    )
    helper = tmp_path / "privilege-verify"
    helper.write_text(
        "#!/usr/bin/python3\n"
        "from pathlib import Path\n"
        "import sys\n"
        "sys.stdin.buffer.read()\n"
        f"Path({str(argument_file)!r}).write_text(sys.argv[-1], encoding='utf-8')\n"
        f"sys.stdout.buffer.write({response!r})\n",
        encoding="utf-8",
    )
    helper.chmod(0o700)
    monkeypatch.setenv("OMARCHY_PRIVILEGE_VERIFY_HELPER", str(helper))

    result = verify_broker_record(
        envelope.frame,
        envelope.signature,
        _TARGET_BROKER,
        BrokerPurpose.CHALLENGE_V2,
    )

    assert result.record == envelope.frame
    assert result.key == _TARGET_BROKER
    assert result.purpose is BrokerPurpose.CHALLENGE_V2
    assert argument_file.read_text(encoding="utf-8") == "challenge-v2"


def test_v4_challenge_verifies_against_enrolled_set() -> None:
    challenge = _challenge_v4()
    envelope = _envelope(challenge)
    native = _NativeVerifier(purpose=BrokerPurpose.CHALLENGE_V4)

    assert _verifier_v4(native).verify(envelope, broker_pin=_TARGET_BROKER) == challenge
    assert native.calls == [
        (envelope.frame, b"signature", _TARGET_BROKER, BrokerPurpose.CHALLENGE_V4)
    ]
    one_key = _challenge_v4(allowed_keys=(_KEY_0406,), hint_key=_KEY_0406)
    assert (
        _verifier_v4(native).verify(_envelope(one_key), broker_pin=_TARGET_BROKER)
        == one_key
    )


@pytest.mark.parametrize(
    "changed",
    [
        _challenge_v4(allowed_keys=(_KEY_0406, b"SHA256:foreign"), hint_key=_KEY_0406),
        _challenge_v4(allowed_keys=(b"SHA256:foreign",), hint_key=b"SHA256:foreign"),
        _challenge_v4(
            allowed_keys=(_KEY_0406, _KEY_0407, b"SHA256:zzz-extra"), hint_key=_KEY_0406
        ),
        _challenge_v4(route_id=b"x" * 16),
    ],
)
def test_v4_challenge_with_foreign_key_refuses(changed: ChallengeV2) -> None:
    native = _NativeVerifier(purpose=BrokerPurpose.CHALLENGE_V4)

    assert (
        _verifier_v4(native).verify(_envelope(changed), broker_pin=_TARGET_BROKER)
        is None
    )


def test_v4_challenge_refuses_without_enrolled_key_set_or_under_v2_purpose() -> None:
    v4_native = _NativeVerifier(purpose=BrokerPurpose.CHALLENGE_V4)
    assert (
        _verifier(v4_native).verify(_envelope(_challenge_v4()), broker_pin=_TARGET_BROKER)
        is None
    )
    v2_native = _NativeVerifier(purpose=BrokerPurpose.CHALLENGE_V2)
    assert (
        _verifier_v4(v2_native).verify(
            _envelope(_challenge_v4()), broker_pin=_TARGET_BROKER
        )
        is None
    )


def test_enrollment_refuses_an_invalid_allowed_key_set() -> None:
    with pytest.raises(ValueError, match="allowed"):
        replace(_enrollment(), allowed_keys=(_KEY_0406, _KEY_0406))
