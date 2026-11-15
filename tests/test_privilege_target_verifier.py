"""Native-signature checks for signed target-exchange replies."""

from __future__ import annotations

import base64
import os
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from privilege_protocol import (
    BrokerPurpose,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
)
from privilege_protocol_v2 import ChallengeV2, SignaturePurposeV2, encode_challenge_v2
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    encode_target_execution_result_record,
)
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

_TARGET = PublicKey(b"target-broker")
_ROUTE = b"r" * 16
_REQUEST = b"q" * 16
_NONCE = b"n" * 32


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id",),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"stock-pkexec-v1",
        output_machine=b"requester",
        output_uid=1_000,
    )


def _challenge() -> ChallengeV2:
    return ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=_REQUEST,
        target_preflight_nonce=_NONCE,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=_ROUTE,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester",
        target=b"target-machine",
        seat=b"seat",
        attested_original_caller_uid=1_000,
        attested_original_caller_pid=42,
        attested_original_caller_start_identity=99,
        execution_uid=0,
        selected_key=b"SHA256:fixture-0406",
        administrator_policy=b"administrator-policy",
        origin_proof_binding=b"o" * 32,
        invocation=_invocation(),
    )


def _challenge_v4() -> ChallengeV2:
    return replace(
        _challenge(),
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        selected_key=b"",
        allowed_keys=(b"SHA256:fixture-0406",),
        hint_key=b"SHA256:fixture-0406",
    )


def _signed_challenge(
    *,
    challenge: ChallengeV2 | None = None,
    signer: PublicKey = _TARGET,
    signature: bytes = b"target-challenge-signature",
) -> SignedTargetChallenge:
    actual = _challenge() if challenge is None else challenge
    return SignedTargetChallenge(
        challenge=actual,
        frame=encode_challenge_v2(actual),
        signature=signature,
        signer=signer,
        origin_record=b"POR\x01fixture",
        origin_signature=b"origin-signature",
        origin_signer=PublicKey(b"requester-broker"),
    )


def _signed_result(
    *, signer: PublicKey = _TARGET, signature: bytes = b"target-result-signature"
) -> SignedTargetExecutionResult:
    state = TargetExecutionResult(
        operation=TargetExchangeOperation.APPROVE,
        outcome=TargetExecutionOutcome(
            request_id=_REQUEST,
            route_id=_ROUTE,
            target_preflight_nonce=_NONCE,
            challenge_digest=b"d" * 32,
            kind=TargetOutcomeKind.COMMITTED,
        ),
    )
    return SignedTargetExecutionResult(
        state=state,
        record=encode_target_execution_result_record(state),
        signature=signature,
        signer=signer,
    )


@dataclass(slots=True)
class _NativeVerifier:
    record: bytes | None = None
    key: PublicKey = _TARGET
    purpose: BrokerPurpose | None = None
    calls: list[tuple[bytes, bytes, PublicKey, BrokerPurpose]] = field(
        default_factory=list
    )

    def __call__(
        self, record: bytes, signature: bytes, key: PublicKey, purpose: BrokerPurpose
    ) -> VerifiedBrokerRecord:
        self.calls.append((record, signature, key, purpose))
        return VerifiedBrokerRecord(
            record=record if self.record is None else self.record,
            key=self.key,
            purpose=purpose if self.purpose is None else self.purpose,
        )


def test_native_verifier_accepts_exact_challenge_and_result_for_enrolled_bindings() -> (
    None
):
    native = _NativeVerifier()
    verifier = NativeTargetExchangeSignatureVerifier(native_verify=native)
    challenge = _signed_challenge()
    result = _signed_result()

    assert verifier.verify_challenge(
        challenge, broker_pin=_TARGET, route_id=_ROUTE, request_id=_REQUEST
    )
    assert verifier.verify_result(
        result, broker_pin=_TARGET, route_id=_ROUTE, request_id=_REQUEST
    )
    assert native.calls == [
        (
            challenge.frame,
            challenge.signature,
            _TARGET,
            BrokerPurpose.CHALLENGE_V2,
        ),
        (
            result.record,
            result.signature,
            _TARGET,
            BrokerPurpose.TARGET_EXCHANGE_RESULT_V1,
        ),
    ]


def test_native_verifier_refuses_substitution_wrong_bindings_and_wrong_purpose() -> (
    None
):
    challenge = _signed_challenge()
    result = _signed_result()
    native = _NativeVerifier(record=b"substituted")
    verifier = NativeTargetExchangeSignatureVerifier(native_verify=native)

    assert not verifier.verify_challenge(
        challenge, broker_pin=_TARGET, route_id=_ROUTE, request_id=_REQUEST
    )
    assert not NativeTargetExchangeSignatureVerifier(
        native_verify=_NativeVerifier()
    ).verify_challenge(
        replace(challenge, signer=PublicKey(b"wrong-target")),
        broker_pin=_TARGET,
        route_id=_ROUTE,
        request_id=_REQUEST,
    )
    assert not NativeTargetExchangeSignatureVerifier(
        native_verify=_NativeVerifier()
    ).verify_result(
        replace(
            result,
            state=replace(
                result.state, outcome=replace(result.state.outcome, route_id=b"x" * 16)
            ),
        ),
        broker_pin=_TARGET,
        route_id=_ROUTE,
        request_id=_REQUEST,
    )
    assert not NativeTargetExchangeSignatureVerifier(
        native_verify=_NativeVerifier(purpose=BrokerPurpose.ORIGIN)
    ).verify_result(result, broker_pin=_TARGET, route_id=_ROUTE, request_id=_REQUEST)


def test_target_exchange_result_purpose_has_its_pinned_native_helper_label() -> None:
    assert BrokerPurpose.TARGET_EXCHANGE_RESULT_V1.namespace == (
        b"omarchy-privilege-target-exchange-result-v1"
    )
    assert (
        BrokerPurpose.TARGET_EXCHANGE_RESULT_V1.helper_label
        == "target-exchange-result-v1"
    )


def _require_crypto_proof() -> Path:
    configured = os.environ.get("OMARCHY_PRIVILEGE_CRYPTO_PROOF")
    if not configured:
        pytest.skip(
            "set OMARCHY_PRIVILEGE_CRYPTO_PROOF for the offline proof-provider check"
        )
    proof = Path(configured).resolve()
    if not proof.is_dir():
        pytest.fail(f"configured fake-provider proof is not a directory: {proof}")
    return proof


def test_default_adapter_verifies_a_real_offline_target_result_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default adapter invokes the pinned helper, with no hardware access."""
    proof = _require_crypto_proof()
    key = tmp_path / "target-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = PublicKey(
        base64.b64decode(key.with_suffix(".pub").read_text(encoding="utf-8").split()[1])
    )
    unsigned = _signed_result(signer=public_key)
    signed = subprocess.run(
        [
            str(proof / "privilege-broker-sign"),
            "--purpose",
            "target-exchange-result-v1",
            "--key",
            str(key),
        ],
        input=unsigned.record,
        capture_output=True,
        check=False,
    )
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    monkeypatch.setenv(
        "OMARCHY_PRIVILEGE_VERIFY_HELPER", str(proof / "privilege-verify")
    )
    result = _signed_result(signer=public_key, signature=signed.stdout)

    assert NativeTargetExchangeSignatureVerifier().verify_result(
        result,
        broker_pin=public_key,
        route_id=_ROUTE,
        request_id=_REQUEST,
    )


def test_default_adapter_verifies_v4_challenges_only_in_the_v4_namespace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The public target verifier selects the native namespace from the canonical frame."""
    proof = _require_crypto_proof()
    key = tmp_path / "target-broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public_key = PublicKey(
        base64.b64decode(key.with_suffix(".pub").read_text(encoding="utf-8").split()[1])
    )
    unsigned = _signed_challenge(challenge=_challenge_v4(), signer=public_key)
    signed = subprocess.run(
        [
            str(proof / "privilege-broker-sign"),
            "--purpose",
            "challenge-v4",
            "--key",
            str(key),
        ],
        input=unsigned.frame,
        capture_output=True,
        check=False,
    )
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    monkeypatch.setenv(
        "OMARCHY_PRIVILEGE_VERIFY_HELPER", str(proof / "privilege-verify")
    )
    verifier = NativeTargetExchangeSignatureVerifier()
    signed_v4 = replace(unsigned, signature=signed.stdout)

    assert verifier.verify_challenge(
        signed_v4,
        broker_pin=public_key,
        route_id=_ROUTE,
        request_id=_REQUEST,
    )
    assert not verifier.verify_challenge(
        _signed_challenge(
            challenge=_challenge(), signer=public_key, signature=signed.stdout
        ),
        broker_pin=public_key,
        route_id=_ROUTE,
        request_id=_REQUEST,
    )
