"""Seat-side refusal tests for the v2 signed origin-proof sidecar."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

import pytest
from privilege_origin_v2 import (
    OriginProofEnrollment,
    OriginProofSidecar,
    OriginProofVerifier,
    invocation_digest_v1,
)
from privilege_protocol import (
    BrokerPurpose,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    origin_proof_binding_digest,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_REQUESTER_BROKER = PublicKey(b"requester-broker-public-key")


def _challenge() -> ChallengeV2:
    record = b"pending"
    signature = b"pending-signature"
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
        origin_proof_binding=origin_proof_binding_digest(record, signature),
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


def _origin_record(challenge: ChallengeV2) -> bytes:
    return b"".join(
        (
            b"POR\x01",
            challenge.route_id,
            challenge.request_id,
            challenge.target_preflight_nonce,
            struct.pack(">Q", challenge.attested_original_caller_uid),
            struct.pack(">Q", challenge.attested_original_caller_pid),
            struct.pack(">Q", challenge.attested_original_caller_start_identity),
            struct.pack(">I", len(invocation_digest_v1(challenge))),
            invocation_digest_v1(challenge),
            struct.pack(">I", len(_REQUESTER_BROKER.value)),
            _REQUESTER_BROKER.value,
        )
    )


def _sidecar(challenge: ChallengeV2) -> OriginProofSidecar:
    record = _origin_record(challenge)
    signature = b"origin-signature\x00is-binary"
    return OriginProofSidecar(record=record, signature=signature)


def _bound_challenge(
    challenge: ChallengeV2, sidecar: OriginProofSidecar
) -> ChallengeV2:
    return replace(
        challenge,
        origin_proof_binding=origin_proof_binding_digest(
            sidecar.record, sidecar.signature
        ),
    )


def _enrollment(challenge: ChallengeV2) -> OriginProofEnrollment:
    return OriginProofEnrollment(
        requester_broker=_REQUESTER_BROKER,
        route_id=challenge.route_id,
    )


@dataclass
class _NativeVerifier:
    key: PublicKey = _REQUESTER_BROKER
    purpose: BrokerPurpose = BrokerPurpose.ORIGIN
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


def _verifier(challenge: ChallengeV2, native: _NativeVerifier) -> OriginProofVerifier:
    return OriginProofVerifier(enrollment=_enrollment(challenge), native_verify=native)


def _wrong_magic(value: bytes) -> bytes:
    return value[:4] + b"X" + value[5:]


def _trailing(value: bytes) -> bytes:
    return value + b"trailing"


def _wrong_request(value: bytes) -> bytes:
    return value[:20] + b"x" * 16 + value[36:]


def _wrong_nonce(value: bytes) -> bytes:
    return value[:36] + b"x" * 32 + value[68:]


def _wrong_uid(value: bytes) -> bytes:
    return value[:68] + struct.pack(">Q", 1001) + value[76:]


def _wrong_pid(value: bytes) -> bytes:
    return value[:76] + struct.pack(">Q", 7) + value[84:]


def _wrong_start(value: bytes) -> bytes:
    return value[:84] + struct.pack(">Q", 7) + value[92:]


def _wrong_piv(value: bytes) -> bytes:
    return value[:96] + b"x" * 32 + value[128:]


def _changed_request(value: ChallengeV2) -> ChallengeV2:
    return replace(value, request_id=b"q" * 16)


def _changed_nonce(value: ChallengeV2) -> ChallengeV2:
    return replace(value, target_preflight_nonce=b"q" * 32)


def _changed_uid(value: ChallengeV2) -> ChallengeV2:
    return replace(value, attested_original_caller_uid=1001)


def _changed_pid(value: ChallengeV2) -> ChallengeV2:
    return replace(value, attested_original_caller_pid=7)


def _changed_start(value: ChallengeV2) -> ChallengeV2:
    return replace(value, attested_original_caller_start_identity=7)


def _changed_invocation(value: ChallengeV2) -> ChallengeV2:
    return replace(
        value, invocation=replace(value.invocation, argv=(b"/usr/bin/false",))
    )


def test_verified_origin_sidecar_matches_every_attested_v2_field() -> None:
    provisional = _challenge()
    sidecar = _sidecar(provisional)
    challenge = _bound_challenge(provisional, sidecar)
    native = _NativeVerifier()

    proof = _verifier(challenge, native).verify(challenge, sidecar)

    assert proof is not None
    assert proof.request_id == challenge.request_id
    assert proof.invocation_digest == invocation_digest_v1(challenge)
    assert native.calls == [
        (sidecar.record, sidecar.signature, _REQUESTER_BROKER, BrokerPurpose.ORIGIN)
    ]


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_wrong_magic, id="magic"),
        pytest.param(_trailing, id="trailing"),
        pytest.param(_wrong_request, id="request"),
        pytest.param(_wrong_nonce, id="nonce"),
        pytest.param(_wrong_uid, id="uid"),
        pytest.param(_wrong_pid, id="pid"),
        pytest.param(_wrong_start, id="start"),
        pytest.param(_wrong_piv, id="piv"),
    ],
)
def test_mismatched_or_noncanonical_por_refuses_before_native_verification(
    change: Callable[[bytes], bytes],
) -> None:
    provisional = _challenge()
    original = _sidecar(provisional)
    modified = OriginProofSidecar(
        record=change(original.record), signature=original.signature
    )
    challenge = _bound_challenge(provisional, modified)
    native = _NativeVerifier()

    assert _verifier(challenge, native).verify(challenge, modified) is None
    assert native.calls == []


@pytest.mark.parametrize(
    "changed_challenge",
    [
        pytest.param(_changed_request, id="request"),
        pytest.param(_changed_nonce, id="nonce"),
        pytest.param(_changed_uid, id="uid"),
        pytest.param(_changed_pid, id="pid"),
        pytest.param(_changed_start, id="start"),
        pytest.param(_changed_invocation, id="invocation"),
    ],
)
def test_challenge_field_substitution_refuses_before_native_verification(
    changed_challenge: Callable[[ChallengeV2], ChallengeV2],
) -> None:
    provisional = _challenge()
    sidecar = _sidecar(provisional)
    challenge = _bound_challenge(changed_challenge(provisional), sidecar)
    native = _NativeVerifier()

    assert _verifier(challenge, native).verify(challenge, sidecar) is None
    assert native.calls == []


def test_changed_signature_invalidates_the_origin_proof_binding_before_verification() -> (
    None
):
    provisional = _challenge()
    sidecar = _sidecar(provisional)
    challenge = _bound_challenge(provisional, sidecar)
    native = _NativeVerifier()

    assert (
        _verifier(challenge, native).verify(
            challenge,
            OriginProofSidecar(record=sidecar.record, signature=b"other-signature"),
        )
        is None
    )
    assert native.calls == []


def test_different_requester_broker_or_enrolled_route_refuses_before_verification() -> (
    None
):
    provisional = _challenge()
    sidecar = _sidecar(provisional)
    challenge = _bound_challenge(provisional, sidecar)
    key_offset = 132
    substituted = OriginProofSidecar(
        record=sidecar.record[:key_offset] + b"x" * len(_REQUESTER_BROKER.value),
        signature=sidecar.signature,
    )
    native = _NativeVerifier()

    assert _verifier(challenge, native).verify(challenge, substituted) is None
    assert native.calls == []
    different_route = OriginProofEnrollment(
        requester_broker=_REQUESTER_BROKER,
        route_id=b"x" * 16,
    )
    assert (
        OriginProofVerifier(enrollment=different_route, native_verify=native).verify(
            challenge, sidecar
        )
        is None
    )
    assert native.calls == []


@pytest.mark.parametrize(
    "native",
    [
        pytest.param(_NativeVerifier(key=PublicKey(b"other")), id="wrong-key"),
        pytest.param(
            _NativeVerifier(purpose=BrokerPurpose.CHALLENGE), id="wrong-purpose"
        ),
        pytest.param(_NativeVerifier(record=b"substituted"), id="substituted-record"),
        pytest.param(
            _NativeVerifier(failure=ValueError("refused")), id="native-refusal"
        ),
    ],
)
def test_native_signature_verifier_substitution_or_refusal_stops_the_sidecar(
    native: _NativeVerifier,
) -> None:
    provisional = _challenge()
    sidecar = _sidecar(provisional)
    challenge = _bound_challenge(provisional, sidecar)

    assert _verifier(challenge, native).verify(challenge, sidecar) is None
    assert native.calls == [
        (sidecar.record, sidecar.signature, _REQUESTER_BROKER, BrokerPurpose.ORIGIN)
    ]


def test_invalid_origin_proof_enrollment_refuses_empty_and_zero_identifiers() -> None:
    with pytest.raises(ValueError):
        OriginProofEnrollment(requester_broker=PublicKey(b""), route_id=b"o" * 16)
    with pytest.raises(ValueError):
        OriginProofEnrollment(requester_broker=_REQUESTER_BROKER, route_id=b"\0" * 16)


def test_piv_digest_uses_the_native_domain_and_complete_invocation() -> None:
    challenge = _challenge()
    expected = b"".join(
        (
            b"PIV\x01",
            struct.pack(">I", 2),
            struct.pack(">I", 11),
            b"/usr/bin/id",
            struct.pack(">I", 6),
            b"--user",
            struct.pack(">I", 11),
            b"/usr/bin/id",
            struct.pack(">I", 12),
            b"dev:ino:mode",
            struct.pack(">I", 1),
            b"/",
            struct.pack(">I", 15),
            b"stock-pkexec-v1",
            b"\0",
            struct.pack(">I", 17),
            b"requester-machine",
            struct.pack(">I", 1000),
        )
    )

    assert invocation_digest_v1(challenge) == hashlib.sha256(expected).digest()
