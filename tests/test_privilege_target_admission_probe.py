"""The pending-target proof is separate from post-commit result status."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace

import pytest
from privilege_protocol import (
    BrokerPurpose,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
)
from privilege_protocol_v2 import ChallengeV2, SignaturePurposeV2
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbe,
    TargetAdmissionProbeError,
    TargetAdmissionProbeRequest,
    decode_target_admission_probe,
    decode_target_admission_probe_request,
    encode_target_admission_probe,
    encode_target_admission_probe_request,
)
from privilege_target_client import (
    TargetExchangeClient,
    TargetExchangeRoute,
    TargetExchangeUncertainOutcome,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    TargetAdmissionProbeSuccess,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    decode_target_exchange_request,
    decode_target_exchange_response,
    encode_target_exchange_response,
)
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

_REQUEST = bytes(range(1, 17))
_ROUTE = bytes(range(17, 33))
_SEAT_NONCE = b"s" * 32
_DIGEST = b"d" * 32
_BOOT = b"b" * 32
_WIRE_BOOT = _BOOT.hex().encode("ascii")
_TARGET = PublicKey(b"target-broker")


def _probe() -> TargetAdmissionProbe:
    return TargetAdmissionProbe(
        request_id=_REQUEST,
        route_id=_ROUTE,
        seat_nonce=_SEAT_NONCE,
        challenge_digest=_DIGEST,
        target_boot_identity=_BOOT,
        remaining_lifetime_ns=120_000_000_000,
    )


def _signed() -> SignedTargetAdmissionProbe:
    probe = _probe()
    return SignedTargetAdmissionProbe(
        probe=probe,
        record=encode_target_admission_probe(probe),
        signature=b"target-admission-signature",
        signer=_TARGET,
    )


def test_probe_record_and_ptx_wrapper_round_trip() -> None:
    request = TargetAdmissionProbeRequest(
        request_id=_REQUEST, route_id=_ROUTE, seat_nonce=_SEAT_NONCE
    )
    assert (
        decode_target_admission_probe_request(
            encode_target_admission_probe_request(request)
        )
        == request
    )
    assert (
        decode_target_admission_probe(encode_target_admission_probe(_probe()))
        == _probe()
    )

    response = TargetAdmissionProbeSuccess(probe=_signed())
    frame = encode_target_exchange_response(response)
    assert frame.startswith(b"PTXA\x01\x07\x00")
    assert (
        decode_target_exchange_response(
            frame,
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.ADMISSION_PROBE,
        )
        == response
    )

    request_frame = b"PTXQ\x01\x07" + encode_target_admission_probe_request(request)
    assert (
        decode_target_exchange_request(request_frame, TargetExchangePacketMetadata())
        == request
    )


@pytest.mark.parametrize(
    "record",
    [
        b"",
        b"TAP\x01" + b"x" * 135,
        b"BAD\x01" + encode_target_admission_probe(_probe())[4:],
        encode_target_admission_probe(
            TargetAdmissionProbe(
                request_id=_REQUEST,
                route_id=_ROUTE,
                seat_nonce=_SEAT_NONCE,
                challenge_digest=_DIGEST,
                target_boot_identity=_BOOT,
                remaining_lifetime_ns=1,
            )
        )[:-8]
        + b"\0" * 8,
    ],
)
def test_probe_record_refuses_malformed_or_expired_forms(record: bytes) -> None:
    with pytest.raises(TargetAdmissionProbeError):
        decode_target_admission_probe(record)


@dataclass(slots=True)
class _NativeVerifier:
    replacement: bytes | None = None
    purpose: BrokerPurpose | None = None

    def __call__(
        self, record: bytes, signature: bytes, key: PublicKey, purpose: BrokerPurpose
    ) -> VerifiedBrokerRecord:
        del signature
        return VerifiedBrokerRecord(
            record=record if self.replacement is None else self.replacement,
            key=key,
            purpose=purpose if self.purpose is None else self.purpose,
        )


def test_native_verifier_requires_separate_admission_proof_purpose_and_all_bindings() -> (
    None
):
    signed = _signed()
    verifier = NativeTargetExchangeSignatureVerifier(native_verify=_NativeVerifier())
    assert verifier.verify_admission_probe(
        signed,
        broker_pin=_TARGET,
        route_id=_ROUTE,
        request_id=_REQUEST,
        seat_nonce=_SEAT_NONCE,
        challenge_digest=_DIGEST,
        target_boot_identity=_BOOT,
    )
    assert not NativeTargetExchangeSignatureVerifier(
        native_verify=_NativeVerifier(purpose=BrokerPurpose.TARGET_EXCHANGE_RESULT_V1)
    ).verify_admission_probe(
        signed,
        broker_pin=_TARGET,
        route_id=_ROUTE,
        request_id=_REQUEST,
        seat_nonce=_SEAT_NONCE,
        challenge_digest=_DIGEST,
        target_boot_identity=_BOOT,
    )


def _challenge() -> SignedTargetChallenge:
    invocation = Invocation(
        argv=(b"/usr/bin/id",),
        executable_path=b"/usr/bin/id",
        executable_identity=b"fixture",
        working_directory=b"/",
        environment_policy=b"fixture",
        output_machine=b"requester",
        output_uid=1_000,
    )
    challenge = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=_REQUEST,
        target_preflight_nonce=b"n" * 32,
        broker_boot_identity=_WIRE_BOOT,
        policy_generation=1,
        route_id=_ROUTE,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester",
        target=_TARGET.value,
        seat=b"seat",
        attested_original_caller_uid=1_000,
        attested_original_caller_pid=1,
        attested_original_caller_start_identity=1,
        execution_uid=0,
        selected_key=b"SHA256:fixture",
        administrator_policy=b"fixture",
        origin_proof_binding=b"o" * 32,
        invocation=invocation,
    )
    return SignedTargetChallenge(
        challenge=challenge,
        frame=b"fixture-challenge",
        signature=b"signature",
        signer=_TARGET,
        origin_record=b"origin",
        origin_signature=b"origin-signature",
        origin_signer=PublicKey(b"requester"),
    )


@dataclass(slots=True)
class _Channel:
    response: bytes
    request: bytes | None = None

    def exchange(self, request: bytes) -> bytes:
        self.request = request
        return self.response


@dataclass(slots=True)
class _ClientVerifier:
    accepted: bool = True
    target_boot_identities: list[bytes] = field(default_factory=list)

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value, broker_pin, route_id, request_id
        return True

    def verify_result(
        self,
        value: object,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value, broker_pin, route_id, request_id
        return True

    def verify_admission_probe(
        self,
        value: SignedTargetAdmissionProbe,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
        seat_nonce: bytes,
        challenge_digest: bytes,
        target_boot_identity: bytes,
    ) -> bool:
        self.target_boot_identities.append(target_boot_identity)
        return self.accepted and (
            value.signer == broker_pin
            and value.probe.route_id == route_id
            and value.probe.request_id == request_id
            and value.probe.seat_nonce == seat_nonce
            and value.probe.challenge_digest == challenge_digest
            and value.probe.target_boot_identity == target_boot_identity
        )


def test_client_binds_the_signed_probe_to_the_exact_retained_challenge() -> None:
    challenge = _challenge()
    signed = _signed()
    signed = SignedTargetAdmissionProbe(
        probe=TargetAdmissionProbe(
            request_id=_REQUEST,
            route_id=_ROUTE,
            seat_nonce=_SEAT_NONCE,
            challenge_digest=hashlib.sha256(challenge.frame).digest(),
            target_boot_identity=_BOOT,
            remaining_lifetime_ns=120_000_000_000,
        ),
        record=encode_target_admission_probe(
            TargetAdmissionProbe(
                request_id=_REQUEST,
                route_id=_ROUTE,
                seat_nonce=_SEAT_NONCE,
                challenge_digest=hashlib.sha256(challenge.frame).digest(),
                target_boot_identity=_BOOT,
                remaining_lifetime_ns=120_000_000_000,
            )
        ),
        signature=signed.signature,
        signer=_TARGET,
    )
    channel = _Channel(
        encode_target_exchange_response(TargetAdmissionProbeSuccess(signed))
    )
    verifier = _ClientVerifier()
    client = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=_ROUTE,
            target_identity=b"target-route",
            requester_identity=b"requester-machine",
            target_broker_pin=_TARGET,
        ),
        channel=channel,
        verifier=verifier,
    )
    assert client.admission_probe(challenge=challenge, seat_nonce=_SEAT_NONCE) == signed
    assert channel.request == b"PTXQ\x01\x07" + _REQUEST + _ROUTE + _SEAT_NONCE
    assert verifier.target_boot_identities == [_BOOT]


@pytest.mark.parametrize(
    "wire_boot_identity",
    [
        b"g" * 64,
        b"AB" * 32,
        b"62" * 31,
        b"\xff" * 64,
    ],
)
def test_client_refuses_noncanonical_challenge_boot_identity(
    wire_boot_identity: bytes,
) -> None:
    challenge = _challenge()
    malformed = replace(
        challenge,
        challenge=replace(
            challenge.challenge,
            broker_boot_identity=wire_boot_identity,
        ),
    )
    verifier = _ClientVerifier()
    client = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=_ROUTE,
            target_identity=b"target-route",
            requester_identity=b"requester-machine",
            target_broker_pin=_TARGET,
        ),
        channel=_Channel(
            encode_target_exchange_response(TargetAdmissionProbeSuccess(_signed()))
        ),
        verifier=verifier,
    )

    with pytest.raises(TargetExchangeUncertainOutcome, match="did not verify"):
        client.admission_probe(challenge=malformed, seat_nonce=_SEAT_NONCE)
    assert verifier.target_boot_identities == []


def test_client_refuses_a_probe_that_the_signature_boundary_rejects() -> None:
    challenge = _challenge()
    signed = _signed()
    channel = _Channel(
        encode_target_exchange_response(TargetAdmissionProbeSuccess(signed))
    )
    client = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=_ROUTE,
            target_identity=b"target-route",
            requester_identity=b"requester-machine",
            target_broker_pin=_TARGET,
        ),
        channel=channel,
        verifier=_ClientVerifier(accepted=False),
    )
    with pytest.raises(TargetExchangeUncertainOutcome, match="did not verify"):
        client.admission_probe(challenge=challenge, seat_nonce=_SEAT_NONCE)
