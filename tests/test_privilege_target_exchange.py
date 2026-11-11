"""Tests for the detached PTXQ/PTXA target-exchange codec."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import replace

import pytest
from privilege_origin_v2 import OriginProof
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_seat_wire import (
    SeatBootProof,
    SeatFreshnessChallenge,
    SeatObservation,
    SeatObservationContext,
    SeatObservationState,
    SeatWireProtocolError,
    SignedSeatBootProof,
    SignedSeatObservation,
    decode_seat_boot_proof_record,
    decode_seat_freshness_challenge,
    decode_seat_observation_record,
    encode_seat_freshness_challenge,
    encode_seat_observation_record,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetActiveResultRequest,
    TargetActiveResultSuccess,
    TargetApproval,
    TargetApproveRequest,
    TargetApproveSuccess,
    TargetCancelRequest,
    TargetCancelSuccess,
    TargetExchangeError,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetExchangeRefusal,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    TargetSeatBootProofRequest,
    TargetSeatBootProofSuccess,
    TargetSeatObservationRequest,
    TargetSeatObservationSuccess,
    decode_origin_proof_record,
    decode_target_exchange_request,
    decode_target_exchange_response,
    decode_target_execution_result_record,
    decode_target_prepare_success_tuple,
    encode_target_exchange_request,
    encode_target_exchange_response,
    encode_target_execution_result_record,
    encode_target_prepare_success_tuple,
    is_target_exchange_request,
    is_target_exchange_response,
)

_RAW_ENVIRONMENT_POLICY = bytes.fromhex(
    "3bd28ffc33f578296116b280920079313b69212246ccb37bc4a2438e6c7899bb"
)


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id", b"--user"),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=_RAW_ENVIRONMENT_POLICY,
        output_machine=b"requester-broker",
        output_uid=1_000,
    )


def _invocation_record(invocation: Invocation) -> bytes:
    return b"".join(
        (
            b"PIV\x01",
            len(invocation.argv).to_bytes(4, "big"),
            *(
                len(argument).to_bytes(4, "big") + argument
                for argument in invocation.argv
            ),
            len(invocation.executable_path).to_bytes(4, "big")
            + invocation.executable_path,
            len(invocation.executable_identity).to_bytes(4, "big")
            + invocation.executable_identity,
            len(invocation.working_directory).to_bytes(4, "big")
            + invocation.working_directory,
            len(invocation.environment_policy).to_bytes(4, "big")
            + invocation.environment_policy,
            b"\0",
            len(invocation.output_machine).to_bytes(4, "big")
            + invocation.output_machine,
            invocation.output_uid.to_bytes(4, "big"),
        )
    )


def _origin_record(proof: OriginProof) -> bytes:
    return b"".join(
        (
            b"POR\x01",
            proof.route_id,
            proof.request_id,
            proof.target_preflight_nonce,
            struct.pack(">Q", proof.caller_uid),
            struct.pack(">Q", proof.caller_pid),
            struct.pack(">Q", proof.caller_start_identity),
            len(proof.invocation_digest).to_bytes(4, "big"),
            proof.invocation_digest,
            len(proof.requester_broker.value).to_bytes(4, "big"),
            proof.requester_broker.value,
        )
    )


def _fixture() -> tuple[
    TargetPrepareRequest, TargetApproveRequest, SignedTargetChallenge
]:
    invocation = _invocation()
    proof = OriginProof(
        route_id=bytes(range(1, 17)),
        request_id=bytes(range(21, 37)),
        target_preflight_nonce=bytes(range(41, 73)),
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=hashlib.sha256(_invocation_record(invocation)).digest(),
        requester_broker=PublicKey(b"requester-broker"),
    )
    origin_record = _origin_record(proof)
    origin_signature = b"requester-origin-signature"
    challenge = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=proof.request_id,
        target_preflight_nonce=proof.target_preflight_nonce,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=proof.route_id,
        approval_deadline_ns=120_000_000_000,
        requester=proof.requester_broker.value,
        target=b"target-route",
        seat=b"seat-broker",
        attested_original_caller_uid=proof.caller_uid,
        attested_original_caller_pid=proof.caller_pid,
        attested_original_caller_start_identity=proof.caller_start_identity,
        execution_uid=0,
        selected_key=b"SHA256:0406",
        administrator_policy=b"administrator-policy-v1",
        origin_proof_binding=origin_proof_binding_digest(
            origin_record, origin_signature
        ),
        invocation=invocation,
    )
    approval_record = approval_record_v2_for_challenge(challenge)
    signed_challenge = SignedTargetChallenge(
        challenge=challenge,
        frame=encode_challenge_v2(challenge),
        signature=b"target-challenge-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=origin_record,
        origin_signature=origin_signature,
        origin_signer=proof.requester_broker,
    )
    return (
        TargetPrepareRequest(
            invocation=invocation,
            attestation=proof,
            origin_record=origin_record,
            origin_signature=origin_signature,
        ),
        TargetApproveRequest(
            approval=TargetApproval(
                record=approval_record,
                signature=b"hardware-approval-signature",
            ),
        ),
        signed_challenge,
    )


def test_cancel_and_refusal_match_native_golden_vectors() -> None:
    """The small closed PTXQ/PTXA frames match the native C++ codec exactly."""
    request_id = bytes(range(1, 17))
    request = TargetCancelRequest(request_id=request_id)
    refusal = TargetExchangeRefusal(
        operation=TargetExchangeOperation.CANCEL,
        error=TargetExchangeError.CANCELLED,
    )

    assert encode_target_exchange_request(request) == b"PTXQ\x01\x03" + request_id
    assert encode_target_exchange_response(refusal) == b"PTXA\x01\x03\xff\x04"
    assert (
        decode_target_exchange_request(
            b"PTXQ\x01\x03" + request_id,
            TargetExchangePacketMetadata(),
        )
        == request
    )
    assert (
        decode_target_exchange_response(
            b"PTXA\x01\x03\xff\x04",
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.CANCEL,
        )
        == refusal
    )
    assert is_target_exchange_request(b"PTXQ\x01\x03")
    assert is_target_exchange_response(b"PTXA\x01\x03")


def _seat_context() -> SeatObservationContext:
    return SeatObservationContext(
        request_id=b"r" * 16,
        route_id=b"q" * 16,
        target_preflight_nonce=b"n" * 32,
        seat_broker=PublicKey(b"seat-broker"),
        seat_boot_identity=b"b" * 32,
    )


def _freshness() -> SeatFreshnessChallenge:
    return SeatFreshnessChallenge(
        context=_seat_context(), freshness_nonce=b"f" * 32, sequence=7
    )


def test_seat_operations_match_native_sbp_sob_sofq_golden_vectors() -> None:
    """Operations five and six retain the native seat records byte-for-byte."""
    context = _seat_context()
    freshness = _freshness()
    proof = SeatBootProof(
        request_id=context.request_id,
        route_id=context.route_id,
        target_preflight_nonce=context.target_preflight_nonce,
        target_broker=PublicKey(b"target-broker"),
        target_route=PublicKey(b"target-route"),
        seat_broker=context.seat_broker,
        seat_route=PublicKey(b"seat-route"),
        target_boot_identity=b"t" * 32,
        seat_boot_identity=context.seat_boot_identity,
    )
    observation = SeatObservation(
        context=context,
        freshness_nonce=freshness.freshness_nonce,
        sequence=freshness.sequence,
        state=SeatObservationState.UNLOCKED,
    )
    sbp = b"".join(
        (
            b"SBP\x01\xb9",
            context.request_id,
            context.route_id,
            context.target_preflight_nonce,
            *(
                len(value).to_bytes(4, "big") + value
                for value in (
                    b"target-broker",
                    b"target-route",
                    b"seat-broker",
                    b"seat-route",
                    b"t" * 32,
                    b"b" * 32,
                )
            ),
        )
    )
    sofq = b"".join(
        (
            b"SOFQ\x01",
            context.request_id,
            context.route_id,
            context.target_preflight_nonce,
            len(b"seat-broker").to_bytes(4, "big"),
            b"seat-broker",
            (32).to_bytes(4, "big"),
            b"b" * 32,
            b"f" * 32,
            (7).to_bytes(8, "big"),
        )
    )
    sob = b"SOB\x01\xb6" + sofq[len(b"SOFQ\x01") :] + b"\0"

    boot_request = TargetSeatBootProofRequest(
        proof=SignedSeatBootProof(proof=proof, signature=b"boot-signature")
    )
    observation_request = TargetSeatObservationRequest(
        observation=SignedSeatObservation(
            observation=observation, signature=b"observation-signature"
        )
    )
    boot_response = TargetSeatBootProofSuccess(challenge=freshness)
    observation_response = TargetSeatObservationSuccess(next_challenge=freshness)

    assert encode_target_exchange_request(boot_request) == (
        b"PTXQ\x01\x05"
        + len(sbp).to_bytes(4, "big")
        + sbp
        + len(b"boot-signature").to_bytes(4, "big")
        + b"boot-signature"
    )
    assert encode_target_exchange_request(observation_request) == (
        b"PTXQ\x01\x06"
        + len(sob).to_bytes(4, "big")
        + sob
        + len(b"observation-signature").to_bytes(4, "big")
        + b"observation-signature"
    )
    assert encode_target_exchange_response(boot_response) == (
        b"PTXA\x01\x05\0" + len(sofq).to_bytes(4, "big") + sofq
    )
    assert encode_target_exchange_response(observation_response) == (
        b"PTXA\x01\x06\0" + len(sofq).to_bytes(4, "big") + sofq
    )

    metadata = TargetExchangePacketMetadata()
    assert (
        decode_target_exchange_request(
            encode_target_exchange_request(boot_request), metadata
        )
        == boot_request
    )
    assert (
        decode_target_exchange_request(
            encode_target_exchange_request(observation_request), metadata
        )
        == observation_request
    )
    assert (
        decode_target_exchange_response(
            encode_target_exchange_response(boot_response),
            metadata,
            TargetExchangeOperation.SEAT_BOOT_PROOF,
        )
        == boot_response
    )
    assert (
        decode_target_exchange_response(
            encode_target_exchange_response(observation_response),
            metadata,
            TargetExchangeOperation.SEAT_OBSERVATION,
        )
        == observation_response
    )


def test_seat_operations_refuse_noncanonical_sbp_sob_sofq_and_ptx_trailing_bytes() -> (
    None
):
    """Structural seat records and their PTX wrappers reject alternate byte strings."""
    context = _seat_context()
    freshness = _freshness()
    proof = SeatBootProof(
        request_id=context.request_id,
        route_id=context.route_id,
        target_preflight_nonce=context.target_preflight_nonce,
        target_broker=PublicKey(b"target-broker"),
        target_route=PublicKey(b"target-route"),
        seat_broker=context.seat_broker,
        seat_route=PublicKey(b"seat-route"),
        target_boot_identity=b"t" * 32,
        seat_boot_identity=context.seat_boot_identity,
    )
    observation = SeatObservation(
        context=context,
        freshness_nonce=freshness.freshness_nonce,
        sequence=freshness.sequence,
        state=SeatObservationState.UNLOCKED,
    )
    request = TargetSeatBootProofRequest(
        proof=SignedSeatBootProof(proof=proof, signature=b"boot-signature")
    )
    response = TargetSeatObservationSuccess(next_challenge=freshness)
    encoded_request = encode_target_exchange_request(request)
    encoded_response = encode_target_exchange_response(response)
    record_size = int.from_bytes(encoded_request[6:10], "big")
    sbp = encoded_request[10 : 10 + record_size]

    with pytest.raises(SeatWireProtocolError):
        decode_seat_boot_proof_record(sbp + b"x")
    with pytest.raises(SeatWireProtocolError):
        decode_seat_observation_record(
            encode_seat_observation_record(observation)[:-1] + b"\x03"
        )
    with pytest.raises(SeatWireProtocolError):
        decode_seat_freshness_challenge(
            encode_seat_freshness_challenge(freshness) + b"x"
        )
    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_request(
            encoded_request + b"x", TargetExchangePacketMetadata()
        )
    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_response(
            encoded_response + b"x",
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.SEAT_OBSERVATION,
        )


def test_committed_result_record_matches_native_golden_vector() -> None:
    """PTXR embeds the native PST committed-outcome grammar without translation."""
    outcome = TargetExecutionOutcome(
        request_id=bytes(range(1, 17)),
        route_id=bytes(range(17, 33)),
        target_preflight_nonce=bytes(range(33, 65)),
        challenge_digest=bytes(range(65, 97)),
        kind=TargetOutcomeKind.COMMITTED,
    )
    result = TargetExecutionResult(
        operation=TargetExchangeOperation.APPROVE,
        outcome=outcome,
    )
    expected_outcome = (
        b"PST\x01\x03"
        + bytes(range(1, 17))
        + bytes(range(17, 33))
        + bytes(range(33, 65))
        + bytes(range(65, 97))
        + b"\x02"
    )
    expected = (
        b"PTXR\x01\xb8\x02"
        + len(expected_outcome).to_bytes(4, "big")
        + expected_outcome
    )

    assert encode_target_execution_result_record(result) == expected
    assert decode_target_execution_result_record(expected) == result


def test_result_record_rejects_popup_admission_purpose() -> None:
    """PTXR has its own signing purpose and cannot use popup admission's 0xB7."""
    result = TargetExecutionResult(
        operation=TargetExchangeOperation.CANCEL,
        outcome=TargetExecutionOutcome(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_preflight_nonce=bytes(range(33, 65)),
            challenge_digest=bytes(range(65, 97)),
            kind=TargetOutcomeKind.COMMITTED,
        ),
    )
    canonical = encode_target_execution_result_record(result)
    popup_admission_purpose = canonical[:5] + b"\xb7" + canonical[6:]

    with pytest.raises(TargetExchangeProtocolError):
        decode_target_execution_result_record(popup_admission_purpose)


@pytest.mark.parametrize(
    ("frame", "metadata"),
    [
        (
            b"PTXQ\x01\x03" + bytes(range(1, 17)) + b"trailing",
            TargetExchangePacketMetadata(),
        ),
        (
            b"PTXQ\x01\x03" + bytes(range(1, 17)),
            TargetExchangePacketMetadata(received_file_descriptors=1),
        ),
        (
            b"PTXQ\x01\x03" + bytes(range(1, 17)),
            TargetExchangePacketMetadata(packet_truncated=True),
        ),
        (
            b"PTXQ\x01\x03" + bytes(range(1, 17)),
            TargetExchangePacketMetadata(control_truncated=True),
        ),
        (b"PTXQ\x01\x09", TargetExchangePacketMetadata()),
        (b"PTXQ\x01\x03" + b"\0" * 16, TargetExchangePacketMetadata()),
        (b"PTXQ\x01\x03" + b"x" * 65_531, TargetExchangePacketMetadata()),
    ],
)
def test_request_decoder_rejects_noncanonical_or_unsafe_packets(
    frame: bytes, metadata: TargetExchangePacketMetadata
) -> None:
    """Frame bounds, packet metadata, identifiers, and exact framing are mandatory."""
    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_request(frame, metadata)


def test_response_decoder_rejects_operation_replay() -> None:
    """A result or refusal cannot be replayed under a different pending operation."""
    frame = b"PTXA\x01\x03\xff\x04"

    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_response(
            frame,
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.APPROVE,
        )


def test_refusal_encoder_rejects_a_non_native_error_value() -> None:
    """PTXA must not serialize an integer that neither native decoder accepts."""
    refusal = TargetExchangeRefusal.__new__(TargetExchangeRefusal)
    object.__setattr__(refusal, "operation", TargetExchangeOperation.CANCEL)
    object.__setattr__(refusal, "error", 7)

    with pytest.raises(TargetExchangeProtocolError):
        encode_target_exchange_response(refusal)


def test_all_closed_operations_and_successes_round_trip_canonically() -> None:
    """Every native operation retains its exact payload and outer operation binding."""
    prepare, approve, signed_challenge = _fixture()
    outcome = TargetExecutionOutcome(
        request_id=prepare.attestation.request_id,
        route_id=prepare.attestation.route_id,
        target_preflight_nonce=prepare.attestation.target_preflight_nonce,
        challenge_digest=approve.approval.record.challenge_digest,
        kind=TargetOutcomeKind.COMMITTED,
    )
    cancel = TargetCancelRequest(request_id=prepare.attestation.request_id)
    active = TargetActiveResultRequest(request_id=prepare.attestation.request_id)
    requests = (prepare, approve, cancel, active)
    signed_results = tuple(
        SignedTargetExecutionResult(
            state=TargetExecutionResult(operation=operation, outcome=outcome),
            record=encode_target_execution_result_record(
                TargetExecutionResult(operation=operation, outcome=outcome)
            ),
            signature=b"target-execution-signature",
            signer=PublicKey(b"target-broker"),
        )
        for operation in (
            TargetExchangeOperation.APPROVE,
            TargetExchangeOperation.CANCEL,
            TargetExchangeOperation.ACTIVE_RESULT,
        )
    )
    responses = (
        TargetPrepareSuccess(challenge=signed_challenge),
        TargetApproveSuccess(result=signed_results[0]),
        TargetCancelSuccess(result=signed_results[1]),
        TargetActiveResultSuccess(result=signed_results[2]),
    )

    for request in requests:
        encoded = encode_target_exchange_request(request)
        assert (
            decode_target_exchange_request(encoded, TargetExchangePacketMetadata())
            == request
        )
    for expected, response in zip(
        (
            TargetExchangeOperation.PREPARE,
            TargetExchangeOperation.APPROVE,
            TargetExchangeOperation.CANCEL,
            TargetExchangeOperation.ACTIVE_RESULT,
        ),
        responses,
        strict=True,
    ):
        encoded = encode_target_exchange_response(response)
        assert (
            decode_target_exchange_response(
                encoded, TargetExchangePacketMetadata(), expected
            )
            == response
        )


def test_prepare_rejects_por_replay_for_a_different_invocation() -> None:
    """A canonical POR cannot be replayed with PIV bytes from another command."""
    prepare, _, _ = _fixture()
    other_invocation = Invocation(
        argv=(b"/usr/bin/whoami",),
        executable_path=b"/usr/bin/whoami",
        executable_identity=b"other-dev:ino:mode",
        working_directory=prepare.invocation.working_directory,
        environment_policy=prepare.invocation.environment_policy,
        output_machine=prepare.invocation.output_machine,
        output_uid=prepare.invocation.output_uid,
    )

    with pytest.raises(TargetExchangeProtocolError):
        encode_target_exchange_request(
            TargetPrepareRequest(
                invocation=other_invocation,
                attestation=prepare.attestation,
                origin_record=prepare.origin_record,
                origin_signature=prepare.origin_signature,
            )
        )


def test_prepare_retains_an_empty_argument_from_the_native_piv_grammar() -> None:
    """PIV allows an empty argv element even though PTXQ blobs themselves do not."""
    prepare, _, _ = _fixture()
    invocation = replace(prepare.invocation, argv=(b"/usr/bin/printf", b""))
    proof = replace(
        prepare.attestation,
        invocation_digest=hashlib.sha256(_invocation_record(invocation)).digest(),
    )
    request = TargetPrepareRequest(
        invocation=invocation,
        attestation=proof,
        origin_record=_origin_record(proof),
        origin_signature=prepare.origin_signature,
    )

    encoded = encode_target_exchange_request(request)

    assert (
        decode_target_exchange_request(encoded, TargetExchangePacketMetadata())
        == request
    )


def test_approve_rejects_flags_other_than_user_presence_and_verification() -> None:
    """PTXQ approves only a hardware record that asserted both UP and UV."""
    _, approve, _ = _fixture()
    encoded = encode_target_exchange_request(approve)
    record_length = int.from_bytes(encoded[6:10], "big")
    flags_offset = 10 + record_length
    malformed = encoded[:flags_offset] + b"\x01" + encoded[flags_offset + 1 :]

    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_request(malformed, TargetExchangePacketMetadata())


def test_result_decoder_rejects_inner_operation_replay() -> None:
    """A signed PTXR for CANCEL cannot be carried as an APPROVE success."""
    prepare, approve, _ = _fixture()
    outcome = TargetExecutionOutcome(
        request_id=prepare.attestation.request_id,
        route_id=prepare.attestation.route_id,
        target_preflight_nonce=prepare.attestation.target_preflight_nonce,
        challenge_digest=approve.approval.record.challenge_digest,
        kind=TargetOutcomeKind.COMMITTED,
    )
    result = TargetExecutionResult(
        operation=TargetExchangeOperation.CANCEL, outcome=outcome
    )
    signed = SignedTargetExecutionResult(
        state=result,
        record=encode_target_execution_result_record(result),
        signature=b"target-execution-signature",
        signer=PublicKey(b"target-broker"),
    )
    valid_cancel = encode_target_exchange_response(TargetCancelSuccess(result=signed))
    replayed = b"PTXA\x01\x02" + valid_cancel[6:]

    with pytest.raises(TargetExchangeProtocolError):
        decode_target_exchange_response(
            replayed,
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.APPROVE,
        )


def test_public_prepare_tuple_matches_the_ptxa_prepare_body() -> None:
    """The public tuple helpers retain the exact native PREPARE success grammar."""
    _, _, challenge = _fixture()
    tuple_body = encode_target_prepare_success_tuple(challenge)

    assert (
        tuple_body
        == encode_target_exchange_response(TargetPrepareSuccess(challenge=challenge))[
            7:
        ]
    )
    assert decode_target_prepare_success_tuple(tuple_body) == challenge
    with pytest.raises(TargetExchangeProtocolError):
        decode_target_prepare_success_tuple(tuple_body + b"trailing")


def test_public_origin_proof_decoder_preserves_only_canonical_por_bytes() -> None:
    """The reusable POR decoder retains its existing tight length and framing checks."""
    prepare, _, _ = _fixture()

    assert decode_origin_proof_record(prepare.origin_record) == prepare.attestation
    for record in (prepare.origin_record + b"trailing", b"POR\x01", b"x" * 2_049):
        with pytest.raises(TargetExchangeProtocolError):
            decode_origin_proof_record(record)
