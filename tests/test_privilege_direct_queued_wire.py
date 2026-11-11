"""Native-parity tests for the descriptor-free direct queued broker frames."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import replace

import pytest
from privilege_direct_queued_wire import (
    DirectQueuedProtocolError,
    DirectQueuedRefusal,
    PreparedCommandBinding,
    QueuedCommandDispatch,
    QueuedCommandMode,
    QueuedOriginProofRequest,
    QueuedOriginProofSuccess,
    ReadQueuedDispatchRequest,
    decode_direct_queued_prepare_bind_reply,
    decode_direct_queued_prepare_bind_request,
    decode_queued_origin_proof_reply,
    decode_queued_origin_proof_request,
    decode_read_queued_dispatch_reply,
    decode_read_queued_dispatch_request,
    encode_direct_queued_prepare_bind_reply,
    encode_direct_queued_prepare_bind_request,
    encode_queued_origin_proof_reply,
    encode_queued_origin_proof_request,
    encode_read_queued_dispatch_reply,
    encode_read_queued_dispatch_request,
)
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_route_client import BrokerErrorCode
from privilege_target_exchange import (
    SignedTargetChallenge,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetPrepareSuccess,
    decode_target_exchange_response,
    encode_target_exchange_response,
    encode_target_prepare_success_tuple,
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


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id", b"--user"),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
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
            *(
                len(value).to_bytes(4, "big") + value
                for value in (
                    invocation.executable_path,
                    invocation.executable_identity,
                    invocation.working_directory,
                    invocation.environment_policy,
                )
            ),
            b"\0",
            len(invocation.output_machine).to_bytes(4, "big"),
            invocation.output_machine,
            invocation.output_uid.to_bytes(4, "big"),
        )
    )


def _pird_literal() -> bytes:
    return bytes.fromhex(
        "504952440100101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e0f0000002d504956"
        "0100000001000000022f61000000022f610000000169000000012f00000001650000000001720000"
        "03e8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f00000002aabb"
        "00000002ccdd000000000000000001"
    )


def _signed_challenge() -> SignedTargetChallenge:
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
    return SignedTargetChallenge(
        challenge=challenge,
        frame=encode_challenge_v2(challenge),
        signature=b"target-challenge-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=origin_record,
        origin_signature=origin_signature,
        origin_signer=proof.requester_broker,
    )


def _origin_success() -> QueuedOriginProofSuccess:
    challenge = _signed_challenge()
    proof = OriginProof(
        route_id=challenge.challenge.route_id,
        request_id=challenge.challenge.request_id,
        target_preflight_nonce=challenge.challenge.target_preflight_nonce,
        caller_uid=challenge.challenge.attested_original_caller_uid,
        caller_pid=challenge.challenge.attested_original_caller_pid,
        caller_start_identity=challenge.challenge.attested_original_caller_start_identity,
        invocation_digest=hashlib.sha256(
            _invocation_record(challenge.challenge.invocation)
        ).digest(),
        requester_broker=challenge.origin_signer,
    )
    return QueuedOriginProofSuccess(
        proof=proof,
        sidecar=OriginProofSidecar(
            record=challenge.origin_record,
            signature=challenge.origin_signature,
        ),
        requester_broker=challenge.origin_signer,
    )


def test_piro_matches_the_native_literal_vector_and_round_trips() -> None:
    """PIRO preserves every target-issued notice binding byte-for-byte."""
    request = QueuedOriginProofRequest(
        route_id=bytes(range(1, 17)),
        request_id=bytes(range(0x21, 0x31)),
        ticket=bytes(range(0x41, 0x61)),
        notice=OriginRelayPreflightSuccess(
            request_id=bytes(range(0x21, 0x31)),
            route_id=bytes(range(1, 17)),
            target_nonce=bytes(range(0x61, 0x81)),
            target_boot_identity=bytes(range(0x81, 0xA1)),
            policy_generation=9,
            invocation_digest=bytes(range(0xA1, 0xC1)),
        ),
    )
    literal = bytes.fromhex(
        "5049524f010102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2e2f30"
        "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465"
        "666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8000000020818283848586"
        "8788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa00000000000000009a1a2a3a4"
        "a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
    )

    assert encode_queued_origin_proof_request(request) == literal
    assert decode_queued_origin_proof_request(literal) == request


def test_pios_round_trips_and_preserves_a_typed_native_refusal() -> None:
    """PIOS keeps exact POR sidecar bytes but leaves signature verification to callers."""
    success = _origin_success()
    encoded = encode_queued_origin_proof_reply(success)

    assert decode_queued_origin_proof_reply(encoded) == success
    assert encoded == b"".join(
        (
            b"PIOS\x01\0",
            len(success.sidecar.record).to_bytes(4, "big"),
            success.sidecar.record,
            len(success.sidecar.signature).to_bytes(4, "big"),
            success.sidecar.signature,
            len(success.requester_broker.value).to_bytes(4, "big"),
            success.requester_broker.value,
        )
    )
    with pytest.raises(DirectQueuedRefusal) as refusal:
        decode_queued_origin_proof_reply(b"PIOS\x01\x01\x02")

    assert refusal.value.code is BrokerErrorCode.denied


def test_pipb_reuses_the_complete_public_prepare_tuple() -> None:
    """PIPB does not define another signed-PREPARE record grammar."""
    challenge = _signed_challenge()
    ticket = b"t" * 32
    tuple_body = encode_target_prepare_success_tuple(challenge)
    encoded = encode_direct_queued_prepare_bind_request(
        challenge.challenge.route_id,
        challenge.challenge.request_id,
        ticket,
        challenge,
    )

    assert encoded == (
        b"PIPB\x01"
        + challenge.challenge.route_id
        + challenge.challenge.request_id
        + ticket
        + tuple_body
    )
    assert decode_direct_queued_prepare_bind_request(encoded) == (
        challenge.challenge.route_id,
        challenge.challenge.request_id,
        ticket,
        challenge,
    )
    assert encode_target_exchange_response(
        TargetPrepareSuccess(challenge=challenge)
    ) == (b"PTXA\x01\x01\0" + tuple_body)
    assert decode_target_exchange_response(
        b"PTXA\x01\x01\0" + tuple_body,
        metadata=TargetExchangePacketMetadata(),
        expected=TargetExchangeOperation.PREPARE,
    ) == TargetPrepareSuccess(challenge=challenge)


def test_pipv_matches_native_literals_and_round_trips() -> None:
    """PIPV carries all four structural bindings, or one typed refusal."""
    success = bytes.fromhex(
        "5049505601002122232425262728292a2b2c2d2e2f300102030405060708090a0b0c0d0e0f10"
        "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
        "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
    )
    expected = PreparedCommandBinding(
        request_id=bytes(range(0x21, 0x31)),
        route_id=bytes(range(1, 17)),
        target_preflight_nonce=bytes(range(0x41, 0x61)),
        challenge_digest=bytes(range(0xA1, 0xC1)),
    )

    assert decode_direct_queued_prepare_bind_reply(success) == expected
    assert encode_direct_queued_prepare_bind_reply(expected) == success
    with pytest.raises(DirectQueuedRefusal) as refusal:
        decode_direct_queued_prepare_bind_reply(b"PIPV\x01\x01\x02")

    assert refusal.value.code is BrokerErrorCode.denied


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"PIRO\x02",
        b"PIRO\x01",
        b"PIRO\x01"
        + b"\0" * 16
        + b"x" * 16
        + b"x" * 32
        + b"x" * 32
        + b"\0\0\0 \x01" * 32
        + b"\0" * 8
        + b"x" * 32,
    ],
)
def test_piro_refuses_malformed_frames(frame: bytes) -> None:
    """PIRO requires every fixed identifier and the exact supported version."""
    with pytest.raises(DirectQueuedProtocolError):
        decode_queued_origin_proof_request(frame)


def test_piro_refuses_outer_notice_mismatches_and_trailing_bytes() -> None:
    """A target notice cannot be substituted under a queued outer identity."""
    request = QueuedOriginProofRequest(
        route_id=b"r" * 16,
        request_id=b"q" * 16,
        ticket=b"t" * 32,
        notice=OriginRelayPreflightSuccess(
            request_id=b"q" * 16,
            route_id=b"r" * 16,
            target_nonce=b"n" * 32,
            target_boot_identity=b"b" * 32,
            policy_generation=1,
            invocation_digest=b"d" * 32,
        ),
    )
    valid = encode_queued_origin_proof_request(request)

    for changed in (
        replace(request, notice=replace(request.notice, request_id=b"x" * 16)),
        replace(request, notice=replace(request.notice, route_id=b"x" * 16)),
        replace(request, notice=replace(request.notice, invocation_digest=b"\0" * 32)),
        replace(request, notice=replace(request.notice, invocation_digest=b"x" * 31)),
    ):
        with pytest.raises(DirectQueuedProtocolError):
            encode_queued_origin_proof_request(changed)
    with pytest.raises(DirectQueuedProtocolError):
        decode_queued_origin_proof_request(valid + b"trailing")


def test_piro_accepts_an_all_zero_fixed_size_target_boot_identity() -> None:
    """Native PIRO treats boot identity as an exact size field, not an identifier."""
    request = QueuedOriginProofRequest(
        route_id=b"r" * 16,
        request_id=b"q" * 16,
        ticket=b"t" * 32,
        notice=OriginRelayPreflightSuccess(
            request_id=b"q" * 16,
            route_id=b"r" * 16,
            target_nonce=b"n" * 32,
            target_boot_identity=b"\0" * 32,
            policy_generation=1,
            invocation_digest=b"d" * 32,
        ),
    )

    assert (
        decode_queued_origin_proof_request(encode_queued_origin_proof_request(request))
        == request
    )


def test_piro_refuses_zero_generation_and_wrong_length_boot_identity() -> None:
    """PIRO still requires a positive generation and exactly 32 boot bytes."""
    request = QueuedOriginProofRequest(
        route_id=b"r" * 16,
        request_id=b"q" * 16,
        ticket=b"t" * 32,
        notice=OriginRelayPreflightSuccess(
            request_id=b"q" * 16,
            route_id=b"r" * 16,
            target_nonce=b"n" * 32,
            target_boot_identity=b"b" * 32,
            policy_generation=1,
            invocation_digest=b"d" * 32,
        ),
    )
    encoded = encode_queued_origin_proof_request(request)
    boot_length_offset = 101
    generation_offset = boot_length_offset + 4 + 32

    for frame in (
        encoded[:generation_offset] + b"\0" * 8 + encoded[generation_offset + 8 :],
        encoded[:boot_length_offset]
        + (31).to_bytes(4, "big")
        + encoded[boot_length_offset + 4 :],
    ):
        with pytest.raises(DirectQueuedProtocolError):
            decode_queued_origin_proof_request(frame)
    for start, size in ((21, 16), (37, 32), (69, 32)):
        with pytest.raises(DirectQueuedProtocolError):
            decode_queued_origin_proof_request(
                encoded[:start] + b"\0" * size + encoded[start + size :]
            )


@pytest.mark.parametrize(
    "frame",
    [
        b"PIOS\x01\x02",
        b"PIOS\x01\x01",
        b"PIOS\x01\x01\x7f",
        b"PIOS\x01\0\0\0\0\0",
        b"PIOS\x01\0" + (2_049).to_bytes(4, "big") + b"x" * 2_049,
    ],
)
def test_pios_refuses_invalid_tags_refusals_and_record_lengths(frame: bytes) -> None:
    """PIOS never presents malformed bytes as a proof success."""
    with pytest.raises(DirectQueuedProtocolError):
        decode_queued_origin_proof_reply(frame)


def test_pios_refuses_empty_signature_or_pin_and_mismatched_outer_pin() -> None:
    """The unverified POR still must agree with its separately framed requester pin."""
    success = _origin_success()
    header = (
        b"PIOS\x01\0"
        + len(success.sidecar.record).to_bytes(4, "big")
        + success.sidecar.record
    )
    empty_signature = header + b"\0\0\0\0"
    empty_pin = (
        header
        + len(success.sidecar.signature).to_bytes(4, "big")
        + success.sidecar.signature
        + b"\0\0\0\0"
    )
    mismatched_pin = (
        header
        + len(success.sidecar.signature).to_bytes(4, "big")
        + success.sidecar.signature
        + b"\0\0\0\x05other"
    )
    noncanonical_record = success.sidecar.record + b"trailing"
    noncanonical_por = b"".join(
        (
            b"PIOS\x01\0",
            len(noncanonical_record).to_bytes(4, "big"),
            noncanonical_record,
            len(success.sidecar.signature).to_bytes(4, "big"),
            success.sidecar.signature,
            len(success.requester_broker.value).to_bytes(4, "big"),
            success.requester_broker.value,
        )
    )
    oversized_pin = b"".join(
        (
            header,
            len(success.sidecar.signature).to_bytes(4, "big"),
            success.sidecar.signature,
            (513).to_bytes(4, "big"),
            b"p" * 513,
        )
    )

    for frame in (
        empty_signature,
        empty_pin,
        mismatched_pin,
        noncanonical_por,
        oversized_pin,
        encode_queued_origin_proof_reply(success) + b"trailing",
    ):
        with pytest.raises(DirectQueuedProtocolError):
            decode_queued_origin_proof_reply(frame)


def test_pipb_refuses_truncated_tuples_and_outer_binding_substitution() -> None:
    """PIPB checks its entire public tuple before trusting outer identifiers."""
    challenge = _signed_challenge()
    encoded = encode_direct_queued_prepare_bind_request(
        challenge.challenge.route_id,
        challenge.challenge.request_id,
        b"t" * 32,
        challenge,
    )

    for frame in (encoded[:-1], encoded + b"trailing"):
        with pytest.raises(DirectQueuedProtocolError):
            decode_direct_queued_prepare_bind_request(frame)
    with pytest.raises(DirectQueuedProtocolError):
        decode_direct_queued_prepare_bind_request(
            b"PIPB\x01" + b"\0" * 16 + encoded[21:]
        )
    with pytest.raises(DirectQueuedProtocolError):
        encode_direct_queued_prepare_bind_request(
            b"x" * 16,
            challenge.challenge.request_id,
            b"t" * 32,
            challenge,
        )
    with pytest.raises(DirectQueuedProtocolError):
        encode_direct_queued_prepare_bind_request(
            challenge.challenge.route_id,
            challenge.challenge.request_id,
            b"t" * 32,
            replace(challenge, origin_signature=b"changed-origin-signature"),
        )
    for start, size in ((5, 16), (21, 16), (37, 32)):
        with pytest.raises(DirectQueuedProtocolError):
            decode_direct_queued_prepare_bind_request(
                encoded[:start] + b"\0" * size + encoded[start + size :]
            )


def test_pipv_refuses_zero_bindings_and_malformed_refusals() -> None:
    """PIPV accepts only complete nonzero binding facts or a known native refusal."""
    binding = PreparedCommandBinding(
        request_id=b"q" * 16,
        route_id=b"r" * 16,
        target_preflight_nonce=b"n" * 32,
        challenge_digest=b"d" * 32,
    )
    encoded = encode_direct_queued_prepare_bind_reply(binding)

    for frame in (
        encoded[:-1],
        encoded + b"trailing",
        b"PIPV\x01\x01",
        b"PIPV\x01\x01\x7f",
    ):
        with pytest.raises(DirectQueuedProtocolError):
            decode_direct_queued_prepare_bind_reply(frame)
    for start, size in ((6, 16), (22, 16), (38, 32), (70, 32)):
        with pytest.raises(DirectQueuedProtocolError):
            decode_direct_queued_prepare_bind_reply(
                encoded[:start] + b"\0" * size + encoded[start + size :]
            )


def test_every_direct_decoder_refuses_wrong_headers_and_oversized_packets() -> None:
    """All four families reject unrelated or over-bound packets before parsing fields."""
    for decoder in (
        decode_queued_origin_proof_request,
        decode_queued_origin_proof_reply,
        decode_direct_queued_prepare_bind_request,
        decode_direct_queued_prepare_bind_reply,
        decode_read_queued_dispatch_request,
        decode_read_queued_dispatch_reply,
    ):
        for frame in (b"wrong", b"x" * 65_537):
            with pytest.raises(DirectQueuedProtocolError):
                decoder(frame)


@pytest.mark.parametrize("frame", [None, "not-bytes", bytearray(b"not-bytes")])
def test_every_direct_decoder_refuses_nonbytes_frames(frame: object) -> None:
    """The public decoders reject non-byte boundaries with one typed error."""
    for decoder in (
        decode_queued_origin_proof_request,
        decode_queued_origin_proof_reply,
        decode_direct_queued_prepare_bind_request,
        decode_direct_queued_prepare_bind_reply,
        decode_read_queued_dispatch_request,
        decode_read_queued_dispatch_reply,
    ):
        with pytest.raises(DirectQueuedProtocolError):
            decoder(frame)


def test_pirn_matches_the_native_literal_vector_and_refuses_extra_data() -> None:
    """PIRN carries exactly one nonzero route identifier."""
    literal = bytes.fromhex("5049524e010102030405060708090a0b0c0d0e0f10")
    request = ReadQueuedDispatchRequest(route_id=bytes(range(1, 17)))

    assert encode_read_queued_dispatch_request(request) == literal
    assert decode_read_queued_dispatch_request(literal) == request

    for frame in (literal[:-1], literal + b"trailing", b"PIRN\x01" + b"\0" * 16):
        with pytest.raises(DirectQueuedProtocolError):
            decode_read_queued_dispatch_request(frame)


def test_pird_round_trips_native_structural_literal_without_digest_validation() -> None:
    """PIRD preserves the native vector's intentionally nonmatching digest."""
    literal = _pird_literal()

    dispatch = decode_read_queued_dispatch_reply(literal)

    assert encode_read_queued_dispatch_reply(dispatch) == literal
    assert dispatch.canonical_invocation == literal[74:119]
    assert dispatch.invocation_digest == bytes(range(0x60, 0x80))
    assert hashlib.sha256(dispatch.canonical_invocation).digest() != dispatch.invocation_digest
    assert dispatch.mode is QueuedCommandMode.direct
    assert dispatch.remaining_lifetime_ns == 1


def test_pird_round_trip_preserves_a_canonical_invocation_and_refusal() -> None:
    """PIRD carries a canonical PIV but leaves digest binding to its controller."""
    invocation = _invocation()
    dispatch = QueuedCommandDispatch(
        request_id=b"q" * 16,
        ticket=b"t" * 32,
        route_id=b"r" * 16,
        invocation=invocation,
        canonical_invocation=_invocation_record(invocation),
        invocation_digest=b"d" * 32,
        target_broker_pin=b"target-pin",
        requester_broker_pin=b"requester-pin",
        mode=QueuedCommandMode.onward,
        remaining_lifetime_ns=99,
    )

    assert decode_read_queued_dispatch_reply(
        encode_read_queued_dispatch_reply(dispatch)
    ) == dispatch
    with pytest.raises(DirectQueuedRefusal) as refusal:
        decode_read_queued_dispatch_reply(b"PIRD\x01\x01\x02")
    assert refusal.value.code is BrokerErrorCode.denied


def test_pird_rejects_invalid_boundaries_without_recomputing_the_digest() -> None:
    """PIRD rejects malformed framing, PIV, identifiers, pins, modes, and lifetimes."""
    literal = _pird_literal()
    invalid_frames = (
        literal[:-1],
        literal + b"trailing",
        b"PIRD\x01\x01",
        b"PIRD\x01\x01\x7f",
        b"PIRD\x01\x02",
        literal[:6] + b"\0" * 16 + literal[22:],
        literal[:22] + b"\0" * 32 + literal[54:],
        literal[:54] + b"\0" * 16 + literal[70:],
        literal[:70] + (1).to_bytes(4, "big") + b"x" + literal[119:],
        literal[:119] + b"\0" * 32 + literal[151:],
        literal[:151] + (0).to_bytes(4, "big") + literal[155:],
        literal[:151] + (513).to_bytes(4, "big") + b"x" * 513,
        literal[:163] + b"\x02" + literal[164:],
        literal[:164] + b"\0" * 8,
        literal[:164] + (1 << 63).to_bytes(8, "big"),
    )
    for frame in invalid_frames:
        with pytest.raises(DirectQueuedProtocolError):
            decode_read_queued_dispatch_reply(frame)


def test_pird_encoder_rejects_invalid_dispatch_values() -> None:
    """PIRD cannot emit a partial dispatch that native decoding would refuse."""
    invocation = _invocation()
    dispatch = QueuedCommandDispatch(
        request_id=b"q" * 16,
        ticket=b"t" * 32,
        route_id=b"r" * 16,
        invocation=invocation,
        canonical_invocation=_invocation_record(invocation),
        invocation_digest=b"d" * 32,
        target_broker_pin=b"target-pin",
        requester_broker_pin=b"requester-pin",
        mode=QueuedCommandMode.direct,
        remaining_lifetime_ns=1,
    )
    invalid_dispatches = (
        replace(dispatch, request_id=b"\0" * 16),
        replace(dispatch, ticket=b"\0" * 32),
        replace(dispatch, route_id=b"\0" * 16),
        replace(dispatch, canonical_invocation=b"PIV\x01"),
        replace(dispatch, invocation_digest=b"\0" * 32),
        replace(dispatch, target_broker_pin=b""),
        replace(dispatch, requester_broker_pin=b"x" * 513),
        replace(dispatch, mode=0),
        replace(dispatch, remaining_lifetime_ns=0),
        replace(dispatch, remaining_lifetime_ns=1 << 63),
    )
    for invalid_dispatch in invalid_dispatches:
        with pytest.raises(DirectQueuedProtocolError):
            encode_read_queued_dispatch_reply(invalid_dispatch)
