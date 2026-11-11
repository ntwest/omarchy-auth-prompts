"""SSQ1/SSA1 matches the native seat-signing packet protocol."""

from __future__ import annotations

import pytest
from privilege_protocol import PublicKey
from privilege_seat_signing_wire import (
    SeatSigningBootProofRequest,
    SeatSigningBootProofSuccess,
    SeatSigningError,
    SeatSigningMetadata,
    SeatSigningObservationRequest,
    SeatSigningObservationSuccess,
    SeatSigningOperation,
    SeatSigningProtocolError,
    SeatSigningRefusal,
    decode_seat_signing_request,
    decode_seat_signing_response,
    encode_seat_signing_request,
    encode_seat_signing_response,
    is_seat_signing_request,
    is_seat_signing_response,
)
from privilege_seat_wire import (
    SeatBootProof,
    SeatFreshnessChallenge,
    SeatObservation,
    SeatObservationContext,
    SeatObservationState,
    SignedSeatBootProof,
    SignedSeatObservation,
)


def _challenge() -> SeatFreshnessChallenge:
    return SeatFreshnessChallenge(
        context=SeatObservationContext(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_preflight_nonce=bytes(range(33, 65)),
            seat_broker=PublicKey(b"seat-broker"),
            seat_boot_identity=bytes(range(65, 97)),
        ),
        freshness_nonce=bytes(range(97, 129)),
        sequence=7,
    )


def _proof() -> SignedSeatBootProof:
    return SignedSeatBootProof(
        proof=SeatBootProof(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_preflight_nonce=bytes(range(33, 65)),
            target_broker=PublicKey(b"target-broker"),
            target_route=PublicKey(b"target-route"),
            seat_broker=PublicKey(b"seat-broker"),
            seat_route=PublicKey(b"seat-route"),
            target_boot_identity=bytes(range(129, 161)),
            seat_boot_identity=bytes(range(65, 97)),
        ),
        signature=b"proof-signature",
    )


def _observation() -> SignedSeatObservation:
    challenge = _challenge()
    return SignedSeatObservation(
        observation=SeatObservation(
            context=challenge.context,
            freshness_nonce=challenge.freshness_nonce,
            sequence=challenge.sequence,
            state=SeatObservationState.UNLOCKED,
        ),
        signature=b"observation-signature",
    )


def test_round_trips_exact_native_request_and_response_forms() -> None:
    boot = SeatSigningBootProofRequest(b"exact-challenge", b"target-signature")
    observation = SeatSigningObservationRequest(_challenge())
    boot_packet = encode_seat_signing_request(boot)
    observation_packet = encode_seat_signing_request(observation)
    proof_packet = encode_seat_signing_response(SeatSigningBootProofSuccess(_proof()))
    observation_response = encode_seat_signing_response(
        SeatSigningObservationSuccess(_observation())
    )

    assert boot_packet == (
        b"SSQ\x01\x01\x00\x00\x00\x0fexact-challenge\x00\x00\x00\x10target-signature"
    )
    assert is_seat_signing_request(boot_packet)
    assert is_seat_signing_response(proof_packet)
    assert decode_seat_signing_request(boot_packet) == boot
    assert decode_seat_signing_request(observation_packet) == observation
    assert decode_seat_signing_response(
        proof_packet, expected=SeatSigningOperation.BOOT_PROOF
    ) == SeatSigningBootProofSuccess(_proof())
    assert decode_seat_signing_response(
        observation_response, expected=SeatSigningOperation.OBSERVATION
    ) == SeatSigningObservationSuccess(_observation())


def test_refusal_is_bound_to_one_operation() -> None:
    packet = encode_seat_signing_response(
        SeatSigningRefusal(SeatSigningOperation.BOOT_PROOF, SeatSigningError.DENIED)
    )

    assert packet == b"SSA\x01\x01\xff\x02"
    assert decode_seat_signing_response(
        packet, expected=SeatSigningOperation.BOOT_PROOF
    ) == SeatSigningRefusal(SeatSigningOperation.BOOT_PROOF, SeatSigningError.DENIED)
    with pytest.raises(SeatSigningProtocolError, match="operation"):
        decode_seat_signing_response(packet, expected=SeatSigningOperation.OBSERVATION)


@pytest.mark.parametrize(
    ("packet", "metadata"),
    [
        (b"SSQ\x01", SeatSigningMetadata()),
        (b"SSQ\x01\x03", SeatSigningMetadata()),
        (
            b"SSQ\x01\x01\x00\x00\x00\x01x\x00\x00\x00\x01y\x00",
            SeatSigningMetadata(),
        ),
        (b"SSQ\x01\x01", SeatSigningMetadata(file_descriptors=1)),
        (b"SSQ\x01\x01", SeatSigningMetadata(packet_truncated=True)),
        (b"SSQ\x01\x01", SeatSigningMetadata(control_truncated=True)),
    ],
)
def test_refuses_malformed_or_unsafe_request_packets(
    packet: bytes, metadata: SeatSigningMetadata
) -> None:
    with pytest.raises(SeatSigningProtocolError):
        decode_seat_signing_request(packet, metadata=metadata)


def test_accepts_frame_fitting_signature_above_four_kibibytes() -> None:
    large_signature = b"s" * 4_097
    request = SeatSigningBootProofRequest(b"challenge", large_signature)
    response = SeatSigningBootProofSuccess(
        SignedSeatBootProof(proof=_proof().proof, signature=large_signature)
    )

    assert decode_seat_signing_request(encode_seat_signing_request(request)) == request
    assert (
        decode_seat_signing_response(
            encode_seat_signing_response(response),
            expected=SeatSigningOperation.BOOT_PROOF,
        )
        == response
    )
