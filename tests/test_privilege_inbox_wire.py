"""Native-vector coverage for the zero-descriptor command-inbox frames."""

from __future__ import annotations

import pytest
from privilege_inbox_wire import (
    InboxClaimSubmission,
    InboxProtocolError,
    InboxRefusal,
    InboxRegistrationChallenge,
    InboxRegistrationRequest,
    InboxRegistrationVerification,
    InboxRelayDiscovery,
    InboxRelayQuery,
    decode_inbox_claim_submission,
    decode_inbox_registration_reply,
    decode_inbox_registration_request,
    decode_inbox_registration_verification,
    decode_inbox_registration_verification_reply,
    decode_inbox_relay_discovery_reply,
    decode_inbox_relay_query,
    encode_inbox_claim_submission,
    encode_inbox_registration_reply,
    encode_inbox_registration_request,
    encode_inbox_registration_verification,
    encode_inbox_registration_verification_reply,
    encode_inbox_relay_discovery_reply,
    encode_inbox_relay_query,
)
from privilege_route_client import BrokerErrorCode

ROUTE = bytes(range(1, 17))
SCOPE = bytes(range(0x21, 0x31))
INBOX_NONCE = bytes(range(0x41, 0x61))
RELAY_NONCE = bytes(range(0x61, 0x81))

PICH = bytes.fromhex(
    "50494348010102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2e2f30"
)
PICA = bytes.fromhex(
    "5049434101000102030405060708090a0b0c0d0e0f102122232425262728"
    "292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455"
    "565758595a5b5c5d5e5f60000204070000000000000009"
)
PICQ = bytes.fromhex("50494351010102030405060708090a0b0c0d0e0f10")
PICD = bytes.fromhex(
    "5049434401000102030405060708090a0b0c0d0e0f102122232425262728292a2"
    "b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455565758595a"
    "5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797"
    "a7b7c7d7e7f80000204070000000000000009000000020102000000020304"
)
PICS = bytes.fromhex(
    "5049435301000000ad53494301bb0102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80000204070000000000000009000000020102000000020304000003e8000003e9000000000000000201000000000000000000000000000000000000000000000000000000000000000000000155"
)
PICV_REQUEST = bytes.fromhex(
    "50494356010102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2"
    "e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
)
PICV_REPLY = bytes.fromhex(
    "5049435601000102030405060708090a0b0c0d0e0f102122232425262728292a2b2c2d2"
    "e2f304142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
)
PICA_REFUSALS = (
    b"PICA\x01\x01\x00",
    b"PICA\x01\x01\x01",
    b"PICA\x01\x01\x02",
    b"PICA\x01\x01\x03",
    b"PICA\x01\x01\x04",
    b"PICA\x01\x01\x05",
    b"PICA\x01\x01\x06",
)
PICD_REFUSALS = (
    b"PICD\x01\x01\x00",
    b"PICD\x01\x01\x01",
    b"PICD\x01\x01\x02",
    b"PICD\x01\x01\x03",
    b"PICD\x01\x01\x04",
    b"PICD\x01\x01\x05",
    b"PICD\x01\x01\x06",
)
PICV_REFUSALS = (
    b"PICV\x01\x01\x00",
    b"PICV\x01\x01\x01",
    b"PICV\x01\x01\x02",
    b"PICV\x01\x01\x03",
    b"PICV\x01\x01\x04",
    b"PICV\x01\x01\x05",
    b"PICV\x01\x01\x06",
)


def test_pic_frames_match_native_canonical_vectors() -> None:
    challenge = InboxRegistrationChallenge(
        route_id=ROUTE,
        scope_id=SCOPE,
        inbox_nonce=INBOX_NONCE,
        selected_key=b"\x04\x07",
        common_generation=9,
    )
    discovery = InboxRelayDiscovery(
        route_id=ROUTE,
        scope_id=SCOPE,
        inbox_nonce=INBOX_NONCE,
        relay_nonce=RELAY_NONCE,
        selected_key=b"\x04\x07",
        common_generation=9,
        requester_broker_pin=b"\x01\x02",
        seat_broker_pin=b"\x03\x04",
    )
    verified = InboxRegistrationVerification(ROUTE, SCOPE, INBOX_NONCE)

    assert (
        encode_inbox_registration_request(InboxRegistrationRequest(ROUTE, SCOPE))
        == PICH
    )
    assert encode_inbox_registration_reply(challenge) == PICA
    assert encode_inbox_relay_query(InboxRelayQuery(ROUTE)) == PICQ
    assert encode_inbox_relay_discovery_reply(discovery) == PICD
    assert encode_inbox_registration_verification(verified) == PICV_REQUEST
    assert encode_inbox_registration_verification_reply(verified) == PICV_REPLY
    assert encode_inbox_claim_submission(decode_inbox_claim_submission(PICS)) == PICS


def test_pic_decoders_round_trip_native_vectors_without_authority_claims() -> None:
    assert decode_inbox_registration_request(PICH) == InboxRegistrationRequest(
        ROUTE, SCOPE
    )
    assert decode_inbox_registration_reply(PICA).selected_key == b"\x04\x07"
    assert decode_inbox_relay_query(PICQ) == InboxRelayQuery(ROUTE)
    assert decode_inbox_relay_discovery_reply(PICD).relay_nonce == RELAY_NONCE
    assert decode_inbox_claim_submission(PICS).signature == b"\x55"
    assert (
        decode_inbox_registration_verification(PICV_REQUEST).inbox_nonce == INBOX_NONCE
    )
    assert decode_inbox_registration_verification_reply(
        PICV_REPLY
    ) == InboxRegistrationVerification(ROUTE, SCOPE, INBOX_NONCE)


@pytest.mark.parametrize(
    "frame",
    [
        PICA[:-1],
        PICA + b"x",
        b"PICA\x01\x02",
        b"PICA\x01\x01\xff",
        b"PICA\x01\x00" + b"\0" * (len(PICA) - 6),
    ],
)
def test_pica_rejects_truncation_trailing_unknown_tags_and_zero_identifiers(
    frame: bytes,
) -> None:
    with pytest.raises(InboxProtocolError):
        decode_inbox_registration_reply(frame)


@pytest.mark.parametrize(
    ("decoder", "frame"),
    [
        (decode_inbox_registration_request, PICH),
        (decode_inbox_relay_query, PICQ),
        (decode_inbox_relay_discovery_reply, PICD),
        (decode_inbox_claim_submission, PICS),
        (decode_inbox_registration_verification, PICV_REQUEST),
        (decode_inbox_registration_verification_reply, PICV_REPLY),
    ],
)
def test_every_pic_decoder_refuses_out_of_bound_frames(
    decoder: object, frame: bytes
) -> None:
    if not callable(decoder):
        raise AssertionError("test decoder must be callable")
    with pytest.raises(InboxProtocolError):
        decoder(frame[:-1])
    with pytest.raises(InboxProtocolError):
        decoder(frame + b"x")
    with pytest.raises(InboxProtocolError):
        decoder(frame + b"x" * 65_536)


def test_pics_treats_sic_as_opaque_bounded_signed_data() -> None:
    claim = InboxClaimSubmission(record=b"not-a-sic-record", signature=b"signature")

    encoded = encode_inbox_claim_submission(claim)

    assert decode_inbox_claim_submission(encoded) == claim


@pytest.mark.parametrize(
    ("code", "pica", "picd", "picv"),
    [
        (
            BrokerErrorCode.invalid_input,
            PICA_REFUSALS[0],
            PICD_REFUSALS[0],
            PICV_REFUSALS[0],
        ),
        (
            BrokerErrorCode.unsupported_operation,
            PICA_REFUSALS[1],
            PICD_REFUSALS[1],
            PICV_REFUSALS[1],
        ),
        (BrokerErrorCode.denied, PICA_REFUSALS[2], PICD_REFUSALS[2], PICV_REFUSALS[2]),
        (BrokerErrorCode.expired, PICA_REFUSALS[3], PICD_REFUSALS[3], PICV_REFUSALS[3]),
        (
            BrokerErrorCode.cancelled,
            PICA_REFUSALS[4],
            PICD_REFUSALS[4],
            PICV_REFUSALS[4],
        ),
        (
            BrokerErrorCode.unavailable,
            PICA_REFUSALS[5],
            PICD_REFUSALS[5],
            PICV_REFUSALS[5],
        ),
        (
            BrokerErrorCode.unknown_execution_outcome,
            PICA_REFUSALS[6],
            PICD_REFUSALS[6],
            PICV_REFUSALS[6],
        ),
    ],
)
def test_pic_refusal_vectors_match_every_native_error_code(
    code: BrokerErrorCode, pica: bytes, picd: bytes, picv: bytes
) -> None:
    for encoder, decoder, vector in (
        (encode_inbox_registration_reply, decode_inbox_registration_reply, pica),
        (encode_inbox_relay_discovery_reply, decode_inbox_relay_discovery_reply, picd),
        (
            encode_inbox_registration_verification_reply,
            decode_inbox_registration_verification_reply,
            picv,
        ),
    ):
        assert encoder(code) == vector
        with pytest.raises(InboxRefusal) as refusal:
            decoder(vector)
        assert refusal.value.code is code


@pytest.mark.parametrize(
    ("decoder", "frame"),
    [
        (decode_inbox_registration_reply, b"PICA\x01\x01\x07"),
        (decode_inbox_relay_discovery_reply, b"PICD\x01\x01\xff"),
        (decode_inbox_registration_verification_reply, b"PICV\x01\x01\x00x"),
    ],
)
def test_pic_refusal_decoders_reject_unknown_codes_and_trailing_bytes(
    decoder: object, frame: bytes
) -> None:
    if not callable(decoder):
        raise AssertionError("test decoder must be callable")
    with pytest.raises(InboxProtocolError):
        decoder(frame)
