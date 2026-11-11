"""Canonical PSPQ/PSPA codec checks for requester recovery proofs."""

from __future__ import annotations

import pytest
from privilege_requester_status_proof_wire import (
    RequesterStatusProofRefusal,
    RequesterStatusProofRequest,
    RequesterStatusProofSuccess,
    RequesterStatusProofWireError,
    decode_requester_status_proof_request,
    decode_requester_status_proof_response,
    encode_requester_status_proof_request,
    encode_requester_status_proof_response,
)
from privilege_status import SignedStatusEnvelope, encode_status_challenge
from privilege_status_wire import StatusWireError

_REQUEST_ID = bytes(range(1, 17))
_ROUTE_ID = bytes(range(17, 33))
_NONCE = bytes(range(33, 65))
_CHALLENGE = encode_status_challenge(
    request_id=_REQUEST_ID,
    route_id=_ROUTE_ID,
    target_nonce=_NONCE,
    target_boot_identity=bytes(range(32)),
    policy_generation=7,
    target_broker=b"target-broker",
    requester_broker=b"requester-broker",
    requester_uid=1000,
    response_deadline_ns=120_000_000_000,
)
_PROOF = b"".join(
    (
        b"PST\x01\x02",
        _REQUEST_ID,
        _ROUTE_ID,
        _NONCE,
        bytes(range(65, 97)),
        len(b"requester-broker").to_bytes(4, "big"),
        b"requester-broker",
        (1000).to_bytes(4, "big"),
    )
)
_CHALLENGE_ENVELOPE = SignedStatusEnvelope(_CHALLENGE, b"target-signature")
_PROOF_ENVELOPE = SignedStatusEnvelope(_PROOF, b"requester-signature")


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _decode_malformed(frame: bytes) -> object:
    if frame.startswith((b"PSPQ", b"PSRQ")):
        return decode_requester_status_proof_request(frame)
    return decode_requester_status_proof_response(frame)


def test_pspq_pspa_round_trip_matches_native_golden_bytes() -> None:
    request = RequesterStatusProofRequest(_CHALLENGE_ENVELOPE)
    success = RequesterStatusProofSuccess(_PROOF_ENVELOPE)
    refusal = RequesterStatusProofRefusal(StatusWireError.DENIED)

    assert encode_requester_status_proof_request(request) == (
        b"PSPQ\x01" + _field(_CHALLENGE) + _field(b"target-signature")
    )
    assert encode_requester_status_proof_response(success) == (
        b"PSPA\x01\x00" + _field(_PROOF) + _field(b"requester-signature")
    )
    assert encode_requester_status_proof_response(refusal) == b"PSPA\x01\xff\x02"
    assert (
        decode_requester_status_proof_request(
            encode_requester_status_proof_request(request)
        )
        == request
    )
    assert (
        decode_requester_status_proof_response(
            encode_requester_status_proof_response(success)
        )
        == success
    )
    assert (
        decode_requester_status_proof_response(
            encode_requester_status_proof_response(refusal)
        )
        == refusal
    )


@pytest.mark.parametrize(
    "frame",
    [
        b"PSRQ\x01" + _field(_CHALLENGE) + _field(b"target-signature"),
        b"PSPQ\x02" + _field(_CHALLENGE) + _field(b"target-signature"),
        b"PSPQ\x01" + _field(b"PST\x01\x02wrong-kind") + _field(b"target-signature"),
        b"PSPQ\x01" + _field(_CHALLENGE) + _field(b""),
        b"PSPQ\x01" + _field(_CHALLENGE) + _field(b"target-signature") + b"trailing",
        b"PSPA\x01\x7f",
        b"PSPA\x01\xff\x7f",
        b"PSPA\x01\x00" + _field(_CHALLENGE) + _field(b"requester-signature"),
        b"PSPA\x01\x00" + _field(_PROOF) + _field(b""),
        b"PSPA\x01\xff\x02\x00",
    ],
    ids=[
        "request-wrong-magic",
        "request-wrong-version",
        "request-wrong-pst-kind",
        "request-empty-signature",
        "request-trailing",
        "response-unknown-tag",
        "response-unknown-error",
        "response-challenge-instead-of-proof",
        "response-empty-signature",
        "response-refusal-trailing",
    ],
)
def test_pspq_pspa_refuse_malformed_frames(frame: bytes) -> None:
    with pytest.raises(RequesterStatusProofWireError):
        _decode_malformed(frame)


def test_pspq_pspa_refuse_empty_or_oversized_envelopes() -> None:
    with pytest.raises(RequesterStatusProofWireError):
        encode_requester_status_proof_request(
            RequesterStatusProofRequest(SignedStatusEnvelope(b"", b"signature"))
        )
    with pytest.raises(RequesterStatusProofWireError):
        encode_requester_status_proof_response(
            RequesterStatusProofSuccess(SignedStatusEnvelope(_PROOF, b"s" * 65_537))
        )
