"""Detached PSRQ/PSRS v1 status-wire codec checks."""

from __future__ import annotations

import hashlib

import pytest
from privilege_status import (
    RecoveryStatusKind,
    SignedStatusEnvelope,
    StatusChallengeRecord,
    VerifiedStatusChallenge,
    encode_status_challenge,
    encode_status_outcome,
)
from privilege_status_wire import (
    StatusAnswerRequest,
    StatusAnswerResponse,
    StatusIssueRequest,
    StatusIssueResponse,
    StatusWireCodecError,
    StatusWireError,
    StatusWireOperation,
    StatusWireRefusal,
    decode_status_wire_request,
    decode_status_wire_response,
    encode_status_wire_request,
    encode_status_wire_response,
)

_REQUEST_ID = bytes(range(1, 17))
_ROUTE_ID = bytes(range(17, 33))
_NONCE = bytes(range(33, 65))
_BOOT = bytes(range(32))
_TARGET = b"target-broker"
_REQUESTER = b"requester-broker"


def _proof() -> bytes:
    return b"".join(
        (
            b"PST\x01\x02",
            _REQUEST_ID,
            _ROUTE_ID,
            _NONCE,
            bytes(range(65, 97)),
            len(_REQUESTER).to_bytes(4, "big"),
            _REQUESTER,
            (1000).to_bytes(4, "big"),
        )
    )


def _challenge() -> bytes:
    return encode_status_challenge(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        target_nonce=_NONCE,
        target_boot_identity=_BOOT,
        policy_generation=7,
        target_broker=_TARGET,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        response_deadline_ns=120_000_000_000,
    )


def _outcome() -> bytes:
    encoded = _challenge()
    challenge = VerifiedStatusChallenge(
        record=StatusChallengeRecord(
            request_id=_REQUEST_ID,
            route_id=_ROUTE_ID,
            target_nonce=_NONCE,
            target_boot_identity=_BOOT,
            policy_generation=7,
            target_broker=_TARGET,
            requester_broker=_REQUESTER,
            requester_uid=1000,
            response_deadline_ns=120_000_000_000,
        ),
        encoded=encoded,
        challenge_digest=hashlib.sha256(encoded).digest(),
    )
    return encode_status_outcome(
        challenge=challenge,
        kind=RecoveryStatusKind.COMMITTED,
    )


def test_issue_request_matches_native_golden_bytes() -> None:
    frame = encode_status_wire_request(StatusIssueRequest(_REQUEST_ID))

    assert frame == b"PSRQ\x01\x01" + _REQUEST_ID
    assert decode_status_wire_request(frame) == StatusIssueRequest(_REQUEST_ID)


@pytest.mark.parametrize("identifier", ["not-bytes", bytearray(_REQUEST_ID)])
def test_issue_encoder_refuses_nonbytes_request_identifier(identifier: object) -> None:
    request = StatusIssueRequest(_REQUEST_ID)
    object.__setattr__(request, "request_id", identifier)

    with pytest.raises(StatusWireCodecError):
        encode_status_wire_request(request)


def test_answer_request_preserves_the_exact_signed_proof() -> None:
    source = SignedStatusEnvelope(record=_proof(), signature=b"\x03\x00\x04")

    decoded = decode_status_wire_request(encode_status_wire_request(StatusAnswerRequest(source)))

    assert decoded == StatusAnswerRequest(source)


def test_issue_response_preserves_the_exact_signed_challenge() -> None:
    source = SignedStatusEnvelope(record=_challenge(), signature=b"\x00\x01\x02")

    decoded = decode_status_wire_response(
        encode_status_wire_response(StatusIssueResponse(source)),
        expected=StatusWireOperation.ISSUE,
    )

    assert decoded == StatusIssueResponse(source)


def test_answer_response_preserves_the_exact_signed_outcome() -> None:
    source = SignedStatusEnvelope(record=_outcome(), signature=b"\x05\x00\x06")

    decoded = decode_status_wire_response(
        encode_status_wire_response(StatusAnswerResponse(source)),
        expected=StatusWireOperation.ANSWER,
    )

    assert decoded == StatusAnswerResponse(source)


def test_refusal_matches_native_golden_bytes() -> None:
    refusal = StatusWireRefusal(StatusWireOperation.ISSUE, StatusWireError.DENIED)

    frame = encode_status_wire_response(refusal)

    assert frame == b"PSRS\x01\x01\xff\x02"
    assert (
        decode_status_wire_response(frame, expected=StatusWireOperation.ISSUE) == refusal
    )


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"PSRQ\x01\x01" + _REQUEST_ID[:-1],
        b"PSRQ\x01\x01" + _REQUEST_ID + b"\x00",
        b"PSRQ\x01" + bytes((99,)) + _REQUEST_ID,
        b"PSRQ\x01\x01" + bytes(16),
        b"PSRQ\x02" + (2_049).to_bytes(4, "big") + b"x" * 2_049,
    ],
)
def test_request_decoder_refuses_noncanonical_or_oversized_frames(frame: bytes) -> None:
    with pytest.raises(StatusWireCodecError):
        decode_status_wire_request(frame)


@pytest.mark.parametrize("frame", ["PSRQ", bytearray(b"PSRQ"), memoryview(b"PSRQ")])
def test_request_decoder_refuses_nonbytes_frames(frame: object) -> None:
    with pytest.raises(StatusWireCodecError):
        decode_status_wire_request(frame)


@pytest.mark.parametrize(
    "frame",
    [
        b"PSRS\x01\x01\x00",
        b"PSRS\x01\x02\xff\x02",
        b"PSRS\x01\x01\xfe",
        b"PSRS\x01\x01\xff\x02\x00",
    ],
)
def test_response_decoder_refuses_wrong_operation_or_noncanonical_disposition(frame: bytes) -> None:
    with pytest.raises(StatusWireCodecError):
        decode_status_wire_response(frame, expected=StatusWireOperation.ISSUE)


@pytest.mark.parametrize("frame", ["PSRS", bytearray(b"PSRS"), memoryview(b"PSRS")])
def test_response_decoder_refuses_nonbytes_frames(frame: object) -> None:
    with pytest.raises(StatusWireCodecError):
        decode_status_wire_response(frame, expected=StatusWireOperation.ISSUE)
