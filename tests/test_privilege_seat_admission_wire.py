"""The Python seat-admission codec mirrors the native SAQ/SAA v1 wire."""

from __future__ import annotations

from typing import cast

import pytest
from privilege_protocol_v2 import (
    ApprovalRecordV2,
    encode_approval_record_v2,
)
from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionAdmitSuccess,
    SeatAdmissionApprovalRequest,
    SeatAdmissionApprovalSuccess,
    SeatAdmissionBeginRequest,
    SeatAdmissionBeginSuccess,
    SeatAdmissionCancelRequest,
    SeatAdmissionCancelSuccess,
    SeatAdmissionError,
    SeatAdmissionOperation,
    SeatAdmissionProtocolError,
    SeatAdmissionRefusal,
    decode_seat_admission_request,
    decode_seat_admission_response,
    encode_seat_admission_request,
    encode_seat_admission_response,
)

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
NONCE = bytes(range(33, 65))


def _begin() -> SeatAdmissionBeginRequest:
    return SeatAdmissionBeginRequest(
        route_id=ROUTE_ID,
        target_challenge_record=b"challenge-record",
        target_challenge_signature=b"challenge-signature",
        requester_origin_record=b"origin-record",
        requester_origin_signature=b"origin-signature",
    )


def _admit() -> SeatAdmissionAdmitRequest:
    return SeatAdmissionAdmitRequest(
        begin=_begin(),
        target_live_proof_record=b"target-live-proof",
        target_live_proof_signature=b"target-live-signature",
    )


def _approval_record(request_id: bytes = REQUEST_ID) -> bytes:
    return encode_approval_record_v2(
        ApprovalRecordV2(
            protocol_version=2,
            request_id=request_id,
            route_id=ROUTE_ID,
            target_preflight_nonce=NONCE,
            selected_key=b"selected-key",
            challenge_digest=b"d" * 32,
        )
    )


def test_native_layout_round_trips_every_request_variant() -> None:
    for request in (
        _begin(),
        _admit(),
        SeatAdmissionCancelRequest(REQUEST_ID),
        SeatAdmissionApprovalRequest(REQUEST_ID),
    ):
        encoded = encode_seat_admission_request(request)

        assert encoded.startswith(b"SAQ\x01")
        assert decode_seat_admission_request(encoded) == request


def test_begin_uses_the_native_length_prefixed_field_layout() -> None:
    begin = _begin()
    expected = b"".join(
        (
            b"SAQ\x01\x01",
            ROUTE_ID,
            len(begin.target_challenge_record).to_bytes(4, "big"),
            begin.target_challenge_record,
            len(begin.target_challenge_signature).to_bytes(4, "big"),
            begin.target_challenge_signature,
            len(begin.requester_origin_record).to_bytes(4, "big"),
            begin.requester_origin_record,
            len(begin.requester_origin_signature).to_bytes(4, "big"),
            begin.requester_origin_signature,
        )
    )

    assert encode_seat_admission_request(begin) == expected


def test_native_layout_round_trips_every_success_variant() -> None:
    cases = (
        (SeatAdmissionBeginSuccess(NONCE), SeatAdmissionOperation.BEGIN),
        (
            SeatAdmissionAdmitSuccess(
                admission_record=b"pua",
                admission_signature=b"signature",
                card_record=b"puc",
            ),
            SeatAdmissionOperation.ADMIT,
        ),
        (SeatAdmissionCancelSuccess(REQUEST_ID), SeatAdmissionOperation.CANCEL),
        (
            SeatAdmissionApprovalSuccess(
                approval_record=_approval_record(), signature=b"signature"
            ),
            SeatAdmissionOperation.APPROVAL,
        ),
    )

    for response, operation in cases:
        encoded = encode_seat_admission_response(response)

        assert encoded.startswith(b"SAA\x01")
        assert decode_seat_admission_response(encoded, expected=operation) == response


def test_refusal_round_trips_only_for_its_expected_operation() -> None:
    refusal = SeatAdmissionRefusal(
        operation=SeatAdmissionOperation.ADMIT,
        error=SeatAdmissionError.DENIED,
    )
    encoded = encode_seat_admission_response(refusal)

    assert (
        decode_seat_admission_response(encoded, expected=SeatAdmissionOperation.ADMIT)
        == refusal
    )
    with pytest.raises(SeatAdmissionProtocolError, match="operation"):
        decode_seat_admission_response(encoded, expected=SeatAdmissionOperation.BEGIN)


def test_refusal_constructor_rejects_invalid_operation_or_error() -> None:
    with pytest.raises(SeatAdmissionProtocolError, match="operation"):
        SeatAdmissionRefusal(
            operation=cast("SeatAdmissionOperation", 9),
            error=SeatAdmissionError.DENIED,
        )
    with pytest.raises(SeatAdmissionProtocolError, match="error"):
        SeatAdmissionRefusal(
            operation=SeatAdmissionOperation.ADMIT,
            error=cast("SeatAdmissionError", 9),
        )


def test_cancel_acknowledgement_uses_the_native_fixed_identifier_layout() -> None:
    assert encode_seat_admission_response(SeatAdmissionCancelSuccess(REQUEST_ID)) == (
        b"SAA\x01\x03\x00" + REQUEST_ID
    )


def test_approval_request_contains_only_its_nonzero_request_identifier() -> None:
    request = SeatAdmissionApprovalRequest(REQUEST_ID)

    assert encode_seat_admission_request(request) == b"SAQ\x01\x04" + REQUEST_ID
    assert decode_seat_admission_request(b"SAQ\x01\x04" + REQUEST_ID) == request


def test_approval_success_uses_two_length_prefixed_binary_fields() -> None:
    approval_record = _approval_record()
    response = SeatAdmissionApprovalSuccess(
        approval_record=approval_record, signature=b"signature"
    )

    assert encode_seat_admission_response(response) == b"".join(
        (
            b"SAA\x01\x04\x00",
            len(approval_record).to_bytes(4, "big"),
            approval_record,
            len(b"signature").to_bytes(4, "big"),
            b"signature",
        )
    )


def test_approval_success_rejects_noncanonical_pap2_bytes() -> None:
    with pytest.raises(SeatAdmissionProtocolError, match="approval record"):
        SeatAdmissionApprovalSuccess(
            approval_record=_approval_record() + b"\0", signature=b"signature"
        )


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"SAQ\x01",
        b"SAQ\x01\x01" + b"\0" * 16,
        b"SAQ\x01\x09",
    ],
)
def test_malformed_or_zero_identifier_requests_refuse(packet: bytes) -> None:
    with pytest.raises(SeatAdmissionProtocolError):
        decode_seat_admission_request(packet)


def test_zero_identifier_cancel_response_refuses() -> None:
    with pytest.raises(SeatAdmissionProtocolError):
        decode_seat_admission_response(
            b"SAA\x01\x03\x00" + b"\0" * 16,
            expected=SeatAdmissionOperation.CANCEL,
        )


def test_admit_requires_both_nonempty_target_live_proof_fields() -> None:
    with pytest.raises(SeatAdmissionProtocolError, match="target live proof"):
        SeatAdmissionAdmitRequest(
            begin=_begin(),
            target_live_proof_record=b"",
            target_live_proof_signature=b"signature",
        )


def test_admit_rejects_an_untyped_begin_before_encoding() -> None:
    with pytest.raises(SeatAdmissionProtocolError, match="begin"):
        SeatAdmissionAdmitRequest(
            begin=cast("SeatAdmissionBeginRequest", object()),
            target_live_proof_record=b"proof",
            target_live_proof_signature=b"signature",
        )
