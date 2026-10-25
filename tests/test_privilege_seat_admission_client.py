"""The seat-admission client never retries a root-seat control exchange."""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from privilege_protocol_v2 import (
    ApprovalRecordV2,
    encode_approval_record_v2,
)
from privilege_seat_admission_client import (
    SeatAdmissionClient,
    SeatAdmissionClientRefused,
    SeatAdmissionClientUnknown,
)
from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionAdmitSuccess,
    SeatAdmissionApprovalSuccess,
    SeatAdmissionBeginRequest,
    SeatAdmissionBeginSuccess,
    SeatAdmissionCancelSuccess,
    SeatAdmissionError,
    SeatAdmissionOperation,
    SeatAdmissionRefusal,
    decode_seat_admission_request,
    encode_seat_admission_response,
)

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
NONCE = bytes(range(33, 65))


def _begin() -> SeatAdmissionBeginRequest:
    return SeatAdmissionBeginRequest(
        route_id=ROUTE_ID,
        target_challenge_record=b"challenge",
        target_challenge_signature=b"challenge-signature",
        requester_origin_record=b"origin",
        requester_origin_signature=b"origin-signature",
    )


def _admit() -> SeatAdmissionAdmitRequest:
    return SeatAdmissionAdmitRequest(
        begin=_begin(),
        target_live_proof_record=b"tap",
        target_live_proof_signature=b"tap-signature",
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


@dataclass
class _Channel:
    responses: list[bytes]
    calls: int = 0

    def exchange(self, message: bytes) -> bytes:
        self.calls += 1
        assert decode_seat_admission_request(message)
        return self.responses.pop(0)


def test_client_binds_all_successes_to_the_requested_operation() -> None:
    channel = _Channel(
        [
            encode_seat_admission_response(SeatAdmissionBeginSuccess(NONCE)),
            encode_seat_admission_response(
                SeatAdmissionAdmitSuccess(b"pua", b"signature", b"puc")
            ),
            encode_seat_admission_response(SeatAdmissionCancelSuccess(REQUEST_ID)),
        ]
    )
    client = SeatAdmissionClient(channel=channel)

    assert client.begin(_begin()) == SeatAdmissionBeginSuccess(NONCE)
    assert client.admit(_admit()) == SeatAdmissionAdmitSuccess(
        b"pua", b"signature", b"puc"
    )
    assert client.cancel(REQUEST_ID) == SeatAdmissionCancelSuccess(REQUEST_ID)
    assert channel.calls == 3


def test_client_refuses_without_retrying() -> None:
    channel = _Channel(
        [
            encode_seat_admission_response(
                SeatAdmissionRefusal(
                    operation=SeatAdmissionOperation.BEGIN,
                    error=SeatAdmissionError.DENIED,
                )
            )
        ]
    )

    with pytest.raises(SeatAdmissionClientRefused, match="denied"):
        SeatAdmissionClient(channel=channel).begin(_begin())

    assert channel.calls == 1


def test_client_preserves_unknown_when_cancel_ack_changes_request_id() -> None:
    channel = _Channel(
        [encode_seat_admission_response(SeatAdmissionCancelSuccess(ROUTE_ID))]
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="request ID"):
        SeatAdmissionClient(channel=channel).cancel(REQUEST_ID)

    assert channel.calls == 1


def test_client_preserves_unknown_for_malformed_or_wrong_operation_reply() -> None:
    channel = _Channel(
        [encode_seat_admission_response(SeatAdmissionBeginSuccess(NONCE))]
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="without a bound response"):
        SeatAdmissionClient(channel=channel).admit(_admit())

    assert channel.calls == 1


def test_client_returns_one_bound_hardware_approval_without_retrying() -> None:
    success = SeatAdmissionApprovalSuccess(
        approval_record=_approval_record(), signature=b"signature"
    )
    channel = _Channel([encode_seat_admission_response(success)])

    assert SeatAdmissionClient(channel=channel).approval(REQUEST_ID) == success
    assert channel.calls == 1


def test_client_reports_an_explicit_approval_refusal_without_retrying() -> None:
    channel = _Channel(
        [
            encode_seat_admission_response(
                SeatAdmissionRefusal(
                    operation=SeatAdmissionOperation.APPROVAL,
                    error=SeatAdmissionError.DENIED,
                )
            )
        ]
    )

    with pytest.raises(SeatAdmissionClientRefused, match="approval: denied"):
        SeatAdmissionClient(channel=channel).approval(REQUEST_ID)

    assert channel.calls == 1


@pytest.mark.parametrize(
    "response",
    [
        b"not an SAA response",
        encode_seat_admission_response(SeatAdmissionBeginSuccess(NONCE)),
    ],
)
def test_client_preserves_unknown_for_malformed_or_wrong_approval_reply(
    response: bytes,
) -> None:
    channel = _Channel([response])

    with pytest.raises(SeatAdmissionClientUnknown, match="without a bound response"):
        SeatAdmissionClient(channel=channel).approval(REQUEST_ID)

    assert channel.calls == 1


def test_client_preserves_unknown_when_approval_record_changes_request_id() -> None:
    channel = _Channel(
        [
            encode_seat_admission_response(
                SeatAdmissionApprovalSuccess(
                    approval_record=_approval_record(ROUTE_ID), signature=b"signature"
                )
            )
        ]
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="request ID"):
        SeatAdmissionClient(channel=channel).approval(REQUEST_ID)

    assert channel.calls == 1
