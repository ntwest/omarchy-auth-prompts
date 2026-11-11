"""Behavior tests for the bounded PIF freshness frames."""

from __future__ import annotations

import pytest
from privilege_inbox_freshness_wire import (
    InboxApprovalEnvelope,
    InboxApprovalReply,
    InboxBinding,
    InboxFreshnessProtocolError,
    InboxTargetRequest,
    decode_inbox_approval_reply_delivery,
    decode_inbox_target_request,
    encode_inbox_approval_delivery,
    encode_inbox_approval_reply_delivery,
    encode_inbox_target_request,
)
from privilege_target_admission_probe import TargetAdmissionProbeRequest
from privilege_target_exchange import (
    TargetExchangeOperation,
    encode_target_exchange_request,
)


def _binding() -> InboxBinding:
    return InboxBinding(
        route_id=b"r" * 16,
        scope_id=b"s" * 16,
        inbox_nonce=b"i" * 32,
        approval_session_nonce=b"a" * 32,
        request_id=b"q" * 16,
        target_preflight_nonce=b"t" * 32,
        challenge_digest=b"d" * 32,
    )


def _admission_request() -> bytes:
    return encode_target_exchange_request(
        TargetAdmissionProbeRequest(
            request_id=b"q" * 16,
            route_id=b"r" * 16,
            seat_nonce=b"n" * 32,
        )
    )


def test_pifa_round_trips_only_an_admission_probe_for_its_exact_binding() -> None:
    """Changing any retained tuple member must not redirect an admission probe."""
    binding = _binding()
    frame = encode_inbox_target_request(
        InboxTargetRequest(
            binding=binding,
            operation=TargetExchangeOperation.ADMISSION_PROBE,
            request=_admission_request(),
        )
    )

    assert frame[:5] == b"PIFA\x01"
    assert decode_inbox_target_request(frame) == InboxTargetRequest(
        binding=binding,
        operation=TargetExchangeOperation.ADMISSION_PROBE,
        request=_admission_request(),
    )

    substituted = bytearray(frame)
    substituted[5] ^= 1
    with pytest.raises(InboxFreshnessProtocolError):
        decode_inbox_target_request(bytes(substituted), expected_binding=binding)


def test_pifa_refuses_a_valid_but_wrong_target_operation() -> None:
    """An admission mailbox cannot be reused to request seat freshness."""
    request = encode_target_exchange_request(
        TargetAdmissionProbeRequest(
            request_id=b"q" * 16,
            route_id=b"r" * 16,
            seat_nonce=b"n" * 32,
        )
    )
    wrong_operation = (
        request[:5] + bytes((TargetExchangeOperation.SEAT_BOOT_PROOF,)) + request[6:]
    )
    with pytest.raises(InboxFreshnessProtocolError):
        encode_inbox_target_request(
            InboxTargetRequest(
                binding=_binding(),
                operation=TargetExchangeOperation.ADMISSION_PROBE,
                request=wrong_operation,
            )
        )


def test_pifa_refuses_an_admission_request_for_a_different_held_request() -> None:
    """A canonical operation 7 must still name this binding's request and route."""
    foreign = encode_target_exchange_request(
        TargetAdmissionProbeRequest(
            request_id=b"x" * 16,
            route_id=b"r" * 16,
            seat_nonce=b"n" * 32,
        )
    )
    with pytest.raises(InboxFreshnessProtocolError):
        encode_inbox_target_request(
            InboxTargetRequest(
                binding=_binding(),
                operation=TargetExchangeOperation.ADMISSION_PROBE,
                request=foreign,
            )
        )


def test_pif_delivery_frames_preserve_the_complete_fixed_binding() -> None:
    """A raw challenge cannot stand in for PIF's canonical signed PREPARE tuple."""
    binding = _binding()
    envelope = InboxApprovalEnvelope(
        binding, b"challenge", b"origin", b"origin-signature", b"requester-pin"
    )
    reply = InboxApprovalReply(binding, b"pap2", b"approval-signature")

    with pytest.raises(InboxFreshnessProtocolError):
        encode_inbox_approval_delivery(envelope)
    assert (
        decode_inbox_approval_reply_delivery(
            encode_inbox_approval_reply_delivery(reply)
        )
        == reply
    )
