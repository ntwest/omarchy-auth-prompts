"""Tests for the controller-created sealed inbox helper protocol."""

from __future__ import annotations

import pytest
from privilege_inbox_helper_wire import (
    InboxHelperCall,
    InboxHelperContext,
    InboxHelperOperation,
    InboxHelperProtocolError,
    decode_inbox_helper_call,
    decode_inbox_helper_context,
    encode_inbox_helper_call,
    encode_inbox_helper_context,
)


def _context() -> InboxHelperContext:
    return InboxHelperContext(
        approval_session_nonce=b"a" * 32,
        challenge_record=b"challenge",
        challenge_signature=b"challenge-signature",
        origin_record=b"origin",
        origin_signature=b"origin-signature",
        route_id=b"r" * 16,
        scope_id=b"s" * 16,
        inbox_nonce=b"i" * 32,
        request_id=b"q" * 16,
        target_preflight_nonce=b"t" * 32,
        challenge_digest=b"d" * 32,
        target_broker_pin=b"target-pin",
        requester_broker_pin=b"requester-pin",
        seat_broker_pin=b"seat-pin",
    )


def test_sihq_init_round_trips_an_immutable_no_authority_context() -> None:
    """Changing a bound tuple byte must fail before the approval runtime starts."""
    context = _context()
    encoded = encode_inbox_helper_context(context)

    assert encoded[:6] == b"SIHQ\x01\x01"
    assert decode_inbox_helper_context(encoded) == context

    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_context(encoded + b"x")


def test_siha_call_requires_the_controller_nonce_and_closed_operation_set() -> None:
    """A helper cannot turn its sealed socket into an arbitrary controller RPC."""
    call = InboxHelperCall(
        approval_session_nonce=b"a" * 32,
        operation=InboxHelperOperation.ADMISSION_PROBE,
        payload=b"n" * 32,
    )
    encoded = encode_inbox_helper_call(call)

    assert decode_inbox_helper_call(encoded, expected_nonce=b"a" * 32) == call
    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_call(encoded, expected_nonce=b"b" * 32)
    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_call(
            encoded[:38] + b"\x06" + encoded[39:], expected_nonce=b"a" * 32
        )
