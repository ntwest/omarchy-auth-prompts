"""Socket-level tests for the fixed inbox helper target adapter."""

from __future__ import annotations

import socket
import threading
import time

from privilege_inbox_helper_entry import (
    SealedInboxTargetExchangeChannel,
    read_inbox_helper_context,
)
from privilege_inbox_helper_wire import (
    InboxHelperContext,
    InboxHelperOperation,
    InboxHelperResult,
    decode_inbox_helper_call,
    encode_inbox_helper_context,
    encode_inbox_helper_result,
)
from privilege_target_admission_probe import TargetAdmissionProbeRequest
from privilege_target_exchange import encode_target_exchange_request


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


def test_sealed_channel_maps_admission_probe_to_one_nonce_bound_call() -> None:
    """Replacing operation 7 with an arbitrary RPC must not reach the controller socket."""
    helper, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    context = _context()
    observed: list[bytes] = []

    def serve() -> None:
        frame = controller.recv(65_536)
        call = decode_inbox_helper_call(
            frame, expected_nonce=context.approval_session_nonce
        )
        observed.append(call.payload)
        controller.sendall(
            encode_inbox_helper_result(
                InboxHelperResult(
                    context.approval_session_nonce,
                    InboxHelperOperation.ADMISSION_PROBE,
                    b"PTXA\x01\x07\xff\x05",
                )
            )
        )

    server = threading.Thread(target=serve)
    server.start()
    try:
        request = encode_target_exchange_request(
            TargetAdmissionProbeRequest(b"q" * 16, b"r" * 16, b"n" * 32)
        )
        response = SealedInboxTargetExchangeChannel(
            endpoint=helper,
            context=context,
            deadline_monotonic=time.monotonic() + 1.0,
        ).exchange(request)
    finally:
        helper.close()
        controller.close()
    server.join(timeout=1.0)
    assert not server.is_alive()
    assert observed == [b"n" * 32]
    assert response == b"PTXA\x01\x07\xff\x05"


def test_helper_entry_reads_exact_initial_context_without_an_endpoint_path() -> None:
    """The helper obtains authority only from the root-created connected socket."""
    helper, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    context = _context()
    try:
        controller.sendall(encode_inbox_helper_context(context))
        assert read_inbox_helper_context(helper) == context
    finally:
        helper.close()
        controller.close()
