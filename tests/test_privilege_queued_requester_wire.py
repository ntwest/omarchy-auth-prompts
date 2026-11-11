"""Native-parity PIRQ/PIRA/PIRW/PIRX codec contracts."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import privilege_queued_requester_wire as readiness_wire
import pytest
from privilege_direct_queued_wire import (
    DirectQueuedProtocolError,
    DirectQueuedRefusal,
    QueuedCommandMode,
)
from privilege_protocol import Invocation
from privilege_queued_requester_wire import (
    QueryQueuedCommandRequest,
    QueueCommandReceipt,
    QueueCommandRequest,
    QueuedCommandStatus,
    QueuedCommandTerminal,
    decode_query_queued_command_reply,
    decode_query_queued_command_request,
    decode_queue_command_reply,
    decode_queue_command_request,
    encode_query_queued_command_reply,
    encode_query_queued_command_request,
    encode_queue_command_reply,
    encode_queue_command_request,
)
from privilege_requester_proof_wire import encode_invocation_record
from privilege_route_client import BrokerErrorCode

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
TICKET = bytes(range(33, 65))
_NATIVE_PIV = bytes.fromhex(
    "5049560100000001000000022f61000000022f610000000169000000012f0000000165"
    "000000000172000003e8"
)
_NATIVE_PIRQ = bytes.fromhex(
    "50495251010102030405060708090a0b0c0d0e0f100000002d504956010000000100000002"
    "2f61000000022f610000000169000000012f0000000165000000000172000003e800"
)
_NATIVE_PIRA = bytes.fromhex(
    "504952410100101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e0f606162636465"
    "666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f00"
)
_NATIVE_PIRW = bytes.fromhex(
    "5049525701101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f000102030405060708090a0b0c0d0e0f"
)
_NATIVE_PIRX = (
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f00"
    ),
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f01"
    ),
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f02"
    ),
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f032a"
    ),
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f040f"
    ),
    bytes.fromhex(
        "504952580100101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f05"
    ),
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


def _request() -> QueueCommandRequest:
    return QueueCommandRequest(
        route_id=ROUTE_ID,
        invocation=_invocation(),
        mode=QueuedCommandMode.direct,
    )


def _receipt() -> QueueCommandReceipt:
    return QueueCommandReceipt(
        request_id=REQUEST_ID,
        ticket=TICKET,
        route_id=ROUTE_ID,
        invocation_digest=hashlib.sha256(
            encode_invocation_record(_invocation())
        ).digest(),
        mode=QueuedCommandMode.direct,
    )


def test_pirq_matches_native_layout_and_round_trips() -> None:
    request = _request()
    piv = encode_invocation_record(request.invocation)
    literal = b"PIRQ\x01" + ROUTE_ID + len(piv).to_bytes(4, "big") + piv + b"\0"

    assert encode_queue_command_request(request) == literal
    assert decode_queue_command_request(literal) == request
    onward = replace(request, mode=QueuedCommandMode.onward)
    assert decode_queue_command_request(encode_queue_command_request(onward)) == onward


def test_exact_native_literal_vectors_round_trip_without_python_construction() -> None:
    native_request = decode_queue_command_request(_NATIVE_PIRQ)
    native_receipt = decode_queue_command_reply(_NATIVE_PIRA)
    native_query = decode_query_queued_command_request(_NATIVE_PIRW)

    assert encode_invocation_record(native_request.invocation) == _NATIVE_PIV
    assert encode_queue_command_request(native_request) == _NATIVE_PIRQ
    assert encode_queue_command_reply(native_receipt) == _NATIVE_PIRA
    assert encode_query_queued_command_request(native_query) == _NATIVE_PIRW
    assert (
        tuple(
            encode_query_queued_command_reply(decode_query_queued_command_reply(frame))
            for frame in _NATIVE_PIRX
        )
        == _NATIVE_PIRX
    )


def test_pira_round_trips_and_preserves_typed_refusal() -> None:
    receipt = _receipt()
    literal = (
        b"PIRA\x01\0"
        + receipt.request_id
        + receipt.ticket
        + receipt.route_id
        + receipt.invocation_digest
        + b"\0"
    )

    assert encode_queue_command_reply(receipt) == literal
    assert decode_queue_command_reply(literal) == receipt
    with pytest.raises(DirectQueuedRefusal) as refusal:
        decode_queue_command_reply(b"PIRA\x01\x01\x02")
    assert refusal.value.code is BrokerErrorCode.denied
    with pytest.raises(DirectQueuedRefusal) as refusal:
        decode_query_queued_command_reply(b"PIRX\x01\x01\x02")
    assert refusal.value.code is BrokerErrorCode.denied


def test_pirw_and_pirx_round_trip_every_status() -> None:
    request = QueryQueuedCommandRequest(
        request_id=REQUEST_ID, ticket=TICKET, route_id=ROUTE_ID
    )
    assert (
        encode_query_queued_command_request(request)
        == b"PIRW\x01" + REQUEST_ID + TICKET + ROUTE_ID
    )
    assert (
        decode_query_queued_command_request(
            encode_query_queued_command_request(request)
        )
        == request
    )

    for status in QueuedCommandStatus:
        code = (
            255
            if status in {QueuedCommandStatus.exited, QueuedCommandStatus.signaled}
            else None
        )
        terminal = QueuedCommandTerminal(
            request_id=REQUEST_ID, route_id=ROUTE_ID, status=status, code=code
        )
        assert (
            decode_query_queued_command_reply(
                encode_query_queued_command_reply(terminal)
            )
            == terminal
        )


@pytest.mark.parametrize(
    ("decoder", "frame"),
    [
        pytest.param(decode_queue_command_request, _NATIVE_PIRQ, id="pirq"),
        pytest.param(decode_queue_command_reply, _NATIVE_PIRA, id="pira"),
        pytest.param(decode_query_queued_command_request, _NATIVE_PIRW, id="pirw"),
        pytest.param(decode_query_queued_command_reply, _NATIVE_PIRX[0], id="pirx"),
    ],
)
def test_each_decoder_rejects_its_own_wrong_header_version_truncation_trailing_and_size(
    decoder: object, frame: bytes
) -> None:
    assert _raises_protocol_error(decoder, b"WRNG" + frame[4:])
    assert _raises_protocol_error(decoder, frame[:4] + b"\x02" + frame[5:])
    assert all(
        _raises_protocol_error(decoder, frame[:index]) for index in range(len(frame))
    )
    assert _raises_protocol_error(decoder, frame + b"\0")
    assert _raises_protocol_error(decoder, frame + (b"x" * (65_537 - len(frame))))


def _raises_protocol_error(decoder: object, frame: bytes) -> bool:
    if not callable(decoder):
        return False
    try:
        decoder(frame)
    except DirectQueuedProtocolError:
        return True
    return False


def test_encoders_refuse_invalid_bindings_modes_and_terminal_code_shape() -> None:
    with pytest.raises(DirectQueuedProtocolError):
        encode_queue_command_request(replace(_request(), route_id=b"\0" * 16))
    with pytest.raises(DirectQueuedProtocolError):
        encode_queue_command_request(replace(_request(), mode=0))
    with pytest.raises(DirectQueuedProtocolError):
        encode_queue_command_reply(replace(_receipt(), invocation_digest=b"x"))
    with pytest.raises(DirectQueuedProtocolError):
        encode_query_queued_command_reply(
            QueuedCommandTerminal(
                request_id=REQUEST_ID,
                route_id=ROUTE_ID,
                status=QueuedCommandStatus.pending,
                code=0,
            )
        )


def test_pirq_rejects_empty_oversized_noncanonical_piv_and_invalid_mode() -> None:
    empty = _NATIVE_PIRQ[:21] + (0).to_bytes(4, "big") + _NATIVE_PIRQ[-1:]
    oversized = (
        b"PIRQ\x01" + ROUTE_ID + (65_511).to_bytes(4, "big") + (b"x" * 65_511) + b"\0"
    )
    noncanonical_piv = bytearray(_NATIVE_PIRQ)
    noncanonical_piv[25 + len(_NATIVE_PIV) - 9] = 1
    invalid_mode = _NATIVE_PIRQ[:-1] + b"\x02"

    for frame in (empty, oversized, bytes(noncanonical_piv), invalid_mode):
        assert _raises_protocol_error(decode_queue_command_request, frame)


def test_success_frames_reject_zero_identifiers_and_invalid_closed_values() -> None:
    for offset, size in ((5, 16),):
        frame = bytearray(_NATIVE_PIRQ)
        frame[offset : offset + size] = b"\0" * size
        assert _raises_protocol_error(decode_queue_command_request, bytes(frame))
    for offset, size in ((6, 16), (22, 32), (54, 16), (70, 32)):
        frame = bytearray(_NATIVE_PIRA)
        frame[offset : offset + size] = b"\0" * size
        assert _raises_protocol_error(decode_queue_command_reply, bytes(frame))
    for offset, size in ((5, 16), (21, 32), (53, 16)):
        frame = bytearray(_NATIVE_PIRW)
        frame[offset : offset + size] = b"\0" * size
        assert _raises_protocol_error(decode_query_queued_command_request, bytes(frame))
    for offset, size in ((6, 16), (22, 16)):
        frame = bytearray(_NATIVE_PIRX[0])
        frame[offset : offset + size] = b"\0" * size
        assert _raises_protocol_error(decode_query_queued_command_reply, bytes(frame))
    assert _raises_protocol_error(
        decode_queue_command_reply, _NATIVE_PIRA[:5] + b"\x02" + _NATIVE_PIRA[6:]
    )
    assert _raises_protocol_error(
        decode_queue_command_reply, _NATIVE_PIRA[:-1] + b"\x02"
    )
    assert _raises_protocol_error(decode_queue_command_reply, b"PIRA\x01\x01\x07")


def test_pirx_requires_exact_terminal_code_shape_and_retains_zero_signal_code() -> None:
    status_offset = 38
    for frame in _NATIVE_PIRX[:3] + _NATIVE_PIRX[5:]:
        assert decode_query_queued_command_reply(frame).status in QueuedCommandStatus
    for frame in (
        _NATIVE_PIRX[0] + b"\0",
        _NATIVE_PIRX[1] + b"\0",
        _NATIVE_PIRX[2] + b"\0",
        _NATIVE_PIRX[5] + b"\0",
    ):
        assert _raises_protocol_error(decode_query_queued_command_reply, frame)
    for frame in (_NATIVE_PIRX[3][:-1], _NATIVE_PIRX[4][:-1]):
        assert _raises_protocol_error(decode_query_queued_command_reply, frame)
    invalid_status = bytearray(_NATIVE_PIRX[0])
    invalid_status[status_offset] = 6
    assert _raises_protocol_error(
        decode_query_queued_command_reply, bytes(invalid_status)
    )
    signal_zero = _NATIVE_PIRX[4][:-1] + b"\0"
    assert decode_query_queued_command_reply(signal_zero).code == 0


def test_readiness_uses_the_exact_receipt_and_never_submission_bytes() -> None:
    request = QueryQueuedCommandRequest(REQUEST_ID, TICKET, ROUTE_ID)
    expected = REQUEST_ID + TICKET + ROUTE_ID
    assert (
        readiness_wire.encode_queued_readiness_request(request)
        == b"PIRT\x01" + expected
    )
    assert (
        readiness_wire.encode_queued_turn_confirmation(request)
        == b"PITA\x01" + expected
    )


def test_readiness_retains_native_phase_and_nonrenewing_lifetime() -> None:
    value = readiness_wire.QueuedCommandReadiness(
        REQUEST_ID, ROUTE_ID, readiness_wire.QueuedCommandPhase.prepared, 9_000_000
    )
    packet = (
        b"PIRY\x01\0" + REQUEST_ID + ROUTE_ID + b"\1" + (9_000_000).to_bytes(8, "big")
    )
    assert readiness_wire.encode_queued_readiness_reply(value) == packet
    assert readiness_wire.decode_queued_readiness_reply(packet) == value
    assert readiness_wire.decode_queued_turn_confirmation_reply(
        b"PITY\x01\0" + REQUEST_ID + ROUTE_ID
    ) == (REQUEST_ID, ROUTE_ID)


@pytest.mark.parametrize(
    "suffix", [b"\3" + b"\0" * 7 + b"\1", b"\1" + b"\0" * 8, b"\1" + b"\0" * 7 + b"\1x"]
)
def test_readiness_refuses_unknown_phase_zero_lifetime_and_trailing_bytes(
    suffix: bytes,
) -> None:
    with pytest.raises(DirectQueuedProtocolError):
        readiness_wire.decode_queued_readiness_reply(
            b"PIRY\x01\0" + REQUEST_ID + ROUTE_ID + suffix
        )


def test_readiness_typed_refusal_cannot_be_treated_as_ready() -> None:
    with pytest.raises(DirectQueuedRefusal) as caught:
        readiness_wire.decode_queued_readiness_reply(b"PIRY\x01\1\5")
    assert caught.value.code is BrokerErrorCode.unavailable
