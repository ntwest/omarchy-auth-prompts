"""Literal phase-one vectors published by the native interactive-launch codec."""

from __future__ import annotations

from dataclasses import replace

import pytest
from privilege_route_client import BrokerErrorCode
from privilege_scope_launch import (
    InteractiveExitKind,
    InteractiveLaunchRequest,
    InteractiveScopeProtocolError,
    InteractiveScopeRefusal,
    InteractiveTopology,
    decode_interactive_exit,
    decode_interactive_launch_prepared,
    decode_interactive_release,
    encode_interactive_acknowledgement,
    encode_interactive_exit_query,
    encode_interactive_launch,
)

ROUTE = bytes(range(16))
SCOPE = bytes(range(16, 32))
NONCE = bytes(range(32, 64))
LAUNCH = bytes.fromhex(
    "50494c5301000102030405060708090a0b0c0d0e0f000100072f62696e2f736800012f01000a5445524d3d787465726d"
)
PREPARED = bytes.fromhex(
    "50494c410100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000003e8000003e900000000000000020000001bf08eb000"
)
ACK = bytes.fromhex(
    "50494c4b01101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000003e90000000000000002"
)
RELEASE = bytes.fromhex(
    "50494c520100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000003e90000000000000002"
)
QUERY = bytes.fromhex(
    "50494c5101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
EXIT_PREFIX = bytes.fromhex(
    "50494c580100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000003e90000000000000002"
)


def _request() -> InteractiveLaunchRequest:
    return InteractiveLaunchRequest(
        ROUTE, InteractiveTopology.PTY, (b"/bin/sh",), b"/", (b"TERM=xterm",)
    )


def test_launch_matches_native_vector_and_descriptor_topology() -> None:
    request = _request()
    assert encode_interactive_launch(request) == LAUNCH
    assert request.descriptor_count == 1
    pipes = replace(request, topology=InteractiveTopology.PIPES)
    assert encode_interactive_launch(pipes) == LAUNCH[:21] + b"\x01" + LAUNCH[22:]
    assert pipes.descriptor_count == 3


def test_prepared_reply_does_not_confirm_release() -> None:
    reply = decode_interactive_launch_prepared(PREPARED, expected_route_id=ROUTE)
    assert reply.scope_id == SCOPE
    assert reply.acknowledgement_nonce == NONCE
    assert reply.launcher_pid == 1001
    assert reply.launcher_start_identity == 2
    assert reply.remaining_lifetime_ns == 120_000_000_000
    assert encode_interactive_acknowledgement(reply) == ACK
    assert decode_interactive_release(RELEASE, expected=reply) is None
    with pytest.raises(InteractiveScopeProtocolError):
        decode_interactive_release(PREPARED, expected=reply)
    assert encode_interactive_exit_query(reply) == QUERY


@pytest.mark.parametrize(
    ("suffix", "kind", "code"),
    [
        (b"\0", InteractiveExitKind.RUNNING, None),
        (b"\x01\x2a", InteractiveExitKind.EXITED, 42),
        (b"\x02\x0f", InteractiveExitKind.SIGNALED, 15),
        (b"\x02\xff", InteractiveExitKind.SIGNALED, 255),
        (b"\x03", InteractiveExitKind.UNKNOWN, None),
    ],
)
def test_exit_states_match_native_vectors(
    suffix: bytes, kind: InteractiveExitKind, code: int | None
) -> None:
    reply = decode_interactive_launch_prepared(PREPARED, expected_route_id=ROUTE)
    result = decode_interactive_exit(EXIT_PREFIX + suffix, expected=reply)
    assert result.kind is kind
    assert result.code == code


@pytest.mark.parametrize("magic", [b"PILA\x01", b"PILR\x01", b"PILX\x01"])
def test_typed_refusal_is_not_a_success(magic: bytes) -> None:
    reply = decode_interactive_launch_prepared(PREPARED, expected_route_id=ROUTE)

    def decode() -> None:
        if magic == b"PILA\x01":
            decode_interactive_launch_prepared(
                magic + b"\x01\x02", expected_route_id=ROUTE
            )
        elif magic == b"PILR\x01":
            decode_interactive_release(magic + b"\x01\x02", expected=reply)
        else:
            decode_interactive_exit(magic + b"\x01\x02", expected=reply)

    with pytest.raises(InteractiveScopeRefusal) as error:
        decode()
    assert error.value.code is BrokerErrorCode.denied


def test_every_truncated_prepared_reply_refuses() -> None:
    for length in range(len(PREPARED)):
        with pytest.raises(InteractiveScopeProtocolError):
            decode_interactive_launch_prepared(
                PREPARED[:length], expected_route_id=ROUTE
            )
    with pytest.raises(InteractiveScopeProtocolError):
        decode_interactive_launch_prepared(PREPARED + b"x", expected_route_id=ROUTE)
    with pytest.raises(InteractiveScopeProtocolError):
        decode_interactive_launch_prepared(PREPARED, expected_route_id=b"z" * 16)


@pytest.mark.parametrize("offset", [6, 22, 38, 74, 78])
def test_release_must_match_prepared_identity(offset: int) -> None:
    reply = decode_interactive_launch_prepared(PREPARED, expected_route_id=ROUTE)
    changed = bytearray(RELEASE)
    changed[offset] ^= 1
    with pytest.raises(InteractiveScopeProtocolError):
        decode_interactive_release(bytes(changed), expected=reply)


@pytest.mark.parametrize(
    "launch_request",
    [
        replace(_request(), route_id=b"\0" * 16),
        replace(_request(), argv=(b"/bin/sh\0x",)),
        replace(_request(), argv=(b"/bin/sh",) * 65),
        replace(_request(), argv=(b"/bin/sh", b"x" * 4097)),
        replace(_request(), cwd=b"/a/../b"),
        replace(_request(), cwd=b"relative"),
        replace(_request(), environment=(b"LD_PRELOAD=evil",)),
        replace(_request(), environment=(b"SSH_AUTH_SOCK=/tmp/agent",)),
        replace(_request(), environment=(b"TERM=x",) * 33),
    ],
)
def test_unsafe_launch_inputs_refuse_before_transport(
    launch_request: InteractiveLaunchRequest,
) -> None:
    with pytest.raises(InteractiveScopeProtocolError):
        encode_interactive_launch(launch_request)


def test_native_signed_pid_range_refuses_high_bit() -> None:
    frame = PREPARED[:74] + b"\x80\0\0\0" + PREPARED[78:]
    with pytest.raises(InteractiveScopeProtocolError):
        decode_interactive_launch_prepared(frame, expected_route_id=ROUTE)
    prepared = decode_interactive_launch_prepared(PREPARED, expected_route_id=ROUTE)
    with pytest.raises(InteractiveScopeProtocolError):
        encode_interactive_acknowledgement(replace(prepared, launcher_pid=1 << 31))
