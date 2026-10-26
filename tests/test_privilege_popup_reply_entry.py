"""Contracts for the fixed popup-reply root-listener boundary."""

from __future__ import annotations

import io
import socket
import struct
from dataclasses import dataclass, field

import privilege_popup_reply_entry as reply
import pytest


@dataclass
class _Socket:
    """One inspected root-listener fixture socket."""

    credentials: tuple[int, int, int]
    acknowledgement: bytes = b"PRA1"
    read_error: OSError | None = None
    sent: list[bytes] = field(default_factory=list)
    connected: str | None = None
    closed: bool = False
    timeouts: list[float | None] = field(default_factory=list)

    def settimeout(self, value: float | None, /) -> None:
        self.timeouts.append(value)

    def connect(self, address: str, /) -> None:
        self.connected = address

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        assert level == socket.SOL_SOCKET
        assert option == socket.SO_PEERCRED
        assert buffer_size == struct.calcsize("3i")
        return struct.pack("3i", *self.credentials)

    def send(self, data: bytes | bytearray, /) -> int:
        self.sent.append(bytes(data))
        return len(data)

    def recv(self, buffer_size: int, /) -> bytes:
        assert buffer_size == 5
        if self.read_error is not None:
            raise self.read_error
        return self.acknowledgement

    def close(self) -> None:
        self.closed = True


def _endpoint() -> tuple[str, str, str]:
    return ("@omarchy-privilege-root_123", "123", "456")


def _approval() -> bytes:
    return b"A" + b"1" * 32 + b"a" * 32 + b"correct horse"


def _cancellation() -> bytes:
    return b"C" + b"1" * 32 + b"a" * 32


@pytest.mark.parametrize("frame", [_approval(), _cancellation()])
def test_run_once_delivers_one_validated_reply_to_exact_root_peer(frame: bytes) -> None:
    channel = _Socket(credentials=(123, 0, 0))

    result = reply.run_once(
        io.BytesIO(frame),
        arguments=_endpoint(),
        socket_factory=lambda: channel,
        process_start=lambda pid: 456 if pid == 123 else None,
    )

    assert result == 0
    assert channel.connected == "\0omarchy-privilege-root_123"
    assert channel.timeouts == [0.5, 5.0]
    assert channel.sent == [frame]
    assert channel.closed


@pytest.mark.parametrize(
    ("acknowledgement", "read_error"),
    [
        (b"", None),
        (b"PRA0", None),
        (b"PRA1x", None),
        (b"", TimeoutError()),
    ],
)
def test_run_once_requires_exact_post_send_acknowledgement(
    acknowledgement: bytes, read_error: OSError | None
) -> None:
    channel = _Socket(
        credentials=(123, 0, 0),
        acknowledgement=acknowledgement,
        read_error=read_error,
    )

    result = reply.run_once(
        io.BytesIO(_approval()),
        arguments=_endpoint(),
        socket_factory=lambda: channel,
        process_start=lambda pid: 456 if pid == 123 else None,
    )

    assert result == 1
    assert channel.sent == [_approval()]
    assert channel.closed


def test_run_once_refuses_acknowledgement_when_root_start_identity_changes() -> None:
    channel = _Socket(credentials=(123, 0, 0))
    starts = iter((456, 457))

    result = reply.run_once(
        io.BytesIO(_approval()),
        arguments=_endpoint(),
        socket_factory=lambda: channel,
        process_start=lambda _pid: next(starts),
    )

    assert result == 1
    assert channel.sent == [_approval()]
    assert channel.closed


@pytest.mark.parametrize(
    ("credentials", "start", "frame", "opens_socket"),
    [
        ((124, 0, 0), 456, _approval(), True),
        ((123, 1000, 0), 456, _approval(), True),
        ((123, 0, 0), 457, _approval(), True),
        ((123, 0, 0), 456, b"A" + b"1" * 32 + b"A" * 32, False),
        ((123, 0, 0), 456, b"C" + b"1" * 32 + b"a" * 32 + b"extra", False),
    ],
)
def test_run_once_refuses_bad_peer_or_frame_before_writing(
    credentials: tuple[int, int, int], start: int, frame: bytes, opens_socket: bool
) -> None:
    channel = _Socket(credentials=credentials)

    result = reply.run_once(
        io.BytesIO(frame),
        arguments=_endpoint(),
        socket_factory=lambda: channel,
        process_start=lambda _pid: start,
    )

    assert result == 1
    assert channel.sent == []
    assert channel.closed is opens_socket


@pytest.mark.parametrize(
    "arguments",
    [
        (),
        ("@omarchy-privilege-", "123", "456"),
        ("@omarchy-privilege-space bad", "123", "456"),
        ("@omarchy-privilege-root", "-1", "456"),
        ("@omarchy-privilege-root", "123", "0"),
    ],
)
def test_parse_endpoint_refuses_untrusted_address_or_identity(
    arguments: tuple[str, ...],
) -> None:
    with pytest.raises(reply.PopupReplyError):
        reply.parse_endpoint(arguments)
