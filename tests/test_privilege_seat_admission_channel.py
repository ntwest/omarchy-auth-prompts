"""The root seat-admission channel sends exactly one safe SAQ packet."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import override

import pytest
from privilege_seat_admission_channel import (
    SeatAdmissionClientUnknown,
    UnixSeatAdmissionChannel,
)
from privilege_seat_admission_wire import (
    SeatAdmissionApprovalRequest,
    SeatAdmissionCancelRequest,
    encode_seat_admission_request,
)

REQUEST_ID = bytes(range(1, 17))


def _cancel_request() -> bytes:
    return encode_seat_admission_request(SeatAdmissionCancelRequest(REQUEST_ID))


def _approval_request() -> bytes:
    return encode_seat_admission_request(SeatAdmissionApprovalRequest(REQUEST_ID))


@dataclass
class _Socket:
    response: bytes = b"SAA\x01\x03\x00" + REQUEST_ID
    credentials: bytes = struct.pack("3i", 123, 0, 0)
    credentials_after: bytes | None = None
    ancillary: list[tuple[int, int, bytes]] = field(default_factory=list)
    flags: int = 0
    sent: list[bytes] = field(default_factory=list)
    timeouts: list[float | None] = field(default_factory=list)
    address: str | None = None
    closed: bool = False
    credential_reads: int = 0

    def settimeout(self, value: float | None, /) -> None:
        self.timeouts.append(value)

    def connect(self, address: str, /) -> None:
        self.address = address

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        assert (level, option, buffer_size) == (
            socket.SOL_SOCKET,
            socket.SO_PEERCRED,
            struct.calcsize("3i"),
        )
        self.credential_reads += 1
        if self.credential_reads > 1 and self.credentials_after is not None:
            return self.credentials_after
        return self.credentials

    def send(self, data: bytes, /) -> int:
        self.sent.append(data)
        return len(data)

    def recvmsg(
        self, buffer_size: int, ancillary_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        assert buffer_size == 65_537
        assert ancillary_size == 0
        return self.response, self.ancillary, self.flags, ""

    def close(self) -> None:
        self.closed = True


@dataclass
class _SocketFactory:
    connected: _Socket
    calls: int = 0

    def __call__(self) -> _Socket:
        self.calls += 1
        return self.connected


def test_fixed_channel_sends_one_validated_request_to_the_root_socket() -> None:
    connected = _Socket()
    factory = _SocketFactory(connected)
    channel = UnixSeatAdmissionChannel(
        socket_factory=factory,
        process_start_identity=lambda pid: 44 if pid == 123 else None,
    )

    assert channel.exchange(_cancel_request()) == connected.response
    assert connected.address == "/run/omarchy-privilege-seat/admission.sock"
    assert connected.sent == [_cancel_request()]
    assert connected.timeouts == [1.0, 1.0]
    assert connected.closed
    assert factory.calls == 1


def test_approval_receive_uses_the_default_human_interaction_timeout() -> None:
    connected = _Socket()
    channel = UnixSeatAdmissionChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda _pid: 44,
    )

    assert channel.exchange(_approval_request()) == connected.response
    assert connected.timeouts == [1.0, 120.0]


def test_approval_receive_accepts_a_bounded_custom_timeout() -> None:
    connected = _Socket()
    channel = UnixSeatAdmissionChannel(
        approval_timeout_seconds=5.0,
        socket_factory=lambda: connected,
        process_start_identity=lambda _pid: 44,
    )

    assert channel.exchange(_approval_request()) == connected.response
    assert connected.timeouts == [1.0, 5.0]


@pytest.mark.parametrize(
    "timeout_seconds", [0.0, -1.0, 120.1, float("inf"), float("nan")]
)
def test_approval_timeout_must_be_finite_and_within_the_human_interaction_bound(
    timeout_seconds: float,
) -> None:
    with pytest.raises(ValueError, match="approval timeout"):
        UnixSeatAdmissionChannel(approval_timeout_seconds=timeout_seconds)


def test_invalid_saq_never_opens_a_socket() -> None:
    factory = _SocketFactory(_Socket())
    channel = UnixSeatAdmissionChannel(
        socket_factory=factory,
        process_start_identity=lambda _pid: 44,
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="request is malformed"):
        channel.exchange(b"not an SAQ packet")

    assert factory.calls == 0


@pytest.mark.parametrize(
    ("credentials", "ancillary", "flags", "response"),
    [
        (struct.pack("3i", 123, 1000, 0), [], 0, b"SAA\x01\x03\x00" + REQUEST_ID),
        (
            struct.pack("3i", 123, 0, 0),
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b"x")],
            0,
            b"SAA\x01\x03\x00" + REQUEST_ID,
        ),
        (struct.pack("3i", 123, 0, 0), [], socket.MSG_TRUNC, b"SAA\x01\x03\x00" + REQUEST_ID),
        (struct.pack("3i", 123, 0, 0), [], socket.MSG_CTRUNC, b"SAA\x01\x03\x00" + REQUEST_ID),
        (struct.pack("3i", 123, 0, 0), [], 0, b""),
        (struct.pack("3i", 123, 0, 0), [], 0, b"x" * 65_537),
    ],
)
def test_channel_refuses_unsafe_peer_or_packet(
    credentials: bytes,
    ancillary: list[tuple[int, int, bytes]],
    flags: int,
    response: bytes,
) -> None:
    connected = _Socket(
        response=response,
        credentials=credentials,
        ancillary=ancillary,
        flags=flags,
    )
    channel = UnixSeatAdmissionChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda _pid: 44,
    )

    with pytest.raises(SeatAdmissionClientUnknown):
        channel.exchange(_cancel_request())

    assert connected.closed


def test_channel_rejects_a_root_process_change_during_exchange() -> None:
    connected = _Socket(credentials_after=struct.pack("3i", 124, 0, 0))
    channel = UnixSeatAdmissionChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda pid: 44 if pid == 123 else 45,
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="changed during exchange"):
        channel.exchange(_cancel_request())

    assert connected.closed


def test_channel_logs_timeout_stage_without_request_contents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import privilege_safe_logging

    @dataclass
    class _TimeoutSocket(_Socket):
        @override
        def recvmsg(
            self, buffer_size: int, ancillary_size: int, /
        ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
            raise TimeoutError("request=secret")

    messages: list[str] = []

    def record(_priority: int, message: str) -> None:
        messages.append(message)

    monkeypatch.setattr(
        privilege_safe_logging.syslog,
        "syslog",
        record,
    )
    connected = _TimeoutSocket()
    channel = UnixSeatAdmissionChannel(
        socket_factory=lambda: connected,
        process_start_identity=lambda _pid: 44,
    )

    with pytest.raises(SeatAdmissionClientUnknown, match="unavailable"):
        channel.exchange(_approval_request())

    captured = "\n".join(messages)
    assert (
        "component=seat-admission-channel event=exchange outcome=timeout "
        "operation=approval stage=receive"
    ) in captured
    assert REQUEST_ID.hex() not in captured
    assert "secret" not in captured
