"""Persistent scoped-relay framing contracts without SSH or a root broker."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING, override

import pytest

if TYPE_CHECKING:
    from types import ModuleType


_PTX_REQUEST_MAGIC = b"PTXQ\x01"
_PTX_RESPONSE_MAGIC = b"PTXA\x01"


@dataclass(slots=True)
class _Reader:
    chunks: list[bytes]

    def read(self, maximum: int) -> bytes:
        if not self.chunks:
            return b""
        value = self.chunks.pop(0)
        if len(value) > maximum:
            self.chunks.insert(0, value[maximum:])
            return value[:maximum]
        return value


@dataclass(slots=True)
class _Writer:
    writes: list[bytes] = field(default_factory=list)
    flushes: int = 0

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def flush(self) -> None:
        self.flushes += 1


@dataclass(slots=True)
class _Socket:
    replies: list[bytes]
    sent: list[bytes] = field(default_factory=list)
    close_count: int = 0

    def send(self, data: bytes) -> int:
        self.sent.append(data)
        return len(data)

    def recvmsg(
        self, maximum: int, ancillary_size: int
    ) -> tuple[bytes, list[object], int, object]:
        del maximum, ancillary_size
        return self.replies.pop(0), [], 0, None

    def close(self) -> None:
        self.close_count += 1


@dataclass(slots=True)
class _BrokenSocket(_Socket):
    @override
    def recvmsg(
        self, maximum: int, ancillary_size: int
    ) -> tuple[bytes, list[object], int, object]:
        del maximum, ancillary_size
        raise OSError("private broker connection ended")


def _module() -> ModuleType:
    return import_module("privilege_scoped_relay")


def _frame(packet: bytes) -> bytes:
    return len(packet).to_bytes(4, "big") + packet


def _request(operation: int) -> bytes:
    return _PTX_REQUEST_MAGIC + bytes((operation,)) + b"payload"


def _response(operation: int) -> bytes:
    return _PTX_RESPONSE_MAGIC + bytes((operation, 0)) + b"payload"


def test_relay_does_not_open_a_broker_connection_for_clean_ssh_eof() -> None:
    module = _module()
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return _Socket(replies=[])

    module.relay(_Reader([]), _Writer(), connect=connect)

    assert calls == 0


def test_relay_keeps_one_broker_socket_for_multiple_target_exchange_frames() -> None:
    module = _module()
    first = _request(1)
    second = _request(6)
    socket = _Socket(replies=[_response(1), _response(6)])
    writer = _Writer()
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return socket

    module.relay(_Reader([_frame(first), _frame(second)]), writer, connect=connect)

    assert calls == 1
    assert socket.sent == [first, second]
    assert socket.close_count == 1
    assert writer.writes == [_frame(_response(1)), _frame(_response(6))]
    assert writer.flushes == 2


@pytest.mark.parametrize("operation", [0, 7, 255])
def test_relay_refuses_non_target_exchange_operations_before_contacting_broker(
    operation: int,
) -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([_frame(_request(operation))]), _Writer(), connect=lambda: socket
        )

    assert socket.sent == []
    assert socket.close_count == 0


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"PTXQ",
        b"PRPC\x01\x01",
        _PTX_REQUEST_MAGIC,
    ],
)
def test_relay_refuses_malformed_target_exchange_frame(frame: bytes) -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(frame)]), _Writer(), connect=lambda: socket)

    assert socket.sent == []


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"PTXA\x01",
        b"PRPS\x01\x01\x00",
        _response(2),
    ],
)
def test_relay_refuses_truncated_wrong_magic_or_wrong_operation_reply(
    reply: bytes,
) -> None:
    module = _module()
    request = _request(1)
    socket = _Socket(replies=[reply])
    writer = _Writer()

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([_frame(request)]), writer, connect=lambda: socket)

    assert socket.sent == [request]
    assert writer.writes == []
    assert socket.close_count == 1


def test_relay_refuses_partial_header_or_body_without_contacting_broker() -> None:
    module = _module()
    socket = _Socket(replies=[])

    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(_Reader([b"\x00\x00\x00"]), _Writer(), connect=lambda: socket)
    with pytest.raises(module.PrivilegeScopedRelayError):
        module.relay(
            _Reader([b"\x00\x00\x00\x09PTXQ"]), _Writer(), connect=lambda: socket
        )

    assert socket.sent == []


def test_relay_does_not_reconnect_after_broker_failure() -> None:
    module = _module()
    socket = _Socket(replies=[])
    calls = 0

    def connect() -> _Socket:
        nonlocal calls
        calls += 1
        return socket

    with pytest.raises(IndexError):
        module.relay(_Reader([_frame(_request(1))]), _Writer(), connect=connect)

    assert calls == 1
    assert socket.sent == [_request(1)]
    assert socket.close_count == 1


def test_main_sanitizes_a_local_broker_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    socket = _BrokenSocket(replies=[])

    assert (
        module.main(
            reader=_Reader([_frame(_request(1))]),
            writer=_Writer(),
            connect=lambda: socket,
        )
        == 1
    )
    assert capsys.readouterr().err == "privilege-scoped-relay: request refused\n"
