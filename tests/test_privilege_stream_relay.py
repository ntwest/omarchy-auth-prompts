"""One-shot SSH stream relay contracts without SSH or a root broker."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType
    from typing import Never


@dataclass(slots=True)
class _Channel:
    reply: bytes = b"PRPS\x01\x03"
    calls: list[bytes] = field(default_factory=list)
    failure: Exception | None = None

    def exchange(self, request: bytes) -> bytes:
        self.calls.append(request)
        if self.failure is not None:
            raise self.failure
        return self.reply


@dataclass(slots=True)
class _Reader:
    chunks: list[bytes]

    def read(self, maximum: int) -> bytes:
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if len(chunk) > maximum:
            self.chunks.insert(0, chunk[maximum:])
            return chunk[:maximum]
        return chunk


@dataclass(slots=True)
class _Writer:
    writes: list[bytes] = field(default_factory=list)
    flushes: int = 0

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def flush(self) -> None:
        self.flushes += 1


def _module() -> ModuleType:
    return import_module("privilege_stream_relay")


def _frame(packet: bytes) -> bytes:
    return len(packet).to_bytes(4, "big") + packet


def test_relay_forwards_one_complete_frame_and_returns_one_complete_frame() -> None:
    module = _module()
    request = b"PRPC\x01\x03"
    reply = b"PRPS\x01\x03"
    channel = _Channel(reply=reply)
    output = _Writer()

    module.relay_once(_Reader([_frame(request)]), output, channel)

    assert channel.calls == [request]
    assert output.writes == [_frame(reply)]
    assert output.flushes == 1


def test_relay_accepts_stream_reads_split_at_every_frame_boundary() -> None:
    module = _module()
    request = b"PRPC\x01\x03"
    channel = _Channel()
    output = _Writer()

    module.relay_once(
        _Reader([b"\x00", b"\x00\x00", b"\x06", b"PR", b"PC", b"\x01", b"\x03"]),
        output,
        channel,
    )

    assert channel.calls == [request]
    assert output.writes == [_frame(channel.reply)]


@pytest.mark.parametrize(
    "chunks",
    [
        [],
        [b"\x00"],
        [b"\x00\x00\x00"],
        [b"\x00\x00\x00\x00"],
        [(65_537).to_bytes(4, "big")],
        [b"\x00\x00\x00\x03ab"],
        [_frame(b"PRPC\x01\x03") + b"trailing"],
    ],
)
def test_relay_refuses_incomplete_empty_oversized_or_trailing_input(chunks: list[bytes]) -> None:
    module = _module()
    channel = _Channel()

    with pytest.raises(module.PrivilegeStreamRelayError):
        module.relay_once(_Reader(chunks), _Writer(), channel)

    assert channel.calls == []


@pytest.mark.parametrize("reply", [b"", b"x" * 65_537])
def test_relay_refuses_invalid_broker_reply_without_writing(reply: bytes) -> None:
    module = _module()
    channel = _Channel(reply=reply)
    output = _Writer()

    with pytest.raises(module.PrivilegeStreamRelayError):
        module.relay_once(_Reader([_frame(b"PRPC\x01\x03")]), output, channel)

    assert channel.calls == [b"PRPC\x01\x03"]
    assert output.writes == []


def test_relay_does_not_retry_a_failed_broker_exchange() -> None:
    module = _module()
    channel = _Channel(failure=OSError("closed"))

    with pytest.raises(OSError, match="closed"):
        module.relay_once(_Reader([_frame(b"PRPC\x01\x03")]), _Writer(), channel)

    assert channel.calls == [b"PRPC\x01\x03"]


@pytest.mark.parametrize(
    ("chunks", "failure"),
    [
        ([_frame(b"PRPC\x01\x03")], OSError("a broker packet should stay private")),
        ([b"\x00"], None),
    ],
)
def test_main_sanitizes_broker_and_stream_errors(
    chunks: list[bytes], failure: Exception | None, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    channel = _Channel(failure=failure)

    result = module.main(reader=_Reader(chunks), writer=_Writer(), channel=channel)

    assert result == 1
    assert capsys.readouterr().err == "privilege-broker-relay: request refused\n"


def test_main_sanitizes_local_broker_setup_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()

    def unavailable_channel() -> Never:
        raise OSError("the root endpoint path must stay private")

    monkeypatch.setattr(module, "LocalBrokerChannel", unavailable_channel)

    result = module.main(reader=_Reader([]), writer=_Writer())

    assert result == 1
    assert capsys.readouterr().err == "privilege-broker-relay: request refused\n"
