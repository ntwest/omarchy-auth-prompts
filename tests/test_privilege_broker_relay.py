"""One-shot SSH-to-local-broker relay contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from io import BytesIO
from typing import override

import privilege_broker_relay
import pytest
from privilege_broker_relay import BrokerRelayError, relay_one
from privilege_local_channel import LocalBrokerChannelError
from privilege_protocol import PublicKey
from privilege_transport import PrivateBrokerStreamTransport


@dataclass(slots=True)
class _Channel:
    response: bytes
    requests: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.requests.append(request)
        return self.response


@dataclass(slots=True)
class _BrokenChannel(_Channel):
    @override
    def exchange(self, request: bytes) -> bytes:
        self.requests.append(request)
        raise OSError("broker disconnected")


def _frame(payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "big") + payload


def test_one_route_packet_crosses_one_local_broker_exchange() -> None:
    request = b"PRPC\x01\x01" + bytes(range(16))
    response = b"PRPS\x01\x01\x00\x00\x00\x01\x00"
    channel = _Channel(response)
    output = BytesIO()

    relay_one(BytesIO(_frame(request)), output, channel=channel)

    assert channel.requests == [request]
    assert output.getvalue() == _frame(response)


def test_private_ssh_stream_and_fixed_helper_share_the_same_frame() -> None:
    request = b"PRPC\x01\x07"
    response = b"PRPS\x01\x07\x00\x00\x00\x04\x00\x00\x00\x00"
    broker = _Channel(response)
    pin = PublicKey(b"fixture-target-broker")

    @dataclass(frozen=True, slots=True)
    class _Peer:
        public_key: PublicKey

    @dataclass(slots=True)
    class _Stream:
        peer: _Peer
        forwarded_agent: bool = False
        cold_authentication_required: bool = False
        reply: BytesIO = field(default_factory=BytesIO)

        def send(self, data: bytes) -> None:
            relay_one(BytesIO(data), self.reply, channel=broker)
            self.reply.seek(0)

        def receive(self, maximum_bytes: int) -> bytes:
            return self.reply.read(maximum_bytes)

    stream = _Stream(_Peer(pin))
    transport = PrivateBrokerStreamTransport(channel=stream, pinned_broker=pin)

    assert transport.exchange(request) == response
    assert broker.requests == [request]


@pytest.mark.parametrize(
    "input_bytes",
    [b"", b"\x00\x01", b"\x00\x00\x00\x00", b"\x00\x01\x00\x01", _frame(b"abc")[:-1]],
)
def test_invalid_or_truncated_request_never_reaches_broker(input_bytes: bytes) -> None:
    channel = _Channel(b"reply")
    output = BytesIO()

    with pytest.raises(BrokerRelayError):
        relay_one(BytesIO(input_bytes), output, channel=channel)

    assert channel.requests == []
    assert output.getvalue() == b""


def test_broker_disconnect_never_emits_a_success_frame() -> None:
    channel = _BrokenChannel(b"reply")
    output = BytesIO()

    with pytest.raises(BrokerRelayError):
        relay_one(BytesIO(_frame(b"request")), output, channel=channel)

    assert channel.requests == [b"request"]
    assert output.getvalue() == b""


def test_missing_fixed_broker_endpoint_refuses_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unavailable() -> None:
        raise LocalBrokerChannelError("wheel group unavailable")

    monkeypatch.setattr(privilege_broker_relay, "LocalBrokerChannel", unavailable)

    assert privilege_broker_relay.main([]) == 69
    assert "wheel group unavailable" in capsys.readouterr().err
