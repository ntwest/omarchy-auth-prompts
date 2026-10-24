"""Red behavioral contracts for the pinned, private broker transport."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING

import pytest
from privilege_protocol import PublicKey

if TYPE_CHECKING:
    from types import ModuleType


@dataclass(frozen=True)
class _SoftwareIdentity:
    """A deterministic pin fixture, never an SSH agent or hardware key."""

    public_key: PublicKey


def _identity(value: bytes = b"target-broker") -> _SoftwareIdentity:
    return _SoftwareIdentity(public_key=PublicKey(value))


@dataclass
class _PacketChannel:
    """A packet endpoint whose peer and bytes are entirely test-owned."""

    peer: _SoftwareIdentity
    replies: list[bytes]
    forwarded_agent: bool = False
    cold_authentication_required: bool = False
    sent: list[bytes] = field(default_factory=list)

    def send(self, packet: bytes) -> None:
        self.sent.append(packet)

    def receive(self) -> bytes:
        if not self.replies:
            raise AssertionError("transport read more packets than the fake supplied")
        return self.replies.pop(0)


@dataclass
class _StreamChannel:
    """A bounded byte stream that can split a framed reply across reads."""

    peer: _SoftwareIdentity
    chunks: list[bytes]
    forwarded_agent: bool = False
    cold_authentication_required: bool = False
    sent: list[bytes] = field(default_factory=list)

    def send(self, data: bytes) -> None:
        self.sent.append(data)

    def receive(self, maximum_bytes: int) -> bytes:
        if not self.chunks:
            return b""
        return self.chunks.pop(0)


def _transport_module() -> ModuleType:
    """Load transport code only when a test runs; it never opens a real SSH connection."""
    return import_module("privilege_transport")


def _status_reply(request_id: bytes, payload: bytes = b"ok") -> bytes:
    return b"PRPS\x01\x08" + request_id + struct.pack(">I", len(payload)) + payload


@pytest.mark.parametrize(
    ("payload", "kind", "code"),
    [
        (b"\x00", "unknown", None),
        (b"\x01", "not-started", None),
        (b"\x02", "committed", None),
        (b"\x03\x00\x00\x00\x2a", "exited", 42),
        (b"\x04\x00\x00\x00\x09", "signaled", 9),
    ],
)
def test_status_outcome_payload_matches_native_wire(
    payload: bytes,
    kind: str,
    code: int | None,
) -> None:
    module = _transport_module()

    parsed = module.decode_status_outcome(payload)

    assert parsed.kind == kind
    assert parsed.code == code


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x05",
        b"\x00x",
        b"\x03",
        b"\x04\x00\x00\x00\x01x",
        b"\x03\xff\xff\xff\xff",
        b"\x03\x00\x00\x01\x00",
        b"\x04\x00\x00\x00\x00",
        b"\x04\x00\x00\x00\x41",
    ],
)
def test_status_outcome_rejects_noncanonical_payload(payload: bytes) -> None:
    module = _transport_module()

    with pytest.raises(module.MalformedBrokerFrame):
        module.decode_status_outcome(payload)


def test_packet_transport_exchanges_one_raw_seqpacket_after_pin_verification() -> None:
    """The local broker receives exact PRPC/PRPS packets without a stream prefix."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[b"ok"])
    transport = module.PrivateBrokerTransport(
        channel=channel, pinned_broker=pin.public_key
    )

    assert transport.exchange(b"go") == b"ok"
    assert channel.sent == [b"go"]


def test_stream_transport_frames_one_request_and_reads_a_split_response() -> None:
    """A future SSH byte stream gets framing in its own adapter, never packet mode."""
    module = _transport_module()
    pin = _identity()
    channel = _StreamChannel(
        peer=pin,
        chunks=[b"\x00\x00", b"\x00\x02", b"o", b"k"],
    )
    transport = module.PrivateBrokerStreamTransport(
        channel=channel, pinned_broker=pin.public_key
    )

    assert transport.exchange(b"go") == b"ok"
    assert channel.sent == [b"\x00\x00\x00\x02go"]


def test_private_transport_refuses_a_corrupted_target_broker_pin_before_sending() -> (
    None
):
    """A relay cannot choose the target identity by changing a display label."""
    module = _transport_module()
    channel = _PacketChannel(peer=_identity(b"forged-target-broker"), replies=[])

    with pytest.raises(module.BrokerPinMismatch):
        module.PrivateBrokerTransport(
            channel=channel,
            pinned_broker=PublicKey(b"target-broker"),
        )
    assert channel.sent == []


@pytest.mark.parametrize("reply", [b"", b"x" * 65_537])
def test_packet_transport_refuses_empty_or_oversized_packets(reply: bytes) -> None:
    """Every SOCK_SEQPACKET reply must be one nonempty bounded packet."""
    module = _transport_module()
    pin = _identity()
    transport = module.PrivateBrokerTransport(
        channel=_PacketChannel(peer=pin, replies=[reply]),
        pinned_broker=pin.public_key,
    )

    with pytest.raises(module.MalformedBrokerFrame):
        transport.exchange(b"request")


@pytest.mark.parametrize(
    "chunks",
    [
        [b""],
        [b"\x00\x00\x00\x00"],
        [b"\x00\x01\x00\x01"],
        [b"\x00\x00", b"\x00\x03", b"ok"],
        [b"\x00\x00\x00\x01", b"too-long"],
    ],
)
def test_stream_transport_refuses_empty_oversized_or_truncated_frames(
    chunks: list[bytes],
) -> None:
    module = _transport_module()
    pin = _identity()
    transport = module.PrivateBrokerStreamTransport(
        channel=_StreamChannel(peer=pin, chunks=chunks),
        pinned_broker=pin.public_key,
    )

    with pytest.raises(module.MalformedBrokerFrame):
        transport.exchange(b"request")


def test_private_transport_refuses_any_forwarded_general_agent() -> None:
    """The scoped channel cannot inherit or expose an existing SSH authentication agent."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[], forwarded_agent=True)

    with pytest.raises(module.ForwardedAgentForbidden):
        module.PrivateBrokerTransport(channel=channel, pinned_broker=pin.public_key)
    assert channel.sent == []


def test_cold_ssh_authentication_is_refused_separately_from_privilege_approval() -> (
    None
):
    """A missing private channel may ask for cold SSH auth, never spend a privilege PIN."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[], cold_authentication_required=True)
    transport = module.PrivateBrokerTransport(
        channel=channel, pinned_broker=pin.public_key
    )

    with pytest.raises(module.ColdAuthenticationRequired):
        transport.exchange(b"request")
    assert channel.sent == []


def test_broker_client_requests_a_typed_message_through_the_private_transport() -> None:
    """The public client accepts a Request object rather than caller-supplied labels or PIDs."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[_status_reply(b"r" * 16)])
    transport = module.PrivateBrokerTransport(
        channel=channel, pinned_broker=pin.public_key
    )
    client = module.BrokerClient(transport=transport)
    request = module.Request(operation="status", request_id=b"r" * 16)

    response = client.request(request)

    assert isinstance(response, module.Response)
    assert response.operation == "status"
    assert response.request_id == b"r" * 16
    assert response.payload == b"ok"
    assert channel.sent == [b"PRPC\x01\x08" + b"r" * 16]


@pytest.mark.parametrize(
    "reply",
    [
        _status_reply(b"x" * 16),
        _status_reply(b"r" * 16).replace(b"PRPS\x01\x08", b"PRPS\x01\x07", 1),
        _status_reply(b"r" * 16).replace(b"PRPS\x01\x08", b"PRPX\x01\x08", 1),
        _status_reply(b"r" * 16) + b"extra",
    ],
)
def test_broker_client_rejects_unbound_or_noncanonical_status_reply(
    reply: bytes,
) -> None:
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[reply])
    client = module.BrokerClient(
        transport=module.PrivateBrokerTransport(
            channel=channel, pinned_broker=pin.public_key
        ),
    )

    with pytest.raises(module.MalformedBrokerFrame):
        client.request(module.Request(operation="status", request_id=b"r" * 16))
    assert len(channel.sent) == 1


def test_channel_peer_is_rechecked_before_each_request() -> None:
    """A channel replacement after construction cannot reuse the old pin check."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[b"ok"])
    transport = module.PrivateBrokerTransport(
        channel=channel, pinned_broker=pin.public_key
    )
    channel.peer = _identity(b"forged-target-broker")

    with pytest.raises(module.BrokerPinMismatch):
        transport.exchange(b"request")
    assert channel.sent == []


def test_broker_client_rejects_bad_request_id_before_sending() -> None:
    """A malformed status lookup cannot be silently rewritten by the relay."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[])
    client = module.BrokerClient(
        transport=module.PrivateBrokerTransport(
            channel=channel, pinned_broker=pin.public_key
        ),
    )

    with pytest.raises(module.MalformedBrokerFrame):
        client.request(module.Request(operation="status", request_id=b"short"))
    assert channel.sent == []


def test_transport_does_not_retry_after_a_missing_reply() -> None:
    """A lost response cannot cause the root invocation to be submitted twice."""
    module = _transport_module()
    pin = _identity()
    channel = _PacketChannel(peer=pin, replies=[])
    transport = module.PrivateBrokerTransport(
        channel=channel, pinned_broker=pin.public_key
    )

    with pytest.raises(AssertionError, match="more packets"):
        transport.exchange(b"request")
    assert channel.sent == [b"request"]
