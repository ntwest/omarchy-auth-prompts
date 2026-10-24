"""Bounded packet exchange over an already authenticated private broker channel.

The channel adapter must establish the pinned SSH peer and broker identity before
constructing this transport. This module never opens SSH or an authentication agent.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Literal, Protocol, final

MAX_PACKET_BYTES = 65_536
_REQUEST_MAGIC = b"PRPC\x01"
_RESPONSE_MAGIC = b"PRPS\x01"
_STATUS_OPERATION = b"\x08"


class TransportError(ValueError):
    """A private broker packet or authenticated channel is unusable."""


class BrokerPinMismatch(TransportError):
    """The channel did not authenticate the enrolled broker key."""


class MalformedBrokerFrame(TransportError):
    """The reply is not one complete, bounded packet."""


class ForwardedAgentForbidden(TransportError):
    """A general SSH authentication agent reached the privilege channel."""


class ColdAuthenticationRequired(TransportError):
    """SSH authentication must complete separately before privilege approval."""


class BrokerIdentity(Protocol):
    fingerprint: str


class _AuthenticatedChannel(Protocol):
    peer: BrokerIdentity
    forwarded_agent: bool
    cold_authentication_required: bool


class PacketChannel(_AuthenticatedChannel, Protocol):
    def send(self, packet: bytes) -> None:
        """Send one complete packet."""
        ...

    def receive(self) -> bytes:
        """Receive one complete packet."""
        ...


class StreamChannel(_AuthenticatedChannel, Protocol):
    def send(self, data: bytes) -> None:
        """Write all supplied bytes to the stream."""
        ...

    def receive(self, maximum_bytes: int) -> bytes:
        """Receive at most ``maximum_bytes`` stream bytes, or an empty EOF marker."""
        ...


class BrokerTransport(Protocol):
    def exchange(self, message: bytes) -> bytes:
        """Exchange one bounded broker message without retrying."""
        ...


def _validate_identity(channel: _AuthenticatedChannel, pinned_fingerprint: str) -> None:
    if channel.forwarded_agent:
        raise ForwardedAgentForbidden("a general SSH agent is present")
    if not pinned_fingerprint or channel.peer.fingerprint != pinned_fingerprint:
        raise BrokerPinMismatch("broker identity differs from the enrolled pin")


def _validate_channel(channel: _AuthenticatedChannel, pinned_fingerprint: str) -> None:
    _validate_identity(channel, pinned_fingerprint)
    if channel.cold_authentication_required:
        raise ColdAuthenticationRequired("open the SSH connection separately")


def _validate_message(message: bytes) -> None:
    if not message or len(message) > MAX_PACKET_BYTES:
        raise MalformedBrokerFrame("outbound broker message has invalid length")


@final
class PrivateBrokerTransport:
    """Exchange raw bounded SOCK_SEQPACKET messages with the local native broker."""

    def __init__(self, *, channel: PacketChannel, pinned_broker: BrokerIdentity) -> None:
        self._channel = channel
        self._pinned_fingerprint = pinned_broker.fingerprint
        _validate_identity(channel, self._pinned_fingerprint)

    def exchange(self, message: bytes) -> bytes:
        """Exchange one raw packet without starting SSH authentication or retrying."""
        _validate_channel(self._channel, self._pinned_fingerprint)
        _validate_message(message)
        self._channel.send(message)
        reply = self._channel.receive()
        if not reply or len(reply) > MAX_PACKET_BYTES:
            raise MalformedBrokerFrame("broker packet reply has invalid length")
        return reply


def _read_exact(channel: StreamChannel, byte_count: int) -> bytes:
    received = bytearray()
    while len(received) < byte_count:
        chunk = channel.receive(byte_count - len(received))
        if not chunk:
            raise MalformedBrokerFrame("broker stream ended before its frame completed")
        if len(chunk) > byte_count - len(received):
            raise MalformedBrokerFrame("broker stream exceeded its requested read size")
        received.extend(chunk)
    return bytes(received)


@final
class PrivateBrokerStreamTransport:
    """Length-frame an authenticated future SSH byte stream around broker packets."""

    def __init__(self, *, channel: StreamChannel, pinned_broker: BrokerIdentity) -> None:
        self._channel = channel
        self._pinned_fingerprint = pinned_broker.fingerprint
        _validate_identity(channel, self._pinned_fingerprint)

    def exchange(self, message: bytes) -> bytes:
        """Exchange one bounded stream frame without retrying a lost request."""
        _validate_channel(self._channel, self._pinned_fingerprint)
        _validate_message(message)
        self._channel.send(struct.pack(">I", len(message)) + message)
        response_size = struct.unpack(">I", _read_exact(self._channel, 4))[0]
        if not 0 < response_size <= MAX_PACKET_BYTES:
            raise MalformedBrokerFrame("broker stream response length is invalid")
        return _read_exact(self._channel, response_size)


@dataclass(frozen=True, slots=True)
class Request:
    """A typed client request; only status has a finalized wire mapping here."""

    operation: Literal["status"]
    request_id: bytes


@dataclass(frozen=True, slots=True)
class Response:
    operation: Literal["status"]
    request_id: bytes
    payload: bytes


@dataclass(frozen=True, slots=True)
class StatusOutcome:
    """An observed durable result; unknown never permits a new execution attempt."""

    kind: Literal["unknown", "not-started", "committed", "exited", "signaled"]
    code: int | None = None


def decode_status_outcome(payload: bytes) -> StatusOutcome:
    """Decode the target's exact, one-byte-tag status result."""
    if len(payload) == 1:
        states: dict[int, Literal["unknown", "not-started", "committed"]] = {
            0: "unknown", 1: "not-started", 2: "committed",
        }
        kind = states.get(payload[0])
        if kind is not None:
            return StatusOutcome(kind=kind)
    if len(payload) == 5 and payload[0] in (3, 4):
        code = struct.unpack(">i", payload[1:])[0]
        if (payload[0] == 3 and not 0 <= code <= 255) or (
            payload[0] == 4 and not 1 <= code <= 64
        ):
            raise MalformedBrokerFrame("status response terminal code is invalid")
        return StatusOutcome(
            kind="exited" if payload[0] == 3 else "signaled",
            code=code,
        )
    raise MalformedBrokerFrame("status response outcome is not canonical")


@final
class BrokerClient:
    """Dispatch one typed request through the authenticated packet transport."""

    def __init__(self, *, transport: BrokerTransport) -> None:
        self._transport = transport

    def request(self, message: Request) -> Response:
        if message.operation != "status" or len(message.request_id) != 16:
            raise MalformedBrokerFrame("unsupported or malformed broker request")
        frame = self._transport.exchange(_REQUEST_MAGIC + _STATUS_OPERATION + message.request_id)
        if len(frame) < 26 or frame[:5] != _RESPONSE_MAGIC or frame[5:6] != _STATUS_OPERATION:
            raise MalformedBrokerFrame("wrong broker response operation")
        if frame[6:22] != message.request_id:
            raise MalformedBrokerFrame("broker response names a different request")
        payload_size = struct.unpack(">I", frame[22:26])[0]
        if payload_size == 0 or len(frame) != 26 + payload_size:
            raise MalformedBrokerFrame("broker response payload length is invalid")
        return Response(operation="status", request_id=message.request_id, payload=frame[26:])
