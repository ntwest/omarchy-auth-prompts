"""Bounded packet exchange over an already authenticated private broker channel.

The channel adapter must establish the pinned SSH peer and broker identity before
constructing this transport. This module never opens SSH or an authentication agent.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol, final

from privilege_ssh import HostEnrollment, PrivilegeSshLease, master_argv, passenger_argv

if TYPE_CHECKING:
    from privilege_enrollment import SelectedRoute
    from privilege_protocol import PublicKey

MAX_PACKET_BYTES = 65_536
_REQUEST_MAGIC = b"PRPC\x01"
_RESPONSE_MAGIC = b"PRPS\x01"
_STATUS_OPERATION = b"\x08"
_REMOTE_RELAY_EXECUTABLE = "/usr/libexec/omarchy-privilege/privilege-broker-relay"
_REMOTE_SCOPED_RELAY_LAUNCHER = (
    "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch"
)
_MAX_SCOPED_RELAY_LIFETIME_SECONDS = 600


def connection_record_key(plan: PrivateRoutePlan) -> str:
    """Return the stable locator key; the referenced cache grants no authority."""
    payload = {
        "route_id": plan.route_id.hex(),
        "target": plan.target_machine,
        "fingerprint": plan.selected_key_fingerprint,
        "host": {
            "id": plan.host.host_id,
            "address": plan.host.address,
            "port": plan.host.port,
            "public_key": plan.host.public_key,
            "identity": str(plan.host.identity_file),
            "identity_public_key": plan.host.identity_public_key,
            "identity_fingerprint": plan.host.identity_fingerprint,
        },
        "broker": plan.target_broker_pin.value.hex(),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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


class PrivateRouteMismatch(TransportError):
    """A selected route cannot safely build the dedicated SSH broker command."""


class BrokerIdentity(Protocol):
    """The target broker signing identity observed by the private relay."""

    @property
    def public_key(self) -> PublicKey:
        """Return the exact target broker signing key observed for this channel."""
        ...


class _AuthenticatedChannel(Protocol):
    @property
    def peer(self) -> BrokerIdentity:
        """Return the broker identity authenticated for this current channel."""
        ...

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


@dataclass(frozen=True, slots=True)
class PrivateRoutePlan:
    """One exact enrolled target, broker role pin, and non-forwarding relay command.

    The plan is inert.  Opening its finite master remains a separately announced
    operation through :mod:`privilege_ssh`, and callers must first prove that
    the root broker service is installed and available.
    """

    route_id: bytes
    target_machine: str
    selected_key_fingerprint: str
    host: HostEnrollment
    target_broker_pin: PublicKey

    @classmethod
    def from_selected_route(cls, selected: SelectedRoute) -> PrivateRoutePlan:
        """Derive every SSH and broker identity from root-owned enrollment only."""
        host = selected.host
        if (
            len(selected.route_id) != 16
            or not any(selected.route_id)
            or selected.target.machine_id != host.host_id
            or selected.key.fingerprint != host.identity_fingerprint
            or selected.key.public_key != host.identity_public_key
            or len(selected.target.broker_public_key.value) != 51
        ):
            raise PrivateRouteMismatch(
                "selected privilege route has inconsistent enrollment"
            )
        return cls(
            route_id=selected.route_id,
            target_machine=selected.target.machine_id,
            selected_key_fingerprint=selected.key.fingerprint,
            host=host,
            target_broker_pin=selected.target.broker_public_key,
        )

    def matches_target_broker(self, value: PublicKey) -> bool:
        """Return true only for the role pin enrolled for this exact target."""
        return value.value == self.target_broker_pin.value

    def packet_transport(self, *, channel: PacketChannel) -> PrivateBrokerTransport:
        """Bind a packet broker channel to this route's exact target role pin."""
        return PrivateBrokerTransport(
            channel=channel, pinned_broker=self.target_broker_pin
        )

    def stream_transport(
        self, *, channel: StreamChannel
    ) -> PrivateBrokerStreamTransport:
        """Bind a future SSH stream to this route's exact target role pin."""
        return PrivateBrokerStreamTransport(
            channel=channel, pinned_broker=self.target_broker_pin
        )

    def master_command(self, lease: PrivilegeSshLease, *, ssh: str) -> tuple[str, ...]:
        """Build the separately announced no-agent control-master command."""
        self._require_lease(lease)
        return master_argv(lease=lease, ssh=ssh)

    def relay_command(self, lease: PrivilegeSshLease, *, ssh: str) -> tuple[str, ...]:
        """Build one no-auth passenger command for the fixed remote relay only."""
        self._require_lease(lease)
        return passenger_argv(lease, ssh, (_REMOTE_RELAY_EXECUTABLE,))

    def scoped_relay_command(
        self, lease: PrivilegeSshLease, *, ssh: str, lifetime_seconds: int
    ) -> tuple[str, ...]:
        """Build the persistent checked-scoped-relay command for target exchange only."""
        self._require_lease(lease)
        if not 0 < lifetime_seconds <= _MAX_SCOPED_RELAY_LIFETIME_SECONDS:
            raise PrivateRouteMismatch("scoped relay lifetime exceeds root policy")
        return passenger_argv(
            lease,
            ssh,
            (
                _REMOTE_SCOPED_RELAY_LAUNCHER,
                self.route_id.hex(),
                str(lifetime_seconds),
            ),
        )

    def _require_lease(self, lease: PrivilegeSshLease) -> None:
        if lease.host != self.host:
            raise PrivateRouteMismatch(
                "private SSH lease does not match its enrolled target"
            )


def _validate_identity(
    channel: _AuthenticatedChannel, pinned_broker: PublicKey
) -> None:
    if channel.forwarded_agent:
        raise ForwardedAgentForbidden("a general SSH agent is present")
    if channel.peer.public_key.value != pinned_broker.value:
        raise BrokerPinMismatch("broker identity differs from the enrolled pin")


def _validate_channel(channel: _AuthenticatedChannel, pinned_broker: PublicKey) -> None:
    _validate_identity(channel, pinned_broker)
    if channel.cold_authentication_required:
        raise ColdAuthenticationRequired("open the SSH connection separately")


def _validate_message(message: bytes) -> None:
    if not message or len(message) > MAX_PACKET_BYTES:
        raise MalformedBrokerFrame("outbound broker message has invalid length")


@final
class PrivateBrokerTransport:
    """Exchange raw bounded SOCK_SEQPACKET messages with the local native broker."""

    def __init__(self, *, channel: PacketChannel, pinned_broker: PublicKey) -> None:
        self._channel = channel
        self._pinned_broker = pinned_broker
        _validate_identity(channel, self._pinned_broker)

    def exchange(self, message: bytes) -> bytes:
        """Exchange one raw packet without starting SSH authentication or retrying."""
        _validate_channel(self._channel, self._pinned_broker)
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

    def __init__(self, *, channel: StreamChannel, pinned_broker: PublicKey) -> None:
        self._channel = channel
        self._pinned_broker = pinned_broker
        _validate_identity(channel, self._pinned_broker)

    def exchange(self, message: bytes) -> bytes:
        """Exchange one bounded stream frame without retrying a lost request."""
        _validate_channel(self._channel, self._pinned_broker)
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
            0: "unknown",
            1: "not-started",
            2: "committed",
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
        frame = self._transport.exchange(
            _REQUEST_MAGIC + _STATUS_OPERATION + message.request_id
        )
        if (
            len(frame) < 26
            or frame[:5] != _RESPONSE_MAGIC
            or frame[5:6] != _STATUS_OPERATION
        ):
            raise MalformedBrokerFrame("wrong broker response operation")
        if frame[6:22] != message.request_id:
            raise MalformedBrokerFrame("broker response names a different request")
        payload_size = struct.unpack(">I", frame[22:26])[0]
        if payload_size == 0 or len(frame) != 26 + payload_size:
            raise MalformedBrokerFrame("broker response payload length is invalid")
        return Response(
            operation="status", request_id=message.request_id, payload=frame[26:]
        )
