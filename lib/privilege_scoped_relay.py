"""Persistent target-exchange relay for the root-owned scoped child.

The native scope launcher gives this process only SSH standard input and output.
It keeps one checked local broker connection for that stream's lifetime, carrying
only bounded PTX requests.  It neither opens SSH nor retries any request.
"""

from __future__ import annotations

import socket
import struct
import sys
from typing import Protocol, final

from privilege_local_channel import (
    MAX_PACKET_BYTES,
    BrokerSocketEndpoint,
    LocalBrokerChannelError,
    open_verified_broker_socket,
)

_LENGTH_BYTES = 4
_REQUEST_MAGIC = b"PTXQ\x01"
_RESPONSE_MAGIC = b"PTXA\x01"
_MINIMUM_REQUEST_BYTES = len(_REQUEST_MAGIC) + 1
_MINIMUM_RESPONSE_BYTES = len(_RESPONSE_MAGIC) + 2
_OPERATIONS = frozenset(range(1, 7))


class PrivilegeScopedRelayError(ValueError):
    """The persistent scoped relay saw an invalid stream or broker packet."""


class BinaryReader(Protocol):
    """Read at most one requested number of bytes from the SSH input stream."""

    def read(self, size: int, /) -> bytes:
        """Return bytes, or an empty value at end of the stream."""
        ...


class BinaryWriter(Protocol):
    """Write framed target-exchange replies to the SSH output stream."""

    def write(self, data: bytes, /) -> int:
        """Write part or all of ``data`` and return the count."""
        ...

    def flush(self) -> None:
        """Make a complete response frame visible to the remote caller."""
        ...


class BrokerSocket(Protocol):
    """The one verified local SOCK_SEQPACKET connection held by this child."""

    def send(self, data: bytes, /) -> int:
        """Send exactly one target-exchange packet."""
        ...

    def recvmsg(
        self, buffer_size: int, ancillary_buffer_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        """Receive exactly one broker response packet and kernel control data."""
        ...

    def close(self) -> None:
        """Close the persistent local broker connection."""
        ...


class BrokerConnector(Protocol):
    """Open the one local broker connection used for an entire SSH stream."""

    def __call__(self) -> BrokerSocket:
        """Return the already authenticated local broker socket."""
        ...


def _production_connector() -> BrokerSocket:
    return open_verified_broker_socket(BrokerSocketEndpoint.production())


def _read_exact(
    reader: BinaryReader, size: int, *, allow_clean_eof: bool = False
) -> bytes | None:
    received = bytearray()
    while len(received) < size:
        chunk = reader.read(size - len(received))
        if not chunk:
            if not received and allow_clean_eof:
                return None
            raise PrivilegeScopedRelayError("scoped relay stream ended inside a frame")
        if len(chunk) > size - len(received):
            raise PrivilegeScopedRelayError(
                "scoped relay stream exceeded a requested read"
            )
        received.extend(chunk)
    return bytes(received)


def _read_frame(reader: BinaryReader) -> bytes | None:
    header = _read_exact(reader, _LENGTH_BYTES, allow_clean_eof=True)
    if header is None:
        return None
    size = int.from_bytes(header, "big")
    if not 0 < size <= MAX_PACKET_BYTES:
        raise PrivilegeScopedRelayError("scoped relay frame length is invalid")
    payload = _read_exact(reader, size)
    if payload is None:
        raise PrivilegeScopedRelayError("scoped relay frame is missing its payload")
    return payload


def _request_operation(packet: bytes) -> int:
    if (
        len(packet) < _MINIMUM_REQUEST_BYTES
        or packet[: len(_REQUEST_MAGIC)] != _REQUEST_MAGIC
        or packet[len(_REQUEST_MAGIC)] not in _OPERATIONS
    ):
        raise PrivilegeScopedRelayError("scoped relay request is not a target exchange")
    return packet[len(_REQUEST_MAGIC)]


def _close_control_descriptors(control: list[tuple[int, int, bytes]]) -> None:
    for level, control_type, contents in control:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        count = len(contents) - (len(contents) % struct.calcsize("i"))
        for (descriptor,) in struct.iter_unpack("i", contents[:count]):
            try:
                socket.close(descriptor)
            except OSError as error:
                raise PrivilegeScopedRelayError(
                    "scoped relay could not close broker control data"
                ) from error


def _broker_exchange(channel: BrokerSocket, request: bytes, operation: int) -> bytes:
    if channel.send(request) != len(request):
        raise PrivilegeScopedRelayError(
            "broker accepted only part of a scoped relay request"
        )
    response, control, flags, _address = channel.recvmsg(
        MAX_PACKET_BYTES, socket.CMSG_SPACE(struct.calcsize("i"))
    )
    _close_control_descriptors(control)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise PrivilegeScopedRelayError("broker response was truncated")
    if control:
        raise PrivilegeScopedRelayError(
            "broker response carried unexpected control data"
        )
    if (
        len(response) < _MINIMUM_RESPONSE_BYTES
        or len(response) > MAX_PACKET_BYTES
        or response[: len(_RESPONSE_MAGIC)] != _RESPONSE_MAGIC
        or response[len(_RESPONSE_MAGIC)] != operation
    ):
        raise PrivilegeScopedRelayError(
            "broker response does not match its target exchange"
        )
    return response


def _write_all(writer: BinaryWriter, contents: bytes) -> None:
    offset = 0
    while offset < len(contents):
        written = writer.write(contents[offset:])
        if not 0 < written <= len(contents) - offset:
            raise PrivilegeScopedRelayError(
                "scoped relay could not write a complete response"
            )
        offset += written


def _write_frame(writer: BinaryWriter, packet: bytes) -> None:
    _write_all(writer, len(packet).to_bytes(_LENGTH_BYTES, "big") + packet)
    writer.flush()


def relay(
    reader: BinaryReader, writer: BinaryWriter, *, connect: BrokerConnector
) -> None:
    """Relay target-exchange frames until SSH EOF, using exactly one broker socket."""
    request = _read_frame(reader)
    if request is None:
        return
    operation = _request_operation(request)
    channel = connect()
    try:
        while True:
            _write_frame(writer, _broker_exchange(channel, request, operation))
            request = _read_frame(reader)
            if request is None:
                return
            operation = _request_operation(request)
    finally:
        channel.close()


@final
class _StandardInput:
    def read(self, size: int, /) -> bytes:
        return sys.stdin.buffer.read(size)


@final
class _StandardOutput:
    def write(self, data: bytes, /) -> int:
        return sys.stdout.buffer.write(data)

    def flush(self) -> None:
        sys.stdout.buffer.flush()


def main(
    *,
    reader: BinaryReader | None = None,
    writer: BinaryWriter | None = None,
    connect: BrokerConnector | None = None,
) -> int:
    """Run the installed relay without emitting request or response contents."""
    try:
        relay(
            _StandardInput() if reader is None else reader,
            _StandardOutput() if writer is None else writer,
            connect=_production_connector if connect is None else connect,
        )
    except LocalBrokerChannelError, OSError, PrivilegeScopedRelayError:
        print("privilege-scoped-relay: request refused", file=sys.stderr)
        return 1
    return 0
