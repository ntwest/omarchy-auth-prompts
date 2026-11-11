"""One bounded SSH stream request through the checked local privilege broker."""

from __future__ import annotations

import sys
from typing import Protocol

from privilege_local_channel import LocalBrokerChannel, LocalBrokerChannelError

MAX_PACKET_BYTES = 65_536
_LENGTH_BYTES = 4


class PrivilegeStreamRelayError(ValueError):
    """The relay received or produced a malformed one-shot stream frame."""


class BinaryReader(Protocol):
    """Read bytes from the SSH command's standard input."""

    def read(self, size: int, /) -> bytes:
        """Read at most ``size`` bytes, or an empty value at end of stream."""
        ...


class BinaryWriter(Protocol):
    """Write bytes to the SSH command's standard output."""

    def write(self, data: bytes, /) -> int:
        """Write up to ``len(data)`` bytes and report how many were accepted."""
        ...

    def flush(self) -> None:
        """Make the complete reply available to the remote caller."""
        ...


class BrokerExchange(Protocol):
    """Exchange exactly one already-validated local broker packet."""

    def exchange(self, request: bytes, /) -> bytes:
        """Return one broker packet without reconnecting or retrying."""
        ...


def _read_exact(stream: BinaryReader, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = stream.read(size - len(result))
        if not chunk:
            raise PrivilegeStreamRelayError("stream ended before its frame completed")
        if len(chunk) > size - len(result):
            raise PrivilegeStreamRelayError("stream exceeded its requested frame length")
        result.extend(chunk)
    return bytes(result)


def _read_frame(stream: BinaryReader) -> bytes:
    header = _read_exact(stream, _LENGTH_BYTES)
    size = int.from_bytes(header, "big")
    if not 0 < size <= MAX_PACKET_BYTES:
        raise PrivilegeStreamRelayError("stream frame length is invalid")
    return _read_exact(stream, size)


def _require_end_of_input(stream: BinaryReader) -> None:
    trailing = stream.read(1)
    if trailing:
        raise PrivilegeStreamRelayError("stream has trailing input after its request")


def _write_all(stream: BinaryWriter, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if not 0 < written <= len(data) - offset:
            raise PrivilegeStreamRelayError("stream could not write the complete reply")
        offset += written


def _write_frame(stream: BinaryWriter, packet: bytes) -> None:
    if not 0 < len(packet) <= MAX_PACKET_BYTES:
        raise PrivilegeStreamRelayError("broker reply length is invalid")
    _write_all(stream, len(packet).to_bytes(_LENGTH_BYTES, "big") + packet)
    stream.flush()


def relay_once(reader: BinaryReader, writer: BinaryWriter, channel: BrokerExchange) -> None:
    """Relay one exact frame after the remote side closes its input stream."""
    request = _read_frame(reader)
    _require_end_of_input(reader)
    reply = channel.exchange(request)
    _write_frame(writer, reply)


def main(
    *,
    reader: BinaryReader | None = None,
    writer: BinaryWriter | None = None,
    channel: BrokerExchange | None = None,
) -> int:
    """Run one broker relay for a pinned SSH command without printing packet contents."""
    active_reader: BinaryReader = sys.stdin.buffer if reader is None else reader
    active_writer: BinaryWriter = sys.stdout.buffer if writer is None else writer
    try:
        active_channel: BrokerExchange = LocalBrokerChannel() if channel is None else channel
        relay_once(active_reader, active_writer, active_channel)
    except (LocalBrokerChannelError, OSError, PrivilegeStreamRelayError):
        print("privilege-broker-relay: request refused", file=sys.stderr)
        return 1
    return 0
