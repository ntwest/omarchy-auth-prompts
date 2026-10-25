"""Carry one bounded SSH request to the fixed local root-broker socket.

This remote helper has no SSH, key, or credential selection.  The SSH host key
authenticates the remote machine; the local channel verifies the root-owned
broker socket.  The caller validates the broker's operation-specific reply.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Protocol

from privilege_local_channel import (
    MAX_PACKET_BYTES,
    LocalBrokerChannel,
    LocalBrokerChannelError,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


class BrokerRelayError(ValueError):
    """One remote broker exchange ended without a complete response."""


class BinaryReader(Protocol):
    """Read bounded bytes from the SSH input stream."""

    def read(self, size: int, /) -> bytes:
        """Return at most size bytes, with empty bytes for EOF."""
        ...


class BinaryWriter(Protocol):
    """Write a response frame to the SSH output stream."""

    def write(self, data: bytes, /) -> int:
        """Return the number of bytes written."""
        ...

    def flush(self) -> None:
        """Make the complete frame visible to the remote caller."""
        ...


class BrokerChannel(Protocol):
    """Exchange one packet with the locally verified root broker."""

    def exchange(self, message: bytes, /) -> bytes:
        """Return one complete broker packet, without retrying."""
        ...


def _read_exact(reader: BinaryReader, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        try:
            chunk = reader.read(size - len(result))
        except OSError as error:
            raise BrokerRelayError("SSH input failed during a broker frame") from error
        if not chunk or len(chunk) > size - len(result):
            raise BrokerRelayError("SSH input ended inside a broker frame")
        result.extend(chunk)
    return bytes(result)


def _write_exact(writer: BinaryWriter, contents: bytes) -> None:
    offset = 0
    while offset < len(contents):
        try:
            count = writer.write(contents[offset:])
        except OSError as error:
            raise BrokerRelayError("SSH output failed during a broker frame") from error
        if not 0 < count <= len(contents) - offset:
            raise BrokerRelayError("SSH output accepted only part of a broker frame")
        offset += count
    try:
        writer.flush()
    except OSError as error:
        raise BrokerRelayError("SSH output could not flush the broker frame") from error


def relay_one(
    reader: BinaryReader, writer: BinaryWriter, *, channel: BrokerChannel
) -> None:
    """Forward exactly one complete request and response, then return."""
    size = int.from_bytes(_read_exact(reader, 4), "big")
    if not 0 < size <= MAX_PACKET_BYTES:
        raise BrokerRelayError("broker request length is invalid")
    request = _read_exact(reader, size)
    try:
        response = channel.exchange(request)
    except (OSError, ValueError) as error:
        raise BrokerRelayError("local broker exchange failed") from error
    if not 0 < len(response) <= MAX_PACKET_BYTES:
        raise BrokerRelayError("broker response length is invalid")
    _write_exact(writer, len(response).to_bytes(4, "big") + response)


def main(argv: Sequence[str] | None = None) -> int:
    """Use only the fixed production broker endpoint and standard streams."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    if arguments:
        return 64
    try:
        relay_one(sys.stdin.buffer, sys.stdout.buffer, channel=LocalBrokerChannel())
    except (BrokerRelayError, LocalBrokerChannelError) as error:
        print(f"privilege-broker-relay: {error}", file=sys.stderr)
        return 69
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
