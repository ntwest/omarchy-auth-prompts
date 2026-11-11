"""Deliver one verified privilege-popup reply to its live root listener.

The QML panel invokes this fixed helper with the reply listener identity from
the fixed popup verifier's normalized output.  The helper treats all command
line text and standard input as hostile until it has checked the bounded
frame, connected to the abstract Unix socket, and authenticated the root peer
with kernel credentials and its Linux process-start identity.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import BinaryIO


_ROOT_UID = 0
_REQUEST_ID_BYTES = 32
_REQUEST_KEY_BYTES = 32
_FRAME_HEADER_BYTES = 1 + _REQUEST_ID_BYTES + _REQUEST_KEY_BYTES
_MAX_PIN_BYTES = 1_024
_MAX_FRAME_BYTES = _FRAME_HEADER_BYTES + _MAX_PIN_BYTES
_MAX_SOCKET_TEXT_BYTES = 107
_MAX_PID = 0x7FFF_FFFF
_MAX_U64 = 0xFFFF_FFFF_FFFF_FFFF
_ACKNOWLEDGEMENT = b"PRA1"
_ACK_READ_BYTES = len(_ACKNOWLEDGEMENT) + 1
_ACK_TIMEOUT_SECONDS = 5.0
_HEX = frozenset(b"0123456789abcdef")
_CREDENTIAL_SIZE = struct.calcsize("3i")

type ReplyFrame = bytes | bytearray


class PopupReplyError(ValueError):
    """The fixed popup-reply helper cannot safely deliver one reply."""


@dataclass(frozen=True, slots=True)
class RootReplyEndpoint:
    """One root listener identity emitted by the fixed popup verifier."""

    address: str
    pid: int
    start_identity: int


class ReplySocket(Protocol):
    """The bounded Unix socket operations used by one reply delivery."""

    def settimeout(self, value: float | None, /) -> None:
        """Set the finite connection deadline."""
        ...

    def connect(self, address: str, /) -> None:
        """Connect to one abstract Unix reply listener."""
        ...

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        """Return the kernel-authenticated peer credentials."""
        ...

    def send(self, data: ReplyFrame, /) -> int:
        """Write one complete sequenced-packet reply."""
        ...

    def recv(self, buffer_size: int, /) -> bytes:
        """Read one sequenced-packet acknowledgement from the root listener."""
        ...

    def close(self) -> None:
        """Close the caller-owned socket descriptor."""
        ...


class ReplySocketFactory(Protocol):
    """Create one unconnected Unix sequenced-packet socket."""

    def __call__(self) -> ReplySocket:
        """Return the one socket used for one reply."""
        ...


def _socket_factory() -> ReplySocket:
    return socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)


def _decimal(value: str, *, maximum: int, label: str) -> int:
    if not value.isascii() or not value.isdecimal() or len(value) > 20:
        raise PopupReplyError(f"popup reply {label} is invalid")
    number = int(value)
    if not 0 < number <= maximum:
        raise PopupReplyError(f"popup reply {label} is invalid")
    return number


def parse_endpoint(arguments: Sequence[str]) -> RootReplyEndpoint:
    """Parse the three fixed QML arguments without accepting path alternatives."""
    if len(arguments) != 3:
        raise PopupReplyError("popup reply arguments are invalid")
    address, pid_text, start_text = arguments
    try:
        encoded = address.encode("ascii")
    except UnicodeEncodeError as error:
        raise PopupReplyError("popup reply address is invalid") from error
    prefix = "@omarchy-privilege-"
    if (
        not address.startswith(prefix)
        or len(encoded) > _MAX_SOCKET_TEXT_BYTES
        or len(address) == len(prefix)
        or any(
            character
            not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
            for character in address[len(prefix) :]
        )
    ):
        raise PopupReplyError("popup reply address is invalid")
    return RootReplyEndpoint(
        address=address,
        pid=_decimal(pid_text, maximum=_MAX_PID, label="server PID"),
        start_identity=_decimal(
            start_text, maximum=_MAX_U64, label="server start identity"
        ),
    )


def validate_frame(value: object) -> ReplyFrame:
    """Return one bounded A or C reply frame after exact protocol validation."""
    if (
        not isinstance(value, bytes | bytearray)
        or not _FRAME_HEADER_BYTES <= len(value) <= _MAX_FRAME_BYTES
    ):
        raise PopupReplyError("popup reply frame length is invalid")
    kind = value[0]
    identifiers = value[1:_FRAME_HEADER_BYTES]
    if kind not in (ord("A"), ord("C")) or any(
        byte not in _HEX for byte in identifiers
    ):
        raise PopupReplyError("popup reply frame is invalid")
    if kind == ord("C"):
        if len(value) != _FRAME_HEADER_BYTES:
            raise PopupReplyError("popup cancellation frame is invalid")
        return value
    pin = value[_FRAME_HEADER_BYTES:]
    if not pin or any(byte in (0, 10, 13) for byte in pin):
        raise PopupReplyError("popup reply PIN is invalid")
    try:
        pin.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PopupReplyError("popup reply PIN is invalid") from error
    return value


def process_start_identity(pid: int) -> int | None:
    """Read one live Linux start identity without following a procfs link."""
    if not 0 < pid <= _MAX_PID:
        return None
    try:
        descriptor = os.open(
            f"/proc/{pid}/stat", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except OSError:
        return None
    try:
        contents = os.read(descriptor, 4_096)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    try:
        _prefix, tail = contents.decode("ascii").rsplit(")", maxsplit=1)
    except UnicodeDecodeError:
        return None
    fields = tail.split()
    if len(fields) < 20 or fields[0] == "Z" or not fields[19].isdigit():
        return None
    value = int(fields[19])
    return value if 0 < value <= _MAX_U64 else None


def _expected_root_peer(
    peer_credentials: tuple[int, int, int],
    *,
    expected_pid: int,
    expected_start: int,
    peer_start: int | None,
) -> bool:
    """Accept only the exact root listener identified by the signed admission."""
    peer_pid, peer_uid, _peer_gid = peer_credentials
    return (
        peer_uid == _ROOT_UID
        and peer_pid == expected_pid
        and peer_start == expected_start
    )


def _peer_credentials(connection: ReplySocket) -> tuple[int, int, int]:
    try:
        raw = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIAL_SIZE
        )
    except OSError as error:
        raise PopupReplyError(
            "popup reply root peer credentials are unavailable"
        ) from error
    if len(raw) != _CREDENTIAL_SIZE:
        raise PopupReplyError("popup reply root peer credentials are invalid")
    try:
        return struct.unpack("3i", raw)
    except struct.error as error:
        raise PopupReplyError(
            "popup reply root peer credentials are invalid"
        ) from error


def deliver_reply(
    frame: ReplyFrame,
    *,
    endpoint: RootReplyEndpoint,
    socket_factory: ReplySocketFactory = _socket_factory,
    process_start: Callable[[int], int | None] = process_start_identity,
) -> None:
    """Connect, authenticate the root endpoint, send, and require delivery ACK."""
    checked = validate_frame(frame)
    connection = socket_factory()
    try:
        connection.settimeout(0.5)
        connection.connect("\0" + endpoint.address[1:])
        credentials = _peer_credentials(connection)
        if not _expected_root_peer(
            credentials,
            expected_pid=endpoint.pid,
            expected_start=endpoint.start_identity,
            peer_start=process_start(credentials[0]),
        ):
            raise PopupReplyError(
                "popup reply root peer identity differs from admission"
            )
        if connection.send(checked) != len(checked):
            raise PopupReplyError("popup reply write was incomplete")
        connection.settimeout(_ACK_TIMEOUT_SECONDS)
        if connection.recv(_ACK_READ_BYTES) != _ACKNOWLEDGEMENT:
            raise PopupReplyError("popup reply acknowledgement is invalid")
        if not _expected_root_peer(
            credentials,
            expected_pid=endpoint.pid,
            expected_start=endpoint.start_identity,
            peer_start=process_start(credentials[0]),
        ):
            raise PopupReplyError(
                "popup reply root peer identity differs from admission"
            )
    except OSError as error:
        raise PopupReplyError("popup reply root listener is unavailable") from error
    finally:
        connection.close()


def run_once(
    stream: BinaryIO,
    *,
    arguments: Sequence[str],
    socket_factory: ReplySocketFactory = _socket_factory,
    process_start: Callable[[int], int | None] = process_start_identity,
) -> int:
    """Read and deliver one reply, returning nonzero with no response on refusal."""
    raw = bytearray()
    try:
        endpoint = parse_endpoint(arguments)
        raw = bytearray(stream.read(_MAX_FRAME_BYTES + 1))
        if len(raw) > _MAX_FRAME_BYTES:
            return 1
        deliver_reply(
            validate_frame(raw),
            endpoint=endpoint,
            socket_factory=socket_factory,
            process_start=process_start,
        )
    except OSError, PopupReplyError, ValueError:
        return 1
    finally:
        raw[:] = b"\0" * len(raw)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the fixed QML-to-root popup reply boundary once."""
    return run_once(sys.stdin.buffer, arguments=sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    raise SystemExit(main())
