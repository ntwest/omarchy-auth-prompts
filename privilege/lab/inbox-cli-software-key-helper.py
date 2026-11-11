#!/usr/bin/python3 -I
"""Guest-only adapter from OpenSSH's internal provider to the proof provider."""

from __future__ import annotations

import os
import signal
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import FrameType
    from typing import BinaryIO


_FRAME_LIMIT = 64 * 1024
_TIMEOUT_SECONDS = 10
_HELPER_VERSION = 5
_SIGN_REQUEST = 1
_INTERNAL_PROVIDER = b"internal"
_PROOF_PROVIDER = (
    b"/usr/local/libexec/omarchy-privilege-lab-inbox-crypto/"
    b"regress/misc/sk-dummy/sk-dummy.so"
)
_PROOF_HELPER = "/usr/local/libexec/omarchy-privilege-lab-inbox-crypto/ssh-sk-helper"
_HELPER_ENV = {"PATH": "/usr/bin:/bin"}
_GUEST_MARKER = Path("/etc/omarchy-privilege-lab-guest")
_GUEST_SERIAL = Path("/run/omarchy-privilege-lab-inbox-serial")
_GUEST_VALUE = "omarchy-privilege-lab-v1"


class ProtocolError(ValueError):
    """The helper request is outside the guest adapter's narrow protocol."""


def _read_u32(payload: bytes, offset: int) -> tuple[int, int]:
    if len(payload) - offset < 4:
        raise ProtocolError("truncated u32")
    return struct.unpack_from(">I", payload, offset)[0], offset + 4


def _read_string(payload: bytes, offset: int) -> tuple[bytes, int]:
    size, start = _read_u32(payload, offset)
    end = start + size
    if end > len(payload):
        raise ProtocolError("truncated string")
    return payload[start:end], end


def _read_cstring(payload: bytes, offset: int) -> tuple[bytes, int]:
    value, end = _read_string(payload, offset)
    if b"\0" in value:
        raise ProtocolError("embedded NUL in C string")
    return value, end


def _pack_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def rewrite_sign_request(frame: bytes) -> bytes:
    """Replace only an exact internal-provider field in one helper sign request."""

    frame_size, payload_start = _read_u32(frame, 0)
    if frame_size > _FRAME_LIMIT or len(frame) != payload_start + frame_size:
        raise ProtocolError("invalid frame size")
    payload = frame[payload_start:]
    if len(payload) < 10 or payload[0] != _HELPER_VERSION:
        raise ProtocolError("unsupported helper version")
    request_type, offset = _read_u32(payload, 1)
    if request_type != _SIGN_REQUEST:
        raise ProtocolError("unsupported helper request")
    if payload[offset] not in (0, 1):
        raise ProtocolError("invalid log-on-stderr flag")
    _, offset = _read_u32(payload, offset + 1)
    _, offset = _read_string(payload, offset)
    provider_start = offset
    provider, offset = _read_cstring(payload, offset)
    if provider != _INTERNAL_PROVIDER:
        raise ProtocolError("unexpected security-key provider")
    suffix_start = offset
    _, offset = _read_string(payload, offset)
    _, offset = _read_cstring(payload, offset)
    _, offset = _read_u32(payload, offset)
    _, offset = _read_cstring(payload, offset)
    if offset != len(payload):
        raise ProtocolError("trailing helper request data")
    rewritten = (
        payload[:provider_start]
        + _pack_string(_PROOF_PROVIDER)
        + payload[suffix_start:]
    )
    return struct.pack(">I", len(rewritten)) + rewritten


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise ProtocolError("truncated helper frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _timeout_handler(signum: int, frame: FrameType | None) -> None:
    del signum, frame
    raise TimeoutError("software-key helper timed out")


def read_helper_frame(stream: BinaryIO) -> bytes:
    """Read exactly one bounded protocol frame under the guest timeout."""

    previous = signal.signal(signal.SIGALRM, _timeout_handler)
    signal.alarm(_TIMEOUT_SECONDS)
    try:
        header = _read_exact(stream, 4)
        frame_size = struct.unpack(">I", header)[0]
        if frame_size > _FRAME_LIMIT:
            raise ProtocolError("helper frame exceeds limit")
        return header + _read_exact(stream, frame_size)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _read_guest_serial() -> str:
    descriptor = os.open(
        _GUEST_SERIAL, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not metadata.st_size
            or metadata.st_size > 128
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
        ):
            raise ProtocolError("invalid guest serial record")
        serial = os.read(descriptor, 129)
        if len(serial) != metadata.st_size:
            raise ProtocolError("changed guest serial record")
        return serial.decode("ascii").strip()
    finally:
        os.close(descriptor)


def require_guest() -> None:
    """Refuse any host execution before reading a helper frame or spawning it."""

    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or _GUEST_MARKER.read_text().strip() != _GUEST_VALUE
        or _read_guest_serial() != _GUEST_VALUE
    ):
        raise ProtocolError("software-key adapter requires the isolated guest")


def run_helper(frame: bytes) -> int:
    """Delegate the validated frame to the fixed proof helper without rewriting replies."""

    result = subprocess.run(
        (_PROOF_HELPER,),
        input=frame,
        check=False,
        timeout=_TIMEOUT_SECONDS,
        env=_HELPER_ENV,
    )
    return result.returncode


def main() -> int:
    """Run one guarded helper exchange."""

    try:
        require_guest()
        return run_helper(rewrite_sign_request(read_helper_frame(sys.stdin.buffer)))
    except OSError, ProtocolError, TimeoutError, subprocess.TimeoutExpired:
        return 69


if __name__ == "__main__":
    sys.exit(main())
