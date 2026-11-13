"""Read a YubiKey serial through its locked FIDO CTAPHID interface only."""

from __future__ import annotations

import fcntl
import os
import select
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING

import fido_locks

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

_BROADCAST_CID = b"\xff\xff\xff\xff"
_INIT = 0x86
# https://github.com/Yubico/yubikey-manager/blob/main/yubikit/management.py
# CTAP_READ_CONFIG is 0x42, and page zero is b"\\0".
_READ_CONFIG = 0xC2  # CTAP command 0x42 with the CTAPHID command bit.
_ERROR = 0xBF
_PACKET_SIZE = 64
_INITIAL_DATA = 57
_CONTINUATION_DATA = 59
_MAX_MESSAGE_SIZE = _INITIAL_DATA + 128 * _CONTINUATION_DATA


def _yubico_fido_device(device: str) -> bool:
    """Check the USB parent in sysfs before sending a Yubico vendor command."""
    current = (Path(fido_locks.SYSFS_HIDRAW) / Path(device).name / "device").resolve()
    for _ in range(8):
        try:
            if (current / "idVendor").read_text().strip().casefold() == "1050":
                return True
        except OSError:
            pass
        if current.parent == current:
            return False
        current = current.parent
    return False


def parse_management_serial(response: bytes) -> int | None:
    """Read nonzero serial tag 0x02 from a Yubico READ_CONFIG TLV response."""
    if not response or response[0] != len(response) - 1:
        return None
    pos = 1
    found: int | None = None
    while pos < len(response):
        tag = response[pos]
        pos += 1
        if pos >= len(response):
            return None
        length = response[pos]
        pos += 1
        if length & 0x80:
            extra = length & 0x7F
            if not 1 <= extra <= 2 or pos + extra > len(response):
                return None
            length = int.from_bytes(response[pos:pos + extra], "big")
            pos += extra
        end = pos + length
        if end > len(response):
            return None
        if tag == 0x02 and 1 <= length <= 4:
            serial = int.from_bytes(response[pos:end], "big")
            if serial:
                found = serial
        pos = end
    return found


def packets(channel: bytes, command: int, payload: bytes) -> list[bytes]:
    """Encode one CTAPHID message as fixed-size HID reports."""
    if len(channel) != 4 or not 0 <= command <= 0xFF or len(payload) > _MAX_MESSAGE_SIZE:
        raise ValueError("invalid CTAPHID message")
    first = channel + bytes([command]) + len(payload).to_bytes(2, "big")
    packets = [(first + payload[:_INITIAL_DATA]).ljust(_PACKET_SIZE, b"\0")]
    for sequence, start in enumerate(range(_INITIAL_DATA, len(payload), _CONTINUATION_DATA)):
        data = channel + bytes([sequence]) + payload[start:start + _CONTINUATION_DATA]
        packets.append(data.ljust(_PACKET_SIZE, b"\0"))
    return packets


def _packet(packet: bytes) -> bytes | None:
    """Accept a normal report or a zero-prefixed report-ID report."""
    if len(packet) == _PACKET_SIZE:
        return packet
    if len(packet) == _PACKET_SIZE + 1 and packet[0] == 0:
        return packet[1:]
    return None


def parse_message(packets: Iterable[bytes], channel: bytes, command: int) -> bytes | None:
    """Decode one complete CTAPHID response from packets."""
    iterator = iter(packets)
    try:
        first = _packet(next(iterator))
    except StopIteration:
        return None
    if first is None or first[:4] != channel or first[4] != command:
        return None
    length = int.from_bytes(first[5:7], "big")
    if length > _MAX_MESSAGE_SIZE:
        return None
    body = bytearray(first[7:7 + min(length, _INITIAL_DATA)])
    sequence = 0
    while len(body) < length:
        try:
            packet = _packet(next(iterator))
        except StopIteration:
            return None
        if packet is None or packet[:4] != channel or packet[4] != sequence:
            return None
        remaining = length - len(body)
        body.extend(packet[5:5 + min(remaining, _CONTINUATION_DATA)])
        sequence += 1
    return bytes(body)


def _write_all(fd: int, data: bytes) -> bool:
    written = 0
    while written < len(data):
        try:
            count = os.write(fd, data[written:])
        except OSError:
            return False
        if count <= 0:
            return False
        written += count
    return True


def exchange(fd: int, channel: bytes, command: int, payload: bytes) -> bytes | None:
    """Send one CTAPHID message and read one ordered response within two seconds."""
    for packet in packets(channel, command, payload):
        # Linux hidraw expects a leading report-ID byte, zero for CTAPHID.
        if not _write_all(fd, b"\0" + packet):
            return None
    deadline = time.monotonic() + 2.0
    received: list[bytes] = []
    while len(received) <= 128:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
        except OSError:
            return None
        if not ready:
            return None
        try:
            packet = os.read(fd, _PACKET_SIZE + 1)
        except OSError:
            return None
        parsed = _packet(packet)
        if parsed is not None and parsed[:4] == channel and parsed[4] == _ERROR:
            return None
        received.append(packet)
        response = parse_message(received, channel, command)
        if response is not None:
            return response
    return None


def _lock(fd: int) -> bool:
    """Use libfido2's same exclusive nonblocking flock discipline, for at most one second."""
    deadline = time.monotonic() + 1.0
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)
        except OSError:
            return False


def serial(device: str, *, exchange: Callable[[int, bytes, int, bytes], bytes | None] = exchange) -> int | None:
    """Read YubiKey serial without PIN or touch; unknown or unreadable is None."""
    if not _yubico_fido_device(device):
        return None
    try:
        fd = os.open(device, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not _lock(fd):
            return None
        nonce = os.urandom(8)
        try:
            init = exchange(fd, _BROADCAST_CID, _INIT, nonce)
            if init is None or len(init) < 17 or init[:8] != nonce:
                return None
            channel = init[8:12]
            if channel in (b"\0\0\0\0", _BROADCAST_CID):
                return None
            response = exchange(fd, channel, _READ_CONFIG, b"\0")
        except OSError:
            return None
        return parse_management_serial(response) if response is not None else None
    finally:
        with suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
