"""Synthetic CTAPHID and Yubico management responses for yk_serial."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import yk_serial

if TYPE_CHECKING:
    from conftest import FakeSystem


def test_management_serial_parses_tlv() -> None:
    payload = b"\x0b\x05\x03\x05\x07\x04\x02\x04\x01n\x0a\x96"
    assert yk_serial.parse_management_serial(payload) == REDACTED-NFC-A
    assert yk_serial.parse_management_serial(b"\x03\x02\x04\x01") is None
    assert yk_serial.parse_management_serial(b"\x06\x02\x04\0\0\0\0") is None
    assert yk_serial.parse_management_serial(b"\x0c\x02\x04\x01n\x0a\x96\x05\x04\x01") is None
    assert yk_serial.parse_management_serial(b"\x05\x05\x03\x05\x07\x04") is None


def test_ctaphid_packets_round_trip_and_reject_bad_continuation() -> None:
    channel = b"\x01\x02\x03\x04"
    payload = bytes(range(120))
    packets = yk_serial.packets(channel, 0xC2, payload)
    assert yk_serial.parse_message(packets, channel, 0xC2) == payload
    broken = [*packets]
    broken[1] = channel + b"\x01" + broken[1][5:]
    assert yk_serial.parse_message(broken, channel, 0xC2) is None


def test_exchange_writes_a_zero_report_id_and_stops_on_ctaphid_error(monkeypatch: pytest.MonkeyPatch) -> None:
    channel = b"\x01\x02\x03\x04"
    written: list[bytes] = []
    error = yk_serial.packets(channel, 0xBF, b"\x01")[0]

    def write_all(_fd: int, data: bytes) -> bool:
        written.append(data)
        return True

    def select_ready(_read: list[int], _write: list[int], _error: list[int], _timeout: float) -> tuple[list[int], list[int], list[int]]:
        return [9], [], []

    def read_error(_fd: int, _size: int) -> bytes:
        return error

    monkeypatch.setattr(yk_serial, "_write_all", write_all)
    monkeypatch.setattr(yk_serial.select, "select", select_ready)
    monkeypatch.setattr(yk_serial.os, "read", read_error)
    assert yk_serial.exchange(9, channel, 0xC2, b"\0") is None
    assert written == [b"\0" + yk_serial.packets(channel, 0xC2, b"\0")[0]]


def test_exchange_treats_select_error_as_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    def write_all(_fd: int, _data: bytes) -> bool:
        return True

    def select_error(_read: list[int], _write: list[int], _error: list[int], _timeout: float) -> tuple[list[int], list[int], list[int]]:
        raise OSError("disconnected")

    monkeypatch.setattr(yk_serial, "_write_all", write_all)
    monkeypatch.setattr(yk_serial.select, "select", select_error)
    assert yk_serial.exchange(9, b"\x01\x02\x03\x04", 0xC2, b"\0") is None


def test_serial_skips_exchange_when_lock_is_busy(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("1050\n")

    def busy(_fd: int) -> bool:
        return False

    def never_called(_fd: int, _channel: bytes, _command: int, _payload: bytes) -> bytes | None:
        pytest.fail("exchange while lock is busy")

    monkeypatch.setattr(yk_serial, "_lock", busy)
    assert yk_serial.serial(str(node), exchange=never_called) is None


def test_serial_uses_init_then_yubico_read_config(fake: FakeSystem,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("1050\n")
    calls: list[tuple[bytes, int, bytes]] = []
    def locked(_fd: int) -> bool:
        return True

    monkeypatch.setattr(yk_serial, "_lock", locked)

    def exchange(_fd: int, channel: bytes, command: int, payload: bytes) -> bytes:
        calls.append((channel, command, payload))
        if command == 0x86:
            return payload + b"\x11\x22\x33\x44\x02\x05\x07\x00\x00"
        return b"\x0b\x05\x03\x05\x07\x04\x02\x04\x01n\x0a\x96"

    assert yk_serial.serial(str(node), exchange=exchange) == REDACTED-NFC-A
    assert calls[0][:2] == (b"\xff\xff\xff\xff", 0x86)
    assert len(calls[0][2]) == 8
    assert calls[1] == (b"\x11\x22\x33\x44", 0xC2, b"\0")


def test_serial_rejects_bad_init_nonce(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("1050\n")

    def locked(_fd: int) -> bool:
        return True

    def exchange(_fd: int, _channel: bytes, command: int, _payload: bytes) -> bytes:
        assert command == 0x86
        return b"wrongnon\x11\x22\x33\x44\x02\x05\x07\x00\x00"

    monkeypatch.setattr(yk_serial, "_lock", locked)
    assert yk_serial.serial(str(node), exchange=exchange) is None


@pytest.mark.parametrize("channel", [b"\0\0\0\0", b"\xff\xff\xff\xff"])
def test_serial_rejects_reserved_init_channel(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch,
                                              channel: bytes) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("1050\n")

    def locked(_fd: int) -> bool:
        return True

    def exchange(_fd: int, _channel: bytes, command: int, payload: bytes) -> bytes:
        assert command == 0x86
        return payload + channel + b"\x02\x05\x07\x00\x00"

    monkeypatch.setattr(yk_serial, "_lock", locked)
    assert yk_serial.serial(str(node), exchange=exchange) is None


def test_serial_treats_transport_os_error_as_unreadable(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("1050\n")

    def locked(_fd: int) -> bool:
        return True

    def disconnected(_fd: int, _channel: bytes, _command: int, _payload: bytes) -> bytes | None:
        raise OSError("disconnected")

    monkeypatch.setattr(yk_serial, "_lock", locked)
    assert yk_serial.serial(str(node), exchange=disconnected) is None


def test_serial_never_sends_vendor_command_to_another_vendor(fake: FakeSystem) -> None:
    node = fake.hidraw("hidraw2", b"\x06\xd0\xf1")
    (fake.sys_hidraw / "hidraw2/device/idVendor").write_text("cafe\n")
    def never_called(_fd: int, _channel: bytes, _command: int, _payload: bytes) -> bytes | None:
        pytest.fail("called")

    assert yk_serial.serial(str(node), exchange=never_called) is None
