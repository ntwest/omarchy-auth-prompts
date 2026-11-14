"""plugged_key: which enrolled owner key is plugged in, from the plug record or one read in a turn."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

import keys
import plugged_key
import pytest
import turns
import yk_has_cred
import yk_serial

if TYPE_CHECKING:
    from conftest import FakeSystem

FIDO = bytes([0x06, 0xD0, 0xF1])
KEY_0406 = "ff4dac45ede84ec2acedcf66103f4335"
KEY_0407 = "d7781e5de35346aaafe23ca49f13332a"
INFO = "aaguid: {aaguid}\noptions: rk, up, clientPin\npin retries: 8\n"
IDENTITY_FILES = {
    "0406": Path("~/.ssh/id_ed25519_sk_ntw_0406"),
    "0407": Path("~/.ssh/id_ed25519_sk_ntw_0407"),
}


def stub_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid: str) -> Path:
    """A fido2-token stand-in that logs each call and reports `aaguid`."""
    calls = tmp_path / "token-calls"
    tool = tmp_path / "fido2-token"
    tool.write_text(f"#!/bin/sh\necho \"$@\" >> {calls}\ncat <<'EOF'\n{INFO.format(aaguid=aaguid)}EOF\n")
    tool.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tool))
    return calls


@pytest.fixture
def aaguid_map() -> Path:
    path = yk_has_cred.map_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "# Format: <aaguid> <keyfile> [decimal-serial]\n"
        f"{KEY_0406} ~/.ssh/id_ed25519_sk_ntw_0406 REDACTED-NANO-C\n"
        f"{KEY_0407} ~/.ssh/id_ed25519_sk_ntw_0407 REDACTED-NFC-A\n"
        f"{KEY_0406} ~/.ssh/id_ed25519_sk_ntw_touch_0406 REDACTED-NANO-C\n"
    )
    return path


def plug(fake: FakeSystem) -> Path:
    fake.process(os.getpid(), "ssh")
    return fake.hidraw("hidraw2", FIDO, usb=(3, 7))


SERIAL_0406 = REDACTED-NANO-C
SERIAL_0407 = REDACTED-NFC-A


def record(node: Path, aaguid: str, serial: int | None = None) -> None:
    identity = keys.plug_identity(str(node))
    assert identity is not None
    keys.check_replug(keys.Reading(str(node), 8, *identity, aaguid=aaguid, serial_checked=True,
                                   serial=serial))


def stub_serial(monkeypatch: pytest.MonkeyPatch, serial: int | None) -> list[str]:
    asked: list[str] = []

    def read(device: str) -> int | None:
        asked.append(device)
        return serial

    monkeypatch.setattr(yk_serial, "serial", read)
    return asked


def test_the_plug_record_names_the_key_without_opening_it(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    calls = stub_token(tmp_path, monkeypatch, KEY_0407)
    asked = stub_serial(monkeypatch, SERIAL_0407)
    record(plug(fake), KEY_0406, SERIAL_0406)
    assert plugged_key.plugged_label(IDENTITY_FILES) == "0406"
    assert not calls.exists()
    assert asked == []


def test_without_a_record_one_read_inside_a_turn_names_and_records_the_key(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    calls = stub_token(tmp_path, monkeypatch, KEY_0406)
    asked = stub_serial(monkeypatch, SERIAL_0406)
    node = plug(fake)
    assert plugged_key.plugged_label(IDENTITY_FILES) == "0406"
    assert calls.read_text().split() == ["-I", str(node)]
    assert asked == [str(node)]
    assert keys.plugged_identity() == keys.PluggedIdentity(KEY_0406, True, SERIAL_0406)
    assert turns.TurnList().snapshot() == []
    assert plugged_key.plugged_label(IDENTITY_FILES) == "0406"   # recorded: no second read
    assert asked == [str(node)]


def test_a_busy_queue_reads_nothing_and_gives_no_answer(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    calls = stub_token(tmp_path, monkeypatch, KEY_0406)
    plug(fake)
    fake.process(4242, "ssh")
    tl = turns.TurnList()
    other = tl.register("ssh", 4242, "ntw@omarchy-basement", "ssh")["seq"]
    assert tl.update(other, state="active")
    monkeypatch.setattr(plugged_key, "READ_TURN_SECONDS", 0.2)
    assert plugged_key.plugged_label(IDENTITY_FILES) is None
    assert not calls.exists()
    assert [entry["seq"] for entry in tl.snapshot()] == [other]


def test_no_key_or_two_keys_give_no_answer(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    calls = stub_token(tmp_path, monkeypatch, KEY_0406)
    fake.process(os.getpid(), "ssh")
    assert plugged_key.plugged_label(IDENTITY_FILES) is None
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    fake.hidraw("hidraw3", FIDO, usb=(3, 9))
    assert plugged_key.plugged_label(IDENTITY_FILES) is None
    assert not calls.exists()


SAME_MODEL_MAP = (
    f"{KEY_0407} ~/.ssh/id_ed25519_sk_ntw_0406 {SERIAL_0406}\n"
    f"{KEY_0407} ~/.ssh/id_ed25519_sk_ntw_0407 {SERIAL_0407}\n"
)


def test_the_serial_tells_two_keys_of_one_model_apart(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    aaguid_map.write_text(SAME_MODEL_MAP)
    stub_token(tmp_path, monkeypatch, KEY_0407)
    record(plug(fake), KEY_0407, SERIAL_0406)
    assert plugged_key.plugged_label(IDENTITY_FILES) == "0406"


def test_an_unreadable_serial_cannot_tell_one_model_apart(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    aaguid_map.write_text(SAME_MODEL_MAP)
    stub_token(tmp_path, monkeypatch, KEY_0407)
    record(plug(fake), KEY_0407, None)
    assert plugged_key.plugged_label(IDENTITY_FILES) is None


def test_a_listed_serial_must_match(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    stub_token(tmp_path, monkeypatch, KEY_0406)
    record(plug(fake), KEY_0406, 1234)
    assert plugged_key.plugged_label(IDENTITY_FILES) is None


def test_a_gate_reading_without_a_serial_keeps_the_recorded_serial(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub_token(tmp_path, monkeypatch, KEY_0406)
    node = plug(fake)
    record(node, KEY_0406, SERIAL_0406)
    reading = keys.single_device_reading()
    assert reading is not None
    keys.check_replug(reading)
    assert keys.plugged_identity() == keys.PluggedIdentity(KEY_0406, True, SERIAL_0406)


def test_an_unlisted_model_gives_no_answer(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    stub_token(tmp_path, monkeypatch, "0" * 32)
    record(plug(fake), "0" * 32, SERIAL_0406)
    assert plugged_key.plugged_label(IDENTITY_FILES) is None


def test_the_gate_reading_records_the_aaguid(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub_token(tmp_path, monkeypatch, KEY_0407)
    plug(fake)
    reading = keys.single_device_reading()
    assert reading is not None
    assert reading.aaguid == KEY_0407
    keys.check_replug(reading)
    assert keys.plugged_identity() == keys.PluggedIdentity(KEY_0407, False, None)


def test_a_failed_reading_still_leaves_the_queue(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    stub_token(tmp_path, monkeypatch, KEY_0406)
    plug(fake)

    def broken() -> keys.Reading | None:
        raise RuntimeError("reading failed")

    monkeypatch.setattr(keys, "single_device_reading", broken)
    with pytest.raises(RuntimeError):
        plugged_key.plugged_label(IDENTITY_FILES)
    assert turns.TurnList().snapshot() == []


def test_a_cancelled_turn_reads_nothing(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aaguid_map: Path
) -> None:
    del aaguid_map
    calls = stub_token(tmp_path, monkeypatch, KEY_0406)
    plug(fake)

    def cancelled(_tl: turns.TurnList, _seq: int, *, timeout: float) -> turns.Outcome:
        del timeout
        return "cancelled"

    monkeypatch.setattr(turns, "wait_turn", cancelled)
    assert plugged_key.plugged_label(IDENTITY_FILES) is None
    assert not calls.exists()
    assert turns.TurnList().snapshot() == []
