"""keys (fido2-token -I parsing, the replug memory) and ssh_args (short-circuit flags)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import fido_locks

from authprompts.turns import keys, ssh_args

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from conftest import FakeSystem

FIDO = bytes([0x06, 0xD0, 0xF1])
INFO = """proto: 0x02
major: 0x05
aaguid: d7781e5de35346aaafe23ca49f13332a
options: rk, up, noplat, clientPin
pin retries: {n}
uv retries: undefined
"""
# A key with a fingerprint sensor and fingers enrolled (a YubiKey Bio), as libfido2 1.17's
# fido2-token -I prints it: false options carry a "no" prefix.
BIO_INFO = """proto: 0x02
major: 0x05
aaguid: d8522d9f575b486688a9ba99fa02f35b
options: rk, up, uv, noplat, alwaysUv, credMgmt, authnrCfg, bioEnroll, clientPin, largeBlobs, pinUvAuthToken, setMinPINLength, makeCredUvNotRqd, credentialMgmtPreview, userVerificationMgmtPreview
pin retries: {n}
uv retries: 3
"""


def stub_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retries: int, info: str = INFO) -> Path:
    tool = tmp_path / "fido2-token"
    tool.write_text(f"#!/bin/sh\ncat <<'EOF'\n{info.format(n=retries)}EOF\n")
    tool.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tool))
    return tool


def test_parse_info() -> None:
    assert keys.parse_pin_retries(INFO.format(n=8)) == 8
    assert keys.parse_aaguid(INFO.format(n=8)) == "d7781e5de35346aaafe23ca49f13332a"
    assert keys.parse_pin_retries("pin retries: undefined\n") is None
    assert keys.parse_aaguid("nothing") is None


def test_parse_the_fingerprint_facts() -> None:
    assert (keys.parse_bio(BIO_INFO), keys.parse_uv_retries(BIO_INFO)) == (True, 3)
    assert (keys.parse_bio(INFO), keys.parse_uv_retries(INFO)) == (False, None)      # "uv retries: undefined"
    no_finger = BIO_INFO.replace("bioEnroll", "nobioEnroll")                          # a sensor, nothing enrolled
    assert keys.parse_bio(no_finger) is False
    assert keys.parse_bio("options: rk, up, userVerificationMgmtPreview\n") is False
    assert keys.parse_bio("nothing\nbioEnroll\n") is False                          # only on the options line


def test_parse_client_pin() -> None:
    assert keys.parse_client_pin(INFO) is True                          # "clientPin": a PIN is set
    assert keys.parse_client_pin(INFO.replace("clientPin", "noclientPin")) is False
    assert keys.parse_client_pin("options: rk, up\n") is None            # no PIN support
    assert keys.parse_client_pin("nothing\n") is None


def test_plugged_pin_set_reads_the_latest_reading_of_this_plug(fake: FakeSystem, tmp_path: Path) -> None:
    """Spec v2.5: the polkit PIN setting is refused for a plugged-in key whose latest reading (the
    gate's or the companion's) says it has no PIN."""
    del tmp_path
    node = fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    identity = keys.plug_identity(str(node))
    assert identity is not None
    assert keys.plugged_pin_set() is None                               # no reading yet
    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=False))
    assert keys.plugged_pin_set() is False
    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=True))
    assert keys.plugged_pin_set() is True
    fake.hidraw("hidraw3", FIDO)
    assert keys.plugged_pin_set() is None                               # two keys
    (fake.sys_hidraw / "hidraw3").rename(fake.sys_hidraw / "gone")
    (fake.sys_hidraw / "hidraw2" / "devnum").write_text("8\n")          # replugged: not this plug-in
    assert keys.plugged_pin_set() is None


def test_single_device_reading_of_a_key_with_a_fingerprint_sensor(fake: FakeSystem, tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    stub_token(tmp_path, monkeypatch, 8, BIO_INFO)
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    reading = keys.single_device_reading()
    assert reading is not None
    assert (reading.retries, reading.bio, reading.uv_retries, reading.client_pin) == (8, True, 3, True)


def test_the_plug_record_keeps_bio_for_the_companion(fake: FakeSystem, tmp_path: Path) -> None:
    """Spec v2.2: the companion never opens the key; it reads the gate's latest reading for the one
    plugged-in key, during this plug-in."""
    boot = fake.proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("boot-a\n")
    node = fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    assert keys.plugged_bio() is False                          # no reading yet
    identity = keys.plug_identity(str(node))
    assert identity is not None
    assert not keys.check_replug(keys.Reading(str(node), 8, *identity, bio=True, uv_retries=3))
    record = json.loads((tmp_path / "state/pin-retries.json").read_text())["devices"][identity[0]]
    assert record == {"plug": "boot-a:3:7", "baseline": 8, "bio": True, "uv_retries": 3}
    assert keys.plugged_bio() is True
    fake.hidraw("hidraw3", FIDO)
    assert keys.plugged_bio() is False                          # two keys: whose reading?
    (fake.sys_hidraw / "hidraw3").rename(fake.sys_hidraw / "gone")
    assert keys.plugged_bio() is True
    (fake.sys_hidraw / "hidraw2" / "devnum").write_text("8\n")  # replugged: not this plug-in's reading
    assert keys.plugged_bio() is False
    identity = keys.plug_identity(str(node))
    assert identity is not None
    keys.check_replug(keys.Reading(str(node), 8, *identity))   # a key without a sensor in that port
    assert keys.plugged_bio() is False
    (tmp_path / "state/pin-retries.json").write_text("not json")
    assert keys.plugged_bio() is False


def test_single_device_reading(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub_token(tmp_path, monkeypatch, 8)
    assert keys.single_device_reading() is None          # no device
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    reading = keys.single_device_reading()
    assert reading is not None
    assert (reading.device, reading.retries, reading.plug) == (str(fake.dev / "hidraw2"), 8, ":3:7")  # no boot id
    assert (reading.bio, reading.uv_retries) == (False, None)
    (fake.proc / "sys/kernel/random").mkdir(parents=True)
    (fake.proc / "sys/kernel/random/boot_id").write_text("abc\n")
    reading = keys.single_device_reading()
    assert reading is not None
    assert reading.plug == "abc:3:7"
    assert reading.usb.endswith("hidraw2")
    fake.hidraw("hidraw3", FIDO)
    assert keys.single_device_reading() is None          # two keys: ambiguous


def test_no_stub_in_test_mode_reads_nothing(fake: FakeSystem) -> None:
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    assert keys.token_info(str(fake.dev / "hidraw2")) is None
    assert keys.single_device_reading() is None


def test_missing_tool(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.hidraw("hidraw2", FIDO)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", "/nonexistent/fido2-token")
    assert keys.single_device_reading() is None


def test_replug_notice_across_turns(tmp_path: Path) -> None:
    def turn(retries: int, plug: str = "3:7") -> bool:
        return keys.check_replug(keys.Reading("/dev/hidraw2", retries, "/sys/devices/usb3/3-1", plug))

    assert not turn(8)          # first turn: baseline 8
    assert not turn(7)          # one wrong PIN per login
    assert not turn(6)
    assert turn(5)              # three in a row since the baseline: blocked until replugged
    assert turn(5)              # still blocked: say it again
    assert not turn(5, "3:8")   # replugged: new plug-in, new baseline
    assert not turn(8, "3:8")   # a right PIN resets the count
    assert not turn(6, "3:8")
    assert (tmp_path / "state/pin-retries.json").exists()


def test_replug_without_usb_identity_is_not_inferred() -> None:
    assert not keys.check_replug(keys.Reading("/dev/hidraw2", 8, "", ""))
    assert not keys.check_replug(keys.Reading("/dev/hidraw2", 1, "", ""))


def test_short_circuit_flags() -> None:
    sc = ssh_args.short_circuit
    assert sc(["ssh", "-G", "host"])
    assert sc(["ssh", "-O", "check", "host"])
    assert sc(["ssh", "-Ocheck", "host"])
    assert sc(["ssh", "-vG", "host"])
    assert sc(["ssh", "-V"])
    assert sc(["ssh", "-Q", "key"])
    assert sc(["ssh", "host", "-G"])                             # ssh re-parses after the destination
    assert sc(["ssh", "-p", "22", "host", "-O", "exit"])
    assert not sc(["ssh", "-p", "22", "host"])
    assert not sc(["ssh", "-oGSSAPIAuthentication=no", "host"])   # "G" inside an -o value
    assert not sc(["ssh", "-lGeorge", "host"])                    # "G" inside an -l value
    assert not sc(["ssh", "host", "ls", "-G"])                    # the remote command's option
    assert not sc(["ssh", "--", "host", "-G"])
    assert not sc(["ssh", "-W", "h:22", "jump"])


def test_replug_memory_does_not_cross_a_reboot(fake: FakeSystem) -> None:
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    boot = fake.proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)

    def turn(retries: int, boot_id: str) -> bool:
        boot.write_text(boot_id + "\n")
        identity = keys.plug_identity(str(fake.dev / "hidraw2"))
        assert identity is not None
        return keys.check_replug(keys.Reading("/dev/hidraw2", retries, *identity))

    assert not turn(8, "boot-a")
    assert not turn(7, "boot-a")
    assert turn(5, "boot-a")        # same plug-in: blocked
    assert not turn(5, "boot-b")    # same path and busnum:devnum after a reboot: a new plug-in


def test_unreadable_boot_id_is_empty(fake: FakeSystem) -> None:
    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
    identity = keys.plug_identity(str(fake.dev / "hidraw2"))
    assert identity is not None
    assert identity[1] == ":3:7"                                   # no boot_id file
    boot = fake.proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_bytes(b"\xff\xfe\n")                                # not UTF-8
    identity = keys.plug_identity(str(fake.dev / "hidraw2"))
    assert identity is not None
    assert identity[1] == ":3:7"


def test_watch_paths_never_the_real_dev_in_tests(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    node = fake.hidraw("hidraw2", FIDO)
    assert keys.watch_paths() == [str(node)]                  # the fake tree
    monkeypatch.setattr(fido_locks, "DEV_DIR", "/dev")
    assert keys.watch_paths() == []


def test_the_test_flag_never_sees_the_real_sysfs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review m6: with the test flag set and the real /sys/class/hidraw, no device is listed (the
    companion's `bio`, the askpass's key count and the plug record never read the real key's sysfs)."""
    monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", keys.REAL_SYSFS_HIDRAW)

    def never() -> object:
        raise AssertionError("sysfs read")

    monkeypatch.setattr(fido_locks, "fido_nodes", never)
    assert keys.devices() == []
    assert keys.plugged_bio() is False
