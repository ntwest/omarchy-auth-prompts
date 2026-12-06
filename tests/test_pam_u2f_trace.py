"""Pins pam-u2f-trace.py's journal parsing and verdicts with synthetic journal records."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

from conftest import load_script

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

trace = load_script("pam-u2f-trace.py")


def rec(
    pid: str,
    msg: str,
    uid: str = "0",
    boot: str = "b00t1234abcd",
    us: int = 1_800_000_000_000_000,
) -> str:
    return json.dumps(
        {
            "_PID": pid,
            "_UID": uid,
            "_BOOT_ID": boot,
            "__REALTIME_TIMESTAMP": str(us),
            "MESSAGE": f"debug(pam_u2f): util.c (get_devices): {msg}",
        }
    )


def test_success_attempt() -> None:
    lines = [
        rec("10", "Using authentication file /etc/fido2/fido2"),
        rec("10", "Found 2 device(s) for user=ntw"),
        rec("10", "Authenticator path: /dev/hidraw2"),
        rec("10", "Found key in authenticator 0"),
        rec("10", "done. [Success]"),
    ]
    [a] = trace.parse(lines)
    assert trace.verdict(a) == ("KEY_OK", "touched and accepted")
    assert trace.summary(a) == "creds=2, device=/dev/hidraw2, result=[Success]"


def test_no_device() -> None:
    lines = [
        rec("11", "Using authentication file /etc/fido2/fido2"),
        rec("11", "Found 2 device(s) for user=ntw"),
        rec("11", "done. [Authentication failure]"),
    ]
    [a] = trace.parse(lines)
    assert trace.verdict(a)[0] == "NO_DEVICE"


def test_non_root_records_are_ignored() -> None:
    assert trace.parse([rec("12", "Using authentication file /x", uid="1000")]) == []


def test_two_attempts_under_one_pid_are_split() -> None:
    lines = [
        rec("13", "Using authentication file /etc/fido2/fido2"),
        rec("13", "done. [Success]"),
        rec("13", "Using authentication file /etc/fido2/fido2"),
    ]
    attempts = trace.parse(lines)
    assert [trace.verdict(a)[0] for a in attempts] == ["KEY_OK", "INCOMPLETE"]


def test_same_pid_on_another_boot_is_another_attempt() -> None:
    lines = [
        rec("14", "Using authentication file /etc/fido2/fido2", boot="aaaa"),
        rec("14", "Found key in authenticator 0", boot="bbbb"),
    ]
    attempts = trace.parse(lines)
    assert len(attempts) == 2
    assert trace.verdict(attempts[1])[0] == "INCOMPLETE"


def test_unparseable_and_foreign_lines_are_skipped() -> None:
    lines = [
        "not json",
        json.dumps({"_UID": "0", "MESSAGE": ["bytes"]}),
        json.dumps({"_UID": "0", "MESSAGE": "something else entirely"}),
    ]
    assert trace.parse(lines) == []


def test_errors_become_notes() -> None:
    lines = [
        rec("15", "Using authentication file /etc/fido2/fido2"),
        rec("15", "Unable to open device /dev/hidraw2"),
    ]
    [a] = trace.parse(lines)
    assert a["notes"] == ["Unable to open device /dev/hidraw2"]


def test_main_with_a_fake_journalctl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = [
        rec("16", "Using authentication file /etc/fido2/fido2"),
        rec("16", "Found 1 device(s) for user=ntw"),
        rec("16", "done. [Authentication failure]"),
    ]
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    journal = tmp_path / "journal.json"
    journal.write_text("\n".join(lines) + "\n")
    script = fake_bin / "journalctl"
    script.write_text(f"#!/bin/sh\ncat {journal}\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}:/usr/bin:/bin")
    monkeypatch.setattr(sys, "argv", ["pam-u2f-trace.py", "--since", "-1 h"])
    assert trace.main() == 1
    out = capsys.readouterr().out
    assert "NO_DEVICE" in out
    assert "1 attempt(s) since -1 h; 1 did not end in an accepted touch." in out


def test_main_with_no_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    script = fake_bin / "journalctl"
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}:/usr/bin:/bin")
    monkeypatch.setattr(sys, "argv", ["pam-u2f-trace.py"])
    assert trace.main() == 0
    assert "No pam_u2f debug lines" in capsys.readouterr().out
