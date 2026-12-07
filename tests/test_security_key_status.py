"""Pins security-key-status.py's JSON and --count output against a fake system."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from conftest import load_script

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from conftest import FakeSystem

status = load_script("security-key-status.py")


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = status.main(argv)
    out, err = capsys.readouterr()
    return rc, out, err


def test_count(fake: FakeSystem, capsys: pytest.CaptureFixture[str]) -> None:
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.hidraw("hidraw3", bytes([0x06, 0xD0, 0xF1]))
    fake.hidraw("hidraw0", bytes([0x05, 0x01]))
    assert run(["--count"], capsys) == (0, "2\n", "")


def test_count_degraded_exits_one(
    fake: FakeSystem, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    (fake.dev / "hidraw7").touch()
    rc, out, err = run(["--count"], capsys)
    assert (rc, out) == (1, "1\n")
    assert "could not be read" in err


def test_holders_waiters_openers(
    fake: FakeSystem, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    k = fake.lock_key(key)
    fake.process(11, "polkit-agent-he", {"7": key})
    fake.process(12, "polkit-agent-he")
    fake.process(13, "brave", {"9": key})
    locks = tmp_path / "locks"
    locks.write_text(
        f"1: FLOCK ADVISORY WRITE 11 {k} 0 EOF\n"
        f"1: -> FLOCK ADVISORY WRITE 12 {k} 0 EOF\n"
    )
    rc, out, _ = run(["--locks", str(locks)], capsys)
    assert rc == 0
    data = json.loads(out)
    assert set(data) == {"holders", "waiters", "openers"}
    assert [(h["pid"], h["comm"], h["hidraw"]) for h in data["holders"]] == [
        (11, "polkit-agent-he", str(key))
    ]
    assert [(w["pid"], w["hidraw"]) for w in data["waiters"]] == [(12, str(key))]
    assert all(isinstance(e["ageMs"], int) for e in data["holders"] + data["waiters"])
    assert sorted((o["pid"], o["locked"]) for o in data["openers"]) == [
        (11, True),
        (13, False),
    ]


def test_unreadable_locks_file_reports_error(
    fake: FakeSystem, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out, _ = run(["--locks", "/nonexistent/locks"], capsys)
    assert rc == 1
    data = json.loads(out)
    assert data["holders"] == []
    assert "error" in data


def test_process_age_parses_a_command_name_with_spaces_and_parens(
    fake: FakeSystem,
) -> None:
    fake.process(21, "a (b) c", start_ticks=250)
    assert status.process_age_ms(21, now_ms=10_000, ticks=100) == 10_000 - 2_500
    assert status.process_age_ms(22, now_ms=10_000, ticks=100) is None
