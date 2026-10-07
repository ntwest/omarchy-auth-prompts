"""auth-turn CLI: register, mark, wait, release, list, self-test (run as a program, in test mode)."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import turns

if TYPE_CHECKING:
    import pytest

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, check=False, timeout=30)


def test_register_list_mark_wait_release(tmp_path: Path) -> None:
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec true").stdout.strip()
    assert seq.isdigit()
    assert (tmp_path / "rt/turns" / f"{seq}.json").exists()       # the test runtime, not /run/user
    listed = json.loads(run("list", "--json").stdout)
    assert [e["seq"] for e in listed["entries"]] == [int(seq)]
    assert (listed["polkit_busy"], listed["externals"]) == (False, [])
    assert run("mark", seq, "--state", "active").returncode == 0
    assert run("wait", seq, "--timeout", "1").returncode == 0
    assert run("release", seq).returncode == 0
    assert json.loads(run("list", "--json").stdout)["entries"] == []
    assert run("wait", seq, "--timeout", "1").returncode == 1       # gone


def test_wait_times_out_behind_another(tmp_path: Path) -> None:
    pid = str(os.getpid())
    run("register", "--kind", "ssh", "--pid", pid, "--label", "root@h")
    seq = run("register", "--kind", "pkexec", "--pid", pid, "--label", "pkexec true").stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert "waiting for another authentication to finish: root@h" in done.stderr
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert logged["kind"] == "pkexec-turn-timeout"


def test_version_self_test_and_usage() -> None:
    assert run("--version").stdout == "dev\n"
    done = run("self-test")
    assert (done.returncode, done.stdout) == (0, "ok\n")
    assert run().returncode == 2
    assert run("frobnicate").returncode == 2


def test_ssh_gate_outside_ssh_exits_one_at_once() -> None:
    done = run("ssh-gate", "a@b", "b", "22")
    assert (done.returncode, done.stdout, done.stderr) == (1, "", "")


def test_list_by_place_with_polkit_entries(tmp_path: Path) -> None:
    tl = turns.TurnList()
    s = tl.register("ssh", os.getpid(), "ntw@office-tower-omarchy", "claude (pid 4711) in foot")
    tl.update(s["seq"], state="active")
    tl.register_polkit(os.getpid(), "Authorize running '/usr/bin/true'", "", agent=(1, 1), token="auth-1", limit=60)
    out = run("list").stdout.splitlines()
    assert out == ["1 ssh    active   SSH login to ntw@office-tower-omarchy — claude (pid 4711) in foot",
                   "2 polkit waiting  Authorize running '/usr/bin/true'"]


def test_wait_names_the_polkit_request_it_waits_for(tmp_path: Path) -> None:
    tl = turns.TurnList()
    tl.register_polkit(os.getpid(), "Authorize running '/usr/bin/true'", "", agent=(1, 1), token="auth-1", limit=60)
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x").stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert "waiting for another authentication to finish: Authorize running '/usr/bin/true'" in done.stderr


def test_wait_notifies_and_a_click_cancels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = tmp_path / "notify.log"
    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\necho 12\n')
    (tmp_path / "notify").chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
    tl = turns.TurnList()
    tl.register("ssh", os.getpid(), "root@h", "claude (pid 1)")
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x").stdout.strip()
    waiter = subprocess.Popen([str(BIN), "wait", seq, "--timeout", "30"], stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 10
    while not sent.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    args = sent.read_text().splitlines()
    assert args[:5] == ["--app-name", "omarchy-action", "-p", "-u", "critical"]
    assert args[5].startswith("Authorization waiting · 2nd in line · auth-")
    start = args[args.index("--start") + 1]
    assert run("cancel", "--seq", seq, "--start", start).returncode == 0
    assert waiter.wait(timeout=10) == 130
    assert waiter.stderr is not None
    assert "pkexec-queued: cancelled" in waiter.stderr.read()
    assert not (tmp_path / "state/events.log").exists() or "timeout" not in (tmp_path / "state/events.log").read_text()
    assert json.loads(run("list", "--json").stdout)["entries"][0]["label"] == "root@h"   # the cancelled entry is gone
