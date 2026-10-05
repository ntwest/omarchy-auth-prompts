"""auth-turn CLI: register, mark, wait, release, list, self-test (run as a program, in test mode)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, check=False, timeout=30)


def test_register_list_mark_wait_release(tmp_path: Path) -> None:
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec true").stdout.strip()
    assert seq.isdigit()
    assert (tmp_path / "rt/turns" / f"{seq}.json").exists()       # the test runtime, not /run/user
    listed = json.loads(run("list", "--json").stdout)
    assert [e["seq"] for e in listed["entries"]] == [int(seq)]
    assert listed["polkit_busy"] is False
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
