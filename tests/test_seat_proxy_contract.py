"""The auth-turn command line exactly as remote-approval's seat key service calls it.

remote-approval `crates/seat-agent-proxy/src/queue.rs` runs `~/.local/bin/auth-turn` with these
argv shapes and reads only what is asserted here: `register` prints the seq alone on stdout and
exits 0; `wait SEQ --timeout <whole seconds>` exits 0 when the turn is ready and non-zero when it
is not; `release SEQ` frees the turn. Changing any of these breaks SSH logins and approvals on
every seat. Change the Rust side in the same rollout, or keep this test passing.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BIN), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )


def register(label: str) -> subprocess.CompletedProcess[str]:
    return run("register", "--kind", "ssh", "--pid", str(os.getpid()), "--label", label)


def entries() -> list[int]:
    return [e["seq"] for e in json.loads(run("list", "--json").stdout)["entries"]]


def test_register_prints_only_the_seq() -> None:
    done = register("seat: ntw@omarchy-legion-laptop")
    assert done.returncode == 0
    assert done.stdout.endswith("\n")
    assert done.stdout.strip().isdigit()
    assert done.stdout.strip() == done.stdout[:-1]


def test_ready_turn_waits_with_whole_seconds_then_releases() -> None:
    seq = register("seat: approval").stdout.strip()
    assert run("wait", seq, "--timeout", "1").returncode == 0
    assert run("release", seq).returncode == 0
    assert int(seq) not in entries()


def test_wait_behind_another_turn_fails_and_drops_the_entry() -> None:
    first = register("ssh: root@omarchy-basement").stdout.strip()
    second = register("seat: approval").stdout.strip()
    done = run("wait", second, "--timeout", "1")
    assert done.returncode != 0
    assert (
        int(second) not in entries()
    )  # the proxy relies on a timed-out wait dropping its entry
    run("release", first)


def test_release_of_a_gone_turn_is_harmless() -> None:
    seq = register("seat: approval").stdout.strip()
    run("release", seq)
    done = run("release", seq)
    assert done.returncode in (
        0,
        1,
    )  # the proxy ignores the status; it must not hang or crash
    assert "Traceback" not in done.stderr
