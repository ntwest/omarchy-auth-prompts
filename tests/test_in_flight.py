"""tools/in_flight.py: the live steps' guard, by process name only (rereview N1)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools/in_flight.py"
NAMES = "pkexec polkit-agent-helper-1 polkit-agent-he omarchy-ssh-askpass auth-turn polkit-session"


pytestmark = pytest.mark.xdist_group("in_flight")


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Test mode: only processes carrying this runtime dir count, never the real desktop's or
    another test's."""
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_TEST", "1")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", str(runtime))
    return dict(os.environ)


def run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


def test_a_shell_that_only_mentions_the_names_is_nothing_in_flight(
    env: dict[str, str],
) -> None:
    shell = subprocess.Popen(["/usr/bin/bash", "-c", f"sleep 30 # {NAMES}"], env=env)
    try:
        done = run(env)
        assert (done.returncode, done.stdout) == (0, "nothing in flight\n")
        assert run(env, "companions").stdout == ""
    finally:
        shell.kill()
        shell.wait()


def test_a_process_with_the_names_in_argv_but_another_comm_is_nothing_in_flight(
    env: dict[str, str],
) -> None:
    """A long-lived python whose argv carries the names (what a `pgrep -f` pattern would match)."""
    other = subprocess.Popen(
        [
            "/usr/bin/python3",
            "-c",
            "import time; time.sleep(30)",
            "pkexec",
            "polkit-agent-helper-1",
            "auth-turn",
            "polkit-session",
        ],
        env=env,
    )
    try:
        for _ in range(50):  # until it has exec'd
            if "python3" in Path(f"/proc/{other.pid}/comm").read_text():
                break
            time.sleep(0.02)
        done = run(env)
        assert (done.returncode, done.stdout) == (0, "nothing in flight\n")
        assert run(env, "companions").stdout == ""
    finally:
        other.kill()
        other.wait()


def test_a_real_pkexec_and_a_companion_are_found(
    env: dict[str, str], tmp_path: Path
) -> None:
    pkexec = tmp_path / "pkexec"
    shutil.copy("/usr/bin/sleep", pkexec)
    companion = tmp_path / "auth-turn"
    companion.write_text("#!/bin/sh\nsleep 30\n")
    companion.chmod(0o755)
    children = [
        subprocess.Popen([str(pkexec), "30"], env=env),
        subprocess.Popen(
            [str(companion), "polkit-session"], env=env, start_new_session=True
        ),
    ]
    try:
        done = run(env)
        listed = run(env, "companions").stdout.split()
        for _ in range(100):  # until both have exec'd
            if done.returncode == 1 and listed:
                break
            done = run(env)
            listed = run(env, "companions").stdout.split()
        assert done.returncode == 1
        assert f"pkexec (pid {children[0].pid})" in done.stdout
        assert listed[0] == str(children[1].pid)
    finally:
        children[0].kill()
        os.killpg(children[1].pid, signal.SIGKILL)  # the script and its sleep
        for c in children:
            c.wait()
