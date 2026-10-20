from __future__ import annotations

import os
import socket
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from seat_policy import make_policy
from test_seat_policy import roster

if TYPE_CHECKING:
    from collections.abc import Callable

REPO = Path(__file__).resolve().parent.parent


def test_bootstrap_rejects_mismatched_helper_before_command(tmp_path: Path) -> None:
    from seat_profiles import RemoteProfile
    from seat_remote import bootstrap_request

    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    request = bootstrap_request(RemoteProfile.for_job(job), ["touch", str(tmp_path / "ran")], "a" * 32, setup=False, expected_capability="wrong")
    done = subprocess.run([str(REPO / "bin/ssh-seat-remote"), "--seat-bootstrap"], input=request, capture_output=True, env=dict(os.environ), timeout=3, check=False)
    assert done.returncode != 0
    assert done.stdout == b""
    assert not (tmp_path / "ran").exists()


def test_bootstrap_ready_precedes_command_and_eof_cancels(tmp_path: Path) -> None:
    from seat_profiles import RemoteProfile
    from seat_remote import bootstrap_request, readiness

    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(tmp_path / "forwarded"))
    listener.listen()
    process = subprocess.Popen([str(REPO / "bin/ssh-seat-remote"), "--seat-bootstrap"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "SSH_AUTH_SOCK": str(tmp_path / "forwarded")})
    assert process.stdin is not None
    assert process.stdout is not None
    try:
        process.stdin.write(bootstrap_request(RemoteProfile.for_job(job), ["touch", str(tmp_path / "ran")], "a" * 32, setup=False))
        process.stdin.flush()
        expected = readiness("a" * 32)
        assert process.stdout.read(len(expected)) == expected
        assert not (tmp_path / "ran").exists()
        process.stdin.close()
        assert process.wait(timeout=3) != 0
        assert not (tmp_path / "ran").exists()
    finally:
        listener.close()
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.mark.parametrize("mode", ["cancel", "expiry", "missing-ready", "wrong-ready"])
def test_transport_cleans_owned_outer_before_turn_close(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    import procs
    import seat_remote

    events: list[str] = []
    pids: list[int] = []

    class Turn:
        def __init__(self, policy: object, pid: int, start: int) -> None:
            pids.append(pid)
            self.pid: int = pid
            self.start: int = start

        def admit(self, cancelled: Callable[[], bool]) -> bool:
            events.append("admit")
            return True

        def interrupted(self, cancelled: Callable[[], bool]) -> bool:
            return cancelled()

        def close(self) -> None:
            entry = procs.stat(self.pid)
            assert entry is None or entry.state == "Z"
            events.append("close")

    monkeypatch.setattr(seat_remote, "OuterTurn", Turn)
    stub = tmp_path / "ssh"
    stub.write_text("#!/usr/bin/python3 -I\nimport os,time\n" + ("os.write(1,b'wrong')\n" if mode == "wrong-ready" else "") + "time.sleep(5)\n")
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", str(stub))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", str(REPO / "bin/ssh-seat-remote"))
    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy", ttl="1s")
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    began = time.monotonic()
    with pytest.raises((InterruptedError, RuntimeError)):
        seat_remote.SeatTransport().start(job, ["true"], runtime / "agent", runtime, dict(os.environ), lambda: mode == "cancel" and time.monotonic() - began > 0.1)
    assert events == ["admit", "close"]
    assert time.monotonic() - began < 2
    assert all(procs.stat(pid) is None for pid in pids)


def test_outer_stderr_is_nonterminal_for_terminal_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import pty

    from test_seat_prompt_context import unlocked

    unlocked(monkeypatch, tmp_path)
    marker = tmp_path / "terminal"
    stub = tmp_path / "ssh"
    stub.write_text(f'#!/usr/bin/python3 -I\nimport os\nopen({str(marker)!r},"w").write(str(os.isatty(2)))\nos.write(2,b"outer diagnostic\\n")\nos.write(1,b"wrong")\n')
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", str(stub))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", str(REPO / "bin/ssh-seat-remote"))
    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    master, slave = pty.openpty()
    saved = os.dup(2)
    try:
        os.dup2(slave, 2)
        from seat_remote import SeatTransport
        with pytest.raises(RuntimeError, match="readiness/capability mismatch"):
            SeatTransport().start(job, ["true"], runtime / "agent", runtime, dict(os.environ), lambda: False)
    finally:
        os.dup2(saved, 2)
        os.close(saved)
        os.close(slave)
    try:
        assert marker.read_text() == "False"
        assert b"outer diagnostic" in os.read(master, 4096)
    finally:
        os.close(master)


@pytest.mark.parametrize("failure", ["startup", "exit"])
def test_outer_relay_failure_cleans_child_before_turn_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    import signal

    import diagnostics
    import procs
    import seat_remote
    from seat_supervisor import OwnedProcess
    from test_seat_prompt_context import unlocked
    from turns import TurnList

    unlocked(monkeypatch, tmp_path)
    owners: list[OwnedProcess] = []
    relays: list[diagnostics.DiagnosticRelay] = []
    original_record = OwnedProcess.record

    def record(process: subprocess.Popen[bytes]) -> OwnedProcess:
        owner = original_record(process)
        owners.append(owner)
        return owner

    def broken_relay(source: int) -> diagnostics.DiagnosticRelay:
        if failure == "startup":
            raise OSError("relay creation refused")
        relay = diagnostics.DiagnosticRelay(source)
        relays.append(relay)
        os.kill(relay.process.pid, signal.SIGKILL)
        return relay

    monkeypatch.setattr(seat_remote.OwnedProcess, "record", record)
    monkeypatch.setattr(seat_remote, "DiagnosticRelay", broken_relay)
    stub = tmp_path / "ssh"
    stub.write_text('#!/usr/bin/python3 -I\nimport time\ntime.sleep(30)\n')
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_SSH", str(stub))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SEAT_REMOTE", str(REPO / "bin/ssh-seat-remote"))
    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    began = time.monotonic()
    transport = seat_remote.SeatTransport()
    try:
        with pytest.raises((OSError, InterruptedError)):
            transport.start(job, ["true"], runtime / "agent", runtime, dict(os.environ), lambda: False)
    finally:
        transport.close()
    assert time.monotonic() - began < 1
    assert len(owners) == 1
    assert all(procs.stat(owner.process.pid) is None for owner in owners)
    assert all(procs.stat(relay.process.pid) is None for relay in relays)
    assert TurnList().entries() == []
