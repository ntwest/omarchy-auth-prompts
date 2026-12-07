from __future__ import annotations

import os
import signal
import time
from pathlib import Path

import pytest

from authprompts.base import procs
from authprompts.base.diagnostics import DiagnosticRelay, emit


def test_diagnostics_deliver_complete_normal_lines(
    capfd: pytest.CaptureFixture[str],
) -> None:
    relay = DiagnosticRelay()
    relay.write("full requester, destination, key, seat, job and expiry")
    relay.close()
    relay.close()
    relay.check()
    assert (
        capfd.readouterr().err
        == "full requester, destination, key, seat, job and expiry\n"
    )
    assert relay.process.returncode == 0
    assert procs.stat(relay.process.pid) is None


def test_diagnostic_relay_death_is_detected_and_reaped() -> None:
    relay = DiagnosticRelay()
    try:
        os.kill(relay.process.pid, signal.SIGKILL)
        until = time.monotonic() + 1
        while (
            os.waitid(os.P_PID, relay.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is None
        ):
            assert time.monotonic() < until
            time.sleep(0.005)
        with pytest.raises(OSError, match="diagnostic relay failed"):
            relay.write("must fail")
    finally:
        relay.close()
    assert procs.stat(relay.process.pid) is None


def test_diagnostic_input_setup_failure_cleans_started_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from authprompts.base import diagnostics

    before = {
        entry.pid for entry in procs.scan().procs.values() if entry.ppid == os.getpid()
    }
    created: list[int] = []

    def broken_flags(fd: int, blocking: bool) -> None:
        created.extend(
            entry.pid
            for entry in procs.scan().procs.values()
            if entry.ppid == os.getpid() and entry.pid not in before
        )
        raise OSError("failed input setup")

    monkeypatch.setattr(diagnostics.os, "set_blocking", broken_flags)
    with pytest.raises(OSError, match="failed input setup"):
        DiagnosticRelay()
    after = {
        entry.pid for entry in procs.scan().procs.values() if entry.ppid == os.getpid()
    }
    assert len(created) == 1
    assert created[0] not in after
    assert after <= before


def test_emit_start_failure_returns_without_recursive_stderr_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from authprompts.base import diagnostics

    def unavailable() -> None:
        raise OSError("relay unavailable")

    monkeypatch.setattr(diagnostics, "DiagnosticRelay", unavailable)
    assert not emit("diagnostic")


def test_full_diagnostic_sink_keeps_writes_and_close_bounded() -> None:
    read_fd, write_fd = os.pipe()
    os.set_blocking(write_fd, False)
    try:
        while True:
            os.write(write_fd, b"x" * 4096)
    except BlockingIOError:
        os.set_blocking(write_fd, True)
    saved = os.dup(2)
    relay: DiagnosticRelay | None = None
    began = time.monotonic()
    try:
        os.dup2(write_fd, 2)
        relay = DiagnosticRelay()
        for _ in range(10000):
            relay.write("complete context " * 200)
        relay.close()
        assert emit("final cancellation diagnostic")
    finally:
        if relay is not None:
            relay.close()
        os.dup2(saved, 2)
        os.close(saved)
        os.close(read_fd)
        os.close(write_fd)
    assert time.monotonic() - began < 0.8
    assert relay is not None
    assert procs.stat(relay.process.pid) is None


def test_oversized_status_is_dropped_whole(capfd: pytest.CaptureFixture[str]) -> None:
    relay = DiagnosticRelay()
    try:
        relay.write("x" * 4096)
        relay.write("complete normal record")
    finally:
        relay.close()
    assert capfd.readouterr().err == "complete normal record\n"


@pytest.mark.parametrize("death", [signal.SIGTERM, signal.SIGKILL])
def test_relay_exits_after_caller_dies_with_full_sink(
    tmp_path: Path, death: signal.Signals
) -> None:
    import subprocess

    from authprompts.base import diagnostics

    marker = tmp_path / "relay"
    caller = (
        "import sys,time\nfrom pathlib import Path\n"
        f"sys.path.insert(0,{str(Path(diagnostics.__file__).resolve().parents[2])!r})\n"
        "from authprompts.base.diagnostics import DiagnosticRelay\nrelay=DiagnosticRelay()\n"
        "for _ in range(100): relay.write('x'*4000)\n"
        f"Path({str(marker)!r}).write_text(str(relay.process.pid))\n"
        "time.sleep(30)\n"
    )
    # A private subreaper harness can reap the orphan itself. No process-global
    # settings change in the pytest worker, and no unrelated process is adopted.
    harness = (
        "import ctypes,os,signal,subprocess,time\nfrom pathlib import Path\n"
        "assert ctypes.CDLL(None).prctl(36,1,0,0,0)==0\n"
        "read,write=os.pipe();os.set_blocking(write,False)\n"
        "try:\n while True: os.write(write,b'x'*4096)\n"
        "except BlockingIOError: os.set_blocking(write,True)\n"
        "unrelated=subprocess.Popen(['/usr/bin/sleep','30'],start_new_session=True)\n"
        f"caller=subprocess.Popen(['/usr/bin/python3','-I','-c',{caller!r}],stderr=write,start_new_session=True)\n"
        "relay=None;reaped=False\ntry:\n"
        " until=time.monotonic()+2\n"
        f" while not Path({str(marker)!r}).exists() and time.monotonic()<until: time.sleep(0.005)\n"
        f" relay=int(Path({str(marker)!r}).read_text())\n"
        f" os.kill(caller.pid,{int(death)});caller.wait(timeout=1)\n"
        " until=time.monotonic()+0.8\n"
        " while time.monotonic()<until:\n"
        "  if os.waitpid(relay,os.WNOHANG)[0]==relay: reaped=True;break\n"
        "  time.sleep(0.005)\n"
        " assert reaped,'relay survived caller death on full sink'\n"
        " assert unrelated.poll() is None\n assert os.get_blocking(write)\n"
        "finally:\n"
        " if caller.poll() is None: caller.kill();caller.wait()\n"
        " if relay is not None and not reaped: os.killpg(relay,signal.SIGKILL);os.waitpid(relay,0)\n"
        " unrelated.terminate();unrelated.wait();os.close(read);os.close(write)\n"
    )
    result = subprocess.run(
        ["/usr/bin/python3", "-I", "-c", harness],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stderr
