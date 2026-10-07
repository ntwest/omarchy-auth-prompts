"""watchdog: hold the turn through key use and prompts, release after, kill a stuck login."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import procs
import pytest
import turns
import watchdog
from watchdog import Observation, Timings, WatchState, decide

if TYPE_CHECKING:
    from conftest import FakeSystem

T = Timings(grace=10, idle=2, cap=600, kill_cap=180, poll=0.1)


def obs(alive: bool = True, helper: bool = False, prompt: bool = False) -> Observation:
    return Observation(ssh_alive=alive, helpers=(9,) if helper else (), prompt_open=prompt)


def drive(s: WatchState, phases: list[tuple[float, Observation]], step: float = 0.1) -> tuple[str, float]:
    """Feed observations every `step` seconds; each phase lasts until its end time."""
    now = s.last_tick if s.last_tick is not None else s.started
    for end, o in phases:
        while now < end - 1e-9:
            now = round(now + step, 6)
            action = decide(s, o, now, T)
            if action != "wait":
                return action, now
    return "wait", now


def test_release_when_ssh_exits() -> None:
    assert decide(WatchState(started=0), obs(alive=False), 0.1, T) == "release"


def test_release_two_seconds_after_the_last_helper() -> None:
    action, at = drive(WatchState(started=0), [(1, obs(helper=True)), (10, obs())])
    assert action == "release"
    assert at == pytest.approx(3.0)


def test_grace_without_a_helper() -> None:
    action, at = drive(WatchState(started=0), [(30, obs())])
    assert action == "release"
    assert at == pytest.approx(10.0)


def test_helper_prompt_helper_keeps_the_turn() -> None:
    # Signature without PIN fails (helper #1), the PIN is typed slowly in the dialog or the
    # terminal (no helper), the signature with PIN (helper #2), then the session.
    s = WatchState(started=0)
    action, _ = drive(s, [(1, obs(helper=True)), (60, obs(prompt=True)), (61, obs(helper=True))])
    assert action == "wait"
    action, at = drive(s, [(100, obs())])
    assert action == "release"
    assert at == pytest.approx(63.0)


def test_grace_paused_while_a_prompt_is_open() -> None:
    s = WatchState(started=0)                    # a host-key question answered after 5 minutes
    action, _ = drive(s, [(5, obs()), (305, obs(prompt=True))])
    assert action == "wait"
    action, at = drive(s, [(400, obs())])
    assert action == "release"
    assert at == pytest.approx(310.0)            # 5 s of grace before, 5 s after


def test_absolute_cap_releases_an_abandoned_question() -> None:
    action, at = drive(WatchState(started=0), [(700, obs(prompt=True))], step=1)
    assert action == "release"
    assert at == pytest.approx(600.0)


def test_kill_cap_counts_from_the_first_helper() -> None:
    action, at = drive(WatchState(started=0), [(50, obs(prompt=True)), (400, obs(helper=True))], step=1)
    assert action == "kill"
    assert at == pytest.approx(231.0)            # the slow host-key answer does not count


def test_kill_cap_paused_while_the_pin_is_typed() -> None:
    s = WatchState(started=0)
    action, _ = drive(s, [(1, obs(helper=True)), (200, obs(prompt=True)), (370, obs(helper=True))], step=1)
    assert action == "wait"                      # 170 s of key time
    action, at = drive(s, [(400, obs(helper=True))], step=1)
    assert action == "kill"
    assert at == pytest.approx(380.0)


def test_timings_from_test_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1.5")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_KILL_CAP", "garbage")
    t = Timings.current()
    assert t.grace == 1.5
    assert t.kill_cap == 180


def test_observe_terminal_and_askpass_prompts(fake: FakeSystem) -> None:
    fake.process(500, "ssh", start_ticks=7, wchan="wait_woken")
    assert watchdog.observe(procs.scan(), 500, 7) == Observation(True, (), True)
    fake.process(500, "ssh", start_ticks=7, wchan="anon_pipe_read")
    fake.process(501, "omarchy-ssh-askpass", ppid=500)
    assert watchdog.observe(procs.scan(), 500, 7) == Observation(True, (), True)
    assert watchdog.observe(procs.scan(), 500, 8).ssh_alive is False    # pid reused


def test_observe_proxycommand_child_is_not_a_prompt(fake: FakeSystem) -> None:
    fake.process(510, "ssh", start_ticks=7, wchan="poll_schedule_timeout.constprop.0")
    fake.process(511, "socat", ppid=510)                                 # ProxyCommand
    fake.process(512, "ssh", ppid=510)                                   # ProxyJump's inner ssh
    fake.process(513, "ssh-sk-helper", ppid=512)
    fake.process(514, "ssh-sk-helper", ppid=510, state="Z")
    assert watchdog.observe(procs.scan(), 510, 7) == Observation(True, (513,), False)
    fake.process(510, "ssh", start_ticks=7, wchan="0")                   # wchan hidden: trust the child
    assert watchdog.observe(procs.scan(), 510, 7).prompt_open


@pytest.mark.xdist_group("timing")
def test_run_kills_a_stuck_login(tmp_path: Path) -> None:
    # A real "ssh" whose real child is named ssh-sk-helper (a copy of sleep under that name).
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy("/usr/bin/sleep", bindir / "ssh-sk-helper")
    shutil.copy("/usr/bin/bash", bindir / "ssh")
    ssh = subprocess.Popen([str(bindir / "ssh"), "-c", f"{bindir}/ssh-sk-helper 60; sleep 60"])
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            table = procs.scan()
            if any(p.comm == "ssh-sk-helper" for c in table.descendants(ssh.pid) if (p := table.live(c))):
                break
            time.sleep(0.02)
        me = procs.stat(ssh.pid)
        assert me is not None
        tl = turns.TurnList()
        entry = tl.register("ssh", ssh.pid, "root@h", "test (pid 1)")
        t = Timings(grace=10, idle=2, cap=600, kill_cap=0.3, poll=0.05)
        assert watchdog.run(tl, entry["seq"], ssh.pid, me.start, t) == "kill"
        assert ssh.wait(timeout=5) != 0
        assert tl.live() == []
        logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
        assert logged["kind"] == "ssh-hard-cap"
    finally:
        if ssh.poll() is None:
            os.kill(ssh.pid, 9)


def test_run_removes_the_entry_when_it_crashes(monkeypatch: pytest.MonkeyPatch) -> None:
    tl = turns.TurnList()
    entry = tl.register("ssh", os.getpid(), "root@h", "test")
    me = procs.stat(os.getpid())
    assert me is not None

    def broken(table: procs.Table, pid: int, start: int) -> Observation:
        raise RuntimeError("broken")

    monkeypatch.setattr(watchdog, "observe", broken)
    with pytest.raises(RuntimeError):
        watchdog.run(tl, entry["seq"], os.getpid(), me.start, T)
    assert tl.live() == []


def _tcp(fake: FakeSystem, st: str, inode: int) -> None:
    net = fake.proc / "net"
    net.mkdir(exist_ok=True)
    row = f"   0: 0100007F:9C40 0200007F:0016 {st} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 0 10 0"
    (net / "tcp").write_text("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" + row + "\n")
    (net / "tcp6").write_text("header\n")


def test_connect_in_wait_woken_is_not_a_prompt(fake: FakeSystem) -> None:
    _tcp(fake, "02", 4242)                                               # SYN_SENT
    fake.process(520, "ssh", start_ticks=7, wchan="wait_woken", fds={"3": "socket:[4242]"})
    assert watchdog.observe(procs.scan(), 520, 7) == Observation(True, (), False)
    s = WatchState(started=0)
    action, at = drive(s, [(30, obs())])
    assert (action, at) == ("release", pytest.approx(10.0))


def test_terminal_read_with_an_established_socket_is_a_prompt(fake: FakeSystem) -> None:
    _tcp(fake, "01", 4242)                                               # ESTABLISHED
    fake.process(521, "ssh", start_ticks=7, wchan="wait_woken", fds={"3": "socket:[4242]"})
    assert watchdog.observe(procs.scan(), 521, 7).prompt_open


def test_running_ssh_with_a_proxy_child_is_not_a_prompt(fake: FakeSystem) -> None:
    fake.process(530, "ssh", start_ticks=7, state="R", wchan="0")
    fake.process(531, "socat", ppid=530)
    assert not watchdog.observe(procs.scan(), 530, 7).prompt_open
    fake.process(530, "ssh", start_ticks=7, state="S", wchan="0")
    fake.process(532, "omarchy-ssh-askpass", ppid=530)
    assert watchdog.observe(procs.scan(), 530, 7).prompt_open


def test_proxyjump_inner_ssh_prompt_holds_the_turn(fake: FakeSystem) -> None:
    # ssh -J: the jump host's PIN is asked by the inner `ssh -W`, through its own askpass child.
    fake.process(600, "ssh", start_ticks=7, wchan="poll_schedule_timeout.constprop.0")
    fake.process(601, "ssh", ppid=600, wchan="anon_pipe_read")
    fake.process(602, "omarchy-ssh-askpass", ppid=601)
    o = watchdog.observe(procs.scan(), 600, 7)
    assert o == Observation(True, (), True)
    s = WatchState(started=0)
    action, _ = drive(s, [(1, obs(helper=True)), (30, o)])              # helper #1 ended, PIN typed
    assert action == "wait"
    fake.process(601, "ssh", ppid=600, wchan="n_tty_read")              # or in the inner's terminal
    (fake.proc / "602").rename(fake.proc / "gone-602")
    assert watchdog.observe(procs.scan(), 600, 7).prompt_open


def test_proxycommand_descendants_are_not_prompts(fake: FakeSystem) -> None:
    fake.process(610, "ssh", start_ticks=7, wchan="poll_schedule_timeout.constprop.0")
    fake.process(611, "sh", ppid=610, wchan="anon_pipe_read")            # ProxyCommand shell
    fake.process(612, "socat", ppid=611)
    assert not watchdog.observe(procs.scan(), 610, 7).prompt_open


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_signalled_watchdog_removes_the_entry(monkeypatch: pytest.MonkeyPatch, sig: signal.Signals) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "60")
    ssh = subprocess.Popen(["sleep", "60"])
    wd: subprocess.Popen[bytes] | None = None
    try:
        me = procs.stat(ssh.pid)
        assert me is not None
        tl = turns.TurnList()
        entry = tl.register("ssh", ssh.pid, "root@h", "test")
        wd = subprocess.Popen(["/usr/bin/python3", "-I", str(Path(__file__).resolve().parent.parent / "bin/auth-turn"),
                               "watchdog", str(entry["seq"]), str(ssh.pid), str(me.start)])
        time.sleep(0.5)                                  # into its poll loop
        assert wd.poll() is None
        assert [e["seq"] for e in tl.live()] == [entry["seq"]]
        wd.send_signal(sig)
        assert wd.wait(timeout=5) != 0
        assert tl.live() == []
    finally:
        for p in (wd, ssh):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()
