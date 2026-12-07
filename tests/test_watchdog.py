"""watchdog: hold the turn through key use and prompts, release after, kill a stuck login."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, final

import pytest

from authprompts.base import procs
from authprompts.ssh import watchdog
from authprompts.ssh.watchdog import Observation, Timings, WatchState, decide
from authprompts.turns import keys, turns

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from conftest import FakeSystem

T = Timings(grace=10, idle=2, cap=600, kill_cap=180, poll=0.1)


def obs(
    alive: bool = True,
    helper: bool = False,
    prompt: bool = False,
    connecting: bool = False,
) -> Observation:
    return Observation(
        ssh_alive=alive,
        helpers=(9,) if helper else (),
        prompt_open=prompt,
        connecting=connecting,
    )


def drive(
    s: WatchState, phases: list[tuple[float, Observation]], step: float = 0.1
) -> tuple[str, float]:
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
    action, _ = drive(
        s, [(1, obs(helper=True)), (60, obs(prompt=True)), (61, obs(helper=True))]
    )
    assert action == "wait"
    action, at = drive(s, [(100, obs())])
    assert action == "release"
    assert at == pytest.approx(63.0)


def test_grace_paused_while_a_prompt_is_open() -> None:
    s = WatchState(started=0)  # a host-key question answered after 5 minutes
    action, _ = drive(s, [(5, obs()), (305, obs(prompt=True))])
    assert action == "wait"
    action, at = drive(s, [(400, obs())])
    assert action == "release"
    assert at == pytest.approx(310.0)  # 5 s of grace before, 5 s after


def test_absolute_cap_releases_an_abandoned_question() -> None:
    action, at = drive(WatchState(started=0), [(700, obs(prompt=True))], step=1)
    assert action == "release"
    assert at == pytest.approx(600.0)


def test_kill_cap_counts_from_the_first_helper() -> None:
    action, at = drive(
        WatchState(started=0), [(50, obs(prompt=True)), (400, obs(helper=True))], step=1
    )
    assert action == "kill"
    assert at == pytest.approx(231.0)  # the slow host-key answer does not count


def test_kill_cap_paused_while_the_pin_is_typed() -> None:
    s = WatchState(started=0)
    action, _ = drive(
        s,
        [(1, obs(helper=True)), (200, obs(prompt=True)), (370, obs(helper=True))],
        step=1,
    )
    assert action == "wait"  # 170 s of key time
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
    assert watchdog.observe(procs.scan(), 500, 8).ssh_alive is False  # pid reused


def test_observe_proxycommand_child_is_not_a_prompt(fake: FakeSystem) -> None:
    fake.process(510, "ssh", start_ticks=7, wchan="poll_schedule_timeout.constprop.0")
    fake.process(511, "socat", ppid=510)  # ProxyCommand
    fake.process(512, "ssh", ppid=510)  # ProxyJump's inner ssh
    fake.process(513, "ssh-sk-helper", ppid=512)
    fake.process(514, "ssh-sk-helper", ppid=510, state="Z")
    assert watchdog.observe(procs.scan(), 510, 7) == Observation(True, (513,), False)
    fake.process(510, "ssh", start_ticks=7, wchan="0")  # wchan hidden: trust the child
    assert watchdog.observe(procs.scan(), 510, 7).prompt_open


@pytest.mark.xdist_group("timing")
def test_run_kills_a_stuck_login(tmp_path: Path) -> None:
    # A real "ssh" whose real child is named ssh-sk-helper (a copy of sleep under that name).
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy("/usr/bin/sleep", bindir / "ssh-sk-helper")
    shutil.copy("/usr/bin/bash", bindir / "ssh")
    ssh = subprocess.Popen(
        [str(bindir / "ssh"), "-c", f"{bindir}/ssh-sk-helper 60; sleep 60"]
    )
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            table = procs.scan()
            if any(
                p.comm == "ssh-sk-helper"
                for c in table.descendants(ssh.pid)
                if (p := table.live(c))
            ):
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
        logged = json.loads(
            (tmp_path / "state/events.log").read_text().splitlines()[-1]
        )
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
    (net / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        + row
        + "\n"
    )
    (net / "tcp6").write_text("header\n")


def test_a_connect_is_not_a_prompt_but_pauses_the_grace(fake: FakeSystem) -> None:
    _tcp(fake, "02", 4242)  # SYN_SENT
    fake.process(
        520, "ssh", start_ticks=7, wchan="wait_woken", fds={"3": "socket:[4242]"}
    )
    assert watchdog.observe(procs.scan(), 520, 7) == Observation(
        True, (), False, connecting=True
    )
    s = WatchState(started=0)
    connect = Observation(
        ssh_alive=True, helpers=(), prompt_open=False, connecting=True
    )
    action, _ = drive(s, [(2, obs()), (40, connect)])  # a slow tailnet wake-up
    assert action == "wait"
    action, at = drive(s, [(100, obs())])
    assert (action, at) == ("release", pytest.approx(48.0))  # 2 s before, 8 s after
    action, at = drive(WatchState(started=0), [(700, connect)], step=1)
    assert (action, at) == ("release", pytest.approx(600.0))  # within the cap


def test_connecting_ssh_never_posts_status(monkeypatch: pytest.MonkeyPatch) -> None:
    tl = turns.TurnList()
    entry = tl.register(
        "ssh", os.getpid(), "ntw@omarchy-basement", "herdr (pid 67883) in foot"
    )
    assert tl.update(entry["seq"], token="auth-1234")
    script = iter([obs(connecting=True), obs(prompt=True), obs(alive=False)])
    posted: list[tuple[float, str, str]] = []
    closed: list[bool] = []
    times = iter([0.0, 2.0, 2.1, 3.0, 3.1, 4.0, 4.1])

    class Notice:
        def __init__(self, token: str, **kwargs: object) -> None:
            assert token == "auth-1234"
            assert kwargs

        def update(self, waited: float, summary: str, body: str) -> None:
            posted.append((waited, summary, body))

        def close(self, *, wait: bool = True) -> None:
            closed.append(wait)

    def observed(table: procs.Table, pid: int, start: int) -> Observation:
        return next(script)

    def no_takers() -> list[turns.KeyBusy]:
        return []

    monkeypatch.setattr(watchdog, "observe", observed)
    monkeypatch.setattr(watchdog.notices, "ConnectionNotice", Notice)
    assert (
        watchdog.run(
            tl,
            entry["seq"],
            os.getpid(),
            1,
            Timings(grace=1.0),
            clock=lambda: next(times),
            sleep=lambda _: None,
            taken=no_takers,
            watch=FakeWatch(),
        )
        == "release"
    )
    assert posted == []
    assert closed == []


def test_terminal_read_with_an_established_socket_is_a_prompt(fake: FakeSystem) -> None:
    _tcp(fake, "01", 4242)  # ESTABLISHED
    fake.process(
        521, "ssh", start_ticks=7, wchan="wait_woken", fds={"3": "socket:[4242]"}
    )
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
    action, _ = drive(s, [(1, obs(helper=True)), (30, o)])  # helper #1 ended, PIN typed
    assert action == "wait"
    fake.process(601, "ssh", ppid=600, wchan="n_tty_read")  # or in the inner's terminal
    (fake.proc / "602").rename(fake.proc / "gone-602")
    assert watchdog.observe(procs.scan(), 600, 7).prompt_open


def test_proxycommand_descendants_are_not_prompts(fake: FakeSystem) -> None:
    fake.process(610, "ssh", start_ticks=7, wchan="poll_schedule_timeout.constprop.0")
    fake.process(611, "sh", ppid=610, wchan="anon_pipe_read")  # ProxyCommand shell
    fake.process(612, "socat", ppid=611)
    assert not watchdog.observe(procs.scan(), 610, 7).prompt_open


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_signalled_watchdog_removes_the_entry(
    monkeypatch: pytest.MonkeyPatch, sig: signal.Signals
) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "60")
    ssh = subprocess.Popen(["sleep", "60"])
    wd: subprocess.Popen[bytes] | None = None
    try:
        me = procs.stat(ssh.pid)
        assert me is not None
        tl = turns.TurnList()
        entry = tl.register("ssh", ssh.pid, "root@h", "test")
        wd = subprocess.Popen(
            [
                "/usr/bin/python3",
                "-I",
                str(Path(__file__).resolve().parent.parent / "bin/auth-turn"),
                "watchdog",
                str(entry["seq"]),
                str(ssh.pid),
                str(me.start),
            ]
        )
        time.sleep(0.5)  # into its poll loop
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


@final
class FakeWatch:
    """The waiter run() sleeps on: no sleeping; `wakes` is what each wait() answers (then False)."""

    def __init__(self, wakes: tuple[bool, ...] = ()) -> None:
        self.wakes = list(wakes)
        self.waits = 0
        self.closed = False

    def ensure(self, paths: Iterable[str]) -> None:
        pass

    def wait(self, timeout: float) -> bool:
        self.waits += 1
        return self.wakes.pop(0) if self.wakes else False

    def close(self) -> None:
        self.closed = True


def test_an_inotify_open_scans_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """F21: the wake-up comes from the injected waiter; with a 1000 s scan period only it can trigger the second scan."""
    monkeypatch.setenv("OMARCHY_AUTH_TURN_KEY_SCAN", "1000")
    ssh = subprocess.Popen(["sleep", "60"], stderr=subprocess.DEVNULL)
    try:
        me = procs.stat(ssh.pid)
        assert me is not None
        tl = turns.TurnList()
        entry = tl.register("ssh", ssh.pid, "root@h", "test")
        scans: list[int] = []

        def taken() -> list[turns.KeyBusy]:
            scans.append(1)
            return (
                [turns.KeyBusy("Brave", "Brave (brave, pid 1)", browser=True)]
                if len(scans) > 1
                else []
            )

        watch = FakeWatch((True,))
        t = Timings(grace=30, idle=2, cap=600, kill_cap=180, poll=0.05)
        assert (
            watchdog.run(
                tl, entry["seq"], ssh.pid, me.start, t, taken=taken, watch=watch
            )
            == "taken"
        )
        assert scans == [1, 1]
        assert watch.waits == 1
        assert watch.closed
    finally:
        if ssh.poll() is None:
            ssh.kill()
        ssh.wait()


def test_a_prompt_after_the_first_helper_is_a_pin() -> None:
    s = WatchState(started=0)
    drive(s, [(1, obs(prompt=True))])  # a host-key question
    assert not s.asked_after_helper
    drive(s, [(2, obs(helper=True)), (5, obs(prompt=True))])  # helper #1, then the PIN
    assert s.asked_after_helper


def test_tell_writes_to_the_ssh_terminal_only(fake: FakeSystem, tmp_path: Path) -> None:
    tty = tmp_path / "tty"
    tty.write_text("")
    fake.process(700, "ssh", fds={"2": tty})
    watchdog.tell(700, "auth-turn: cancelled: security key taken by Brave")
    watchdog.tell(701, "nobody")  # gone: nothing, no error
    assert tty.read_text() == "auth-turn: cancelled: security key taken by Brave\n"


def test_run_records_itself_and_scans_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    tl = turns.TurnList()
    entry = tl.register("ssh", os.getpid(), "root@h", "test")
    me = procs.stat(os.getpid())
    assert me is not None
    seen: list[list[list[int]]] = []

    def taken() -> list[turns.KeyBusy]:
        e = tl.get(entry["seq"])
        assert e is not None
        assert e["kind"] == "ssh"
        seen.append(e.get("owners", []))
        return []

    t = Timings(grace=0.3, idle=2, cap=600, kill_cap=180, poll=0.05)
    assert (
        watchdog.run(tl, entry["seq"], os.getpid(), me.start, t, taken=taken)
        == "release"
    )
    assert seen
    assert seen[0] == [[os.getpid(), me.start]]
    assert tl.live() == []


@pytest.mark.xdist_group("timing")
def test_run_stops_the_login_when_another_program_takes_the_key(tmp_path: Path) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy("/usr/bin/bash", bindir / "ssh")
    ssh = subprocess.Popen(
        [str(bindir / "ssh"), "-c", "sleep 60"], stderr=subprocess.PIPE
    )
    try:
        me = procs.stat(ssh.pid)
        assert me is not None
        tl = turns.TurnList()
        entry = tl.register("ssh", ssh.pid, "root@h", "test (pid 1)")
        t = Timings(grace=30, idle=2, cap=600, kill_cap=180, poll=0.05)

        def brave() -> list[turns.KeyBusy]:
            return [turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)]

        assert (
            watchdog.run(tl, entry["seq"], ssh.pid, me.start, t, taken=brave) == "taken"
        )
        assert ssh.wait(timeout=5) != 0
        assert ssh.stderr is not None
        assert b"auth-turn: cancelled: security key taken by Brave" in ssh.stderr.read()
        assert tl.live() == []
        logged = json.loads(
            (tmp_path / "state/events.log").read_text().splitlines()[-1]
        )
        assert (logged["kind"], logged["action"]) == (
            "ssh-taken",
            "SSH login to root@h",
        )
    finally:
        if ssh.poll() is None:
            os.kill(ssh.pid, 9)


def test_wrong_pin_check_inside_the_turn(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = tmp_path / "notify.log"
    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\n')
    (tmp_path / "notify").chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    fake.process(902, "ssh", start_ticks=777)
    fake.process(os.getpid(), "auth-turn", start_ticks=800)  # the watchdog
    tl = turns.TurnList()
    entry = tl.register("ssh", 902, "root@h", "claude (pid 1)")
    tl.update(
        entry["seq"],
        state="active",
        pin_retries=8,
        pin_plug="boot:1:7",
        add_owner=(os.getpid(), 800),
    )
    (fake.proc / "902" / "stat").unlink()  # the ssh ended after the PIN
    retries = [7]
    plugs = ["boot:1:7"]

    def reading() -> keys.Reading:
        e = tl.get(entry["seq"])
        assert e is not None
        assert e.get("checking") is True
        assert [x["seq"] for x in tl.live()] == [entry["seq"]]  # the turn is still held
        return keys.Reading("/dev/hidraw2", retries[0], "/sys/usb1/1-4", plugs[0])

    monkeypatch.setattr(keys, "single_device_reading", reading)
    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
    assert not sent.exists()
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert (logged["kind"], logged["action"]) == (
        "ssh-wrong-pin",
        "SSH login to root@h",
    )
    assert "7 tries left" in logged["detail"]
    retries[0], plugs[0] = 6, "boot:1:9"  # another key, or replugged
    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
    retries[0], plugs[0] = 8, "boot:1:7"  # no drop
    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
    time.sleep(0.3)
    assert not sent.exists()
    assert len((tmp_path / "state/events.log").read_text().splitlines()) == 1


def test_run_checks_the_pin_only_after_a_pin_was_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tl = turns.TurnList()
    entry = tl.register("ssh", os.getpid(), "root@h", "test")
    checked: list[int] = []
    for phases, expected in (
        ([obs(helper=True), obs(prompt=True), obs(alive=False)], [entry["seq"]]),
        ([obs(prompt=True), obs(helper=True), obs(alive=False)], []),
    ):
        checked.clear()
        script = iter(phases)

        def observe(
            table: procs.Table,
            pid: int,
            start: int,
            script: Iterator[Observation] = script,
        ) -> Observation:
            return next(script)

        def check(tl_: turns.TurnList, seq: int, label: str, requester: str) -> None:
            checked.append(seq)

        def none() -> list[turns.KeyBusy]:
            return []

        def no_sleep(_: float) -> None:
            pass

        monkeypatch.setattr(watchdog, "observe", observe)
        monkeypatch.setattr(watchdog, "wrong_pin_check", check)
        e = tl.register("ssh", os.getpid(), "root@h", "test") if not expected else entry
        assert (
            watchdog.run(
                tl,
                e["seq"],
                os.getpid(),
                1,
                T,
                sleep=no_sleep,
                taken=none,
                watch=FakeWatch(),
            )
            == "release"
        )
        assert checked == expected


def test_checking_is_set_while_the_ssh_still_runs_so_readers_keep_the_entry(
    fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan review F3: between the ssh's end and the check, another reader must not prune the entry."""
    fake.process(902, "ssh", start_ticks=777)
    fake.process(os.getpid(), "auth-turn", start_ticks=800)
    tl = turns.TurnList()
    entry = tl.register("ssh", 902, "root@h", "claude (pid 1)")
    tl.update(entry["seq"], state="active", pin_retries=8, pin_plug="boot:1:7")
    seen: list[bool] = []
    script = iter([obs(helper=True), obs(prompt=True), obs(alive=False)])

    def observe(table: procs.Table, pid: int, start: int) -> Observation:
        o = next(script)
        if not o.ssh_alive:
            (fake.proc / "902" / "stat").unlink()  # the ssh is gone ...
            seen.append(
                any(e["seq"] == entry["seq"] for e in tl.live())
            )  # ... a gate reads the list
        return o

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")

    def none() -> list[turns.KeyBusy]:
        return []

    def no_sleep(_: float) -> None:
        pass

    monkeypatch.setattr(watchdog, "observe", observe)
    monkeypatch.setattr(keys, "single_device_reading", reading)
    assert (
        watchdog.run(
            tl, entry["seq"], 902, 777, T, sleep=no_sleep, taken=none, watch=FakeWatch()
        )
        == "release"
    )
    assert seen == [True]  # it survived that read


def test_wrong_pin_check_never_reads_without_the_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tl = turns.TurnList()
    entry = tl.register("ssh", os.getpid(), "root@h", "x")
    tl.update(entry["seq"], pin_retries=8, pin_plug="p")
    tl.remove(entry["seq"])
    reads: list[int] = []

    def reading() -> keys.Reading:
        reads.append(1)
        return keys.Reading("/dev/hidraw2", 7, "/sys/usb1/1-4", "p")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "x")
    assert reads == []


def test_replug_reminder_at_three_tries_left(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F11 (spec): the reminder is added when the key has 3 or fewer tries left, not by a memory of wrong PINs."""
    sent = tmp_path / "notify.log"
    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\n')
    (tmp_path / "notify").chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    fake.process(902, "ssh", start_ticks=777)
    tl = turns.TurnList()
    entry = tl.register("ssh", 902, "root@h", "x")
    tl.update(entry["seq"], pin_retries=8, pin_plug="p")
    seen = [4]

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", seen[0], "/sys/usb1/1-4", "p")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    for left in (4, 3):
        seen[0] = left
        watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "x")
        assert not sent.exists()
        text = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])[
            "detail"
        ]
        assert f"{left} tries left" in text
        assert ("replug" in text.lower()) == (left <= 3)


def test_tell_survives_a_non_utf8_name(fake: FakeSystem, tmp_path: Path) -> None:
    tty = tmp_path / "tty"
    tty.write_text("")
    fake.process(700, "ssh", fds={"2": tty})
    watchdog.tell(700, "auth-turn: cancelled: security key taken by bad\udcffname")
    assert tty.read_bytes().startswith(
        b"auth-turn: cancelled: security key taken by bad"
    )


def test_a_failing_pin_check_is_recorded_and_the_turn_is_still_released(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tl = turns.TurnList()
    entry = tl.register("ssh", os.getpid(), "root@h", "test")

    def broken(tl_: turns.TurnList, seq: int, label: str, requester: str) -> None:
        raise RuntimeError("boom")

    def none() -> list[turns.KeyBusy]:
        return []

    script = iter([obs(helper=True), obs(prompt=True), obs(alive=False)])

    def observe(table: procs.Table, pid: int, start: int) -> Observation:
        return next(script)

    monkeypatch.setattr(watchdog, "observe", observe)
    monkeypatch.setattr(watchdog, "wrong_pin_check", broken)
    assert (
        watchdog.run(
            tl,
            entry["seq"],
            os.getpid(),
            1,
            T,
            sleep=lambda _: None,
            taken=none,
            watch=FakeWatch(),
        )
        == "release"
    )
    assert tl.live() == []
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert logged["kind"] == "ssh-wrong-pin-error"
    assert "boom" in logged["detail"]


FIDO_DESCRIPTOR = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])


def _scan_world(
    fake: FakeSystem, tmp_path: Path
) -> tuple[subprocess.Popen[bytes], turns.TurnList, int, Path]:
    """A real `sleep` standing in as the ssh, with fake /proc entries; the real key scan (no `taken`)."""
    node = fake.hidraw("hidraw2", FIDO_DESCRIPTOR)
    ssh = subprocess.Popen(["sleep", "60"], stderr=subprocess.DEVNULL)
    env = {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
    fake.process(
        ssh.pid,
        "ssh",
        start_ticks=777,
        uid=os.getuid(),
        env=env,
        wchan="poll_schedule_timeout",
    )
    fake.process(os.getpid(), "auth-turn", start_ticks=800, uid=os.getuid(), env=env)
    tl = turns.TurnList()
    entry = tl.register("ssh", ssh.pid, "root@h", "test")
    return ssh, tl, entry["seq"], node


@pytest.mark.parametrize("who", ["helper", "own child"])
def test_our_own_processes_holding_the_key_never_cancel(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_KEY_SCAN", "0")
    ssh, tl, seq, node = _scan_world(fake, tmp_path)
    try:
        env = {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
        parent = ssh.pid if who == "helper" else os.getpid()
        fake.process(
            4000, "fido2-token", ppid=parent, uid=os.getuid(), fds={"5": node}, env=env
        )
        t = Timings(grace=0.4, idle=2, cap=600, kill_cap=180, poll=0.05)
        assert (
            watchdog.run(tl, seq, ssh.pid, 777, t, taken=None, watch=FakeWatch())
            == "release"
        )
    finally:
        ssh.kill()
        ssh.wait()


@pytest.mark.xdist_group("timing")
def test_an_outside_program_holding_the_key_across_two_scans_cancels(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_KEY_SCAN", "0")
    ssh, tl, seq, node = _scan_world(fake, tmp_path)
    try:
        env = {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
        fake.process(4120, "brave", uid=os.getuid(), fds={"5": node}, env=env)
        tty = tmp_path / "tty"
        tty.write_text("")
        (fake.proc / str(ssh.pid) / "fd" / "2").symlink_to(tty)
        t = Timings(grace=30, idle=2, cap=600, kill_cap=180, poll=0.05)
        assert (
            watchdog.run(tl, seq, ssh.pid, 777, t, taken=None, watch=FakeWatch())
            == "taken"
        )
        logged = json.loads(
            (tmp_path / "state/events.log").read_text().splitlines()[-1]
        )
        assert logged["kind"] == "ssh-taken"
        assert "security key taken by Brave\n" in tty.read_text()
    finally:
        if ssh.poll() is None:
            ssh.kill()
        ssh.wait()
