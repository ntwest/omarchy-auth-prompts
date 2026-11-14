"""gate: short circuits, sharing, ControlMaster by socket, label resolution, timeouts, fail-open."""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from typing import TYPE_CHECKING, Any

import gate
import keys
import pytest
import settings
import turns

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from conftest import FakeSystem

REAL_SERVER_UNREACHABLE = gate.server_unreachable
RESOLVED = {"user": "root", "hostname": "office-tower-omarchy", "port": "22"}


class Calls:
    """Stands in for the gate's side effects (resolve, watchdog, stopping ssh) and records them."""

    def __init__(self, resolved: dict[str, str] | None = None) -> None:
        self.log: list[str] = []
        self.resolved: dict[str, str] = dict(RESOLVED) if resolved is None else resolved
        self.stopped: list[int] = []
        self.unreachable: bool = False

    def server_unreachable(self, resolved: Mapping[str, str]) -> bool:
        del resolved
        return self.unreachable

    def resolve(self, argv: list[str]) -> dict[str, str]:
        self.log.append("resolve " + " ".join(argv))
        return self.resolved

    def spawn_watchdog(self, seq: int, ssh: object) -> None:
        self.log.append(f"watchdog {seq}")

    def stop_ssh(self, pid: int, start: int) -> None:
        assert start == 777
        self.stopped.append(pid)


def chain(fake: FakeSystem, argv: list[str], *, tty_nr: int = 0,
          env: Mapping[str, str] | None = None) -> None:
    """kitty > bash > ssh (pid 902) > sh > this test process, as ssh runs the Match exec."""
    fake.process(1, "systemd", ppid=0)
    fake.process(900, "kitty", ppid=1)
    fake.process(901, "bash", ppid=900)
    fake.process(902, "ssh", ppid=901, argv=argv, start_ticks=777, tty_nr=tty_nr,
                 env=dict(env) if env is not None else None)
    fake.process(903, "sh", ppid=902)
    fake.process(os.getpid(), "auth-turn", ppid=903)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> Calls:
    c = Calls()
    monkeypatch.setattr(gate, "resolve", c.resolve)
    monkeypatch.setattr(gate, "_spawn_watchdog", c.spawn_watchdog)
    monkeypatch.setattr(gate, "_stop_ssh", c.stop_ssh)
    monkeypatch.setattr(gate, "server_unreachable", c.server_unreachable)
    return c


def run_gate(tl: turns.TurnList, timeout: float = 5) -> int:
    return gate.ssh_gate("ntw@old-tower", "old-tower", "22", tl=tl, turn_timeout=timeout)


@pytest.mark.parametrize("argv", [
    ["ssh", "-G", "old-tower"], ["ssh", "old-tower", "-G"], ["ssh", "-O", "check", "old-tower"],
    ["ssh", "-p", "22", "old-tower", "-Oexit"], ["ssh", "-V"],
])
def test_short_circuit_flags(fake: FakeSystem, calls: Calls, argv: list[str]) -> None:
    chain(fake, argv)
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert calls.log == []
    assert tl.snapshot() == []


def test_registers_waits_and_spawns_the_watchdog(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "-F", "/x/cfg", "old-tower"])

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "1:7")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    [entry] = tl.snapshot()
    assert (entry["pid"], entry["state"], entry.get("pin_retries")) == (902, "active", 8)
    assert entry["label"] == "root@office-tower-omarchy"          # from ssh -G, not first-pass %r@%h
    assert entry["requester"] == "kitty (pid 900)"
    assert calls.log == ["resolve ssh -F /x/cfg old-tower", f"watchdog {entry['seq']}"]


def test_a_non_shell_between_gate_and_ssh_means_no_turn(fake: FakeSystem, calls: Calls) -> None:
    chain(fake, ["ssh", "old-tower"])
    fake.process(903, "libssh-client", ppid=902)   # not a shell: this gate does not belong to ssh's Match exec
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert tl.snapshot() == []
    assert calls.log == []


def test_find_ssh_accepts_nested_shells(fake: FakeSystem) -> None:
    chain(fake, ["ssh", "old-tower"])
    fake.process(903, "sh", ppid=904)
    fake.process(904, "bash", ppid=902)
    fake.process(os.getpid(), "auth-turn", ppid=903)
    found = gate.find_ssh(os.getpid())
    assert found is not None
    assert found.pid == 902


def test_user_shells_between_gate_and_ssh_are_accepted(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])
    fake.process(903, "sh", ppid=904)
    fake.process(904, "tcsh", ppid=902)
    fake.process(os.getpid(), "auth-turn", ppid=903)
    found = gate.find_ssh(os.getpid())
    assert found is not None
    assert found.pid == 902
    fake.process(904, "weirdsh", ppid=902)
    assert gate.find_ssh(os.getpid()) is None
    monkeypatch.setenv("SHELL", "/usr/bin/weirdsh")
    found = gate.find_ssh(os.getpid())
    assert found is not None
    assert found.pid == 902
    monkeypatch.setenv("SHELL", "/usr/bin/a-very-long-shell-name")   # comm is cut to 15 characters
    fake.process(904, "a-very-long-shell-name", ppid=902)
    assert gate.find_ssh(os.getpid()) is not None


def test_stop_ssh_checks_the_start_time(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.process(902, "ssh", ppid=1, start_ticks=778)   # the pid was reused: another process
    killed: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        killed.append((pid, sig))

    monkeypatch.setattr(os, "kill", kill)
    stop = getattr(gate, "_stop_ssh")  # noqa: B009
    stop(902, 777)
    assert killed == []
    stop(902, 778)
    assert [pid for pid, _ in killed] == [902]


def test_label_falls_back_to_first_pass_values() -> None:
    assert gate.label_for({}, "ntw@old-tower") == "ntw@old-tower"
    assert gate.label_for(RESOLVED, "x") == "root@office-tower-omarchy"


def test_second_parse_and_proxyjump_share_the_turn(fake: FakeSystem, calls: Calls) -> None:
    chain(fake, ["ssh", "-J", "jump", "old-tower"])
    tl = turns.TurnList()
    run_gate(tl)
    run_gate(tl)                                   # Match final / canonicalisation: second parse
    assert len(tl.snapshot()) == 1
    fake.process(950, "ssh", ppid=902, argv=["ssh", "-W", "[b]:22", "jump"], start_ticks=800)
    fake.process(951, "sh", ppid=950)
    fake.process(os.getpid(), "auth-turn", ppid=951)
    run_gate(tl)                                   # ProxyJump's inner ssh -W
    assert len(tl.snapshot()) == 1
    assert sum(line.startswith("resolve") for line in calls.log) == 1


def test_live_control_master_takes_no_turn(fake: FakeSystem, calls: Calls, tmp_path: Path) -> None:
    chain(fake, ["ssh", "old-tower"])
    sock_path = tmp_path / "cm"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(sock_path))
    server.listen(1)
    try:
        calls.resolved = {**RESOLVED, "controlpath": str(sock_path), "controlmaster": "auto"}
        tl = turns.TurnList()
        run_gate(tl)
        assert tl.snapshot() == []
        calls.resolved["controlmaster"] = "true"   # ControlMaster yes: ssh never uses the old master
        run_gate(tl)
        assert len(tl.snapshot()) == 1
    finally:
        server.close()


@pytest.mark.parametrize("argv", [
    ["ssh", "-o", "BatchMode=yes", "old-tower"],
    ["ssh", "-oBatchMode=YES", "old-tower"],
])
def test_explicit_batch_mode_stops_before_turn_key_read_or_watchdog(fake: FakeSystem, calls: Calls,
                                                                    monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str],
                                                                    argv: Sequence[str]) -> None:
    chain(fake, list(argv), tty_nr=1)

    def key_read_must_not_happen() -> keys.Reading | None:
        raise AssertionError("BatchMode must stop before inspecting a security key")

    monkeypatch.setattr(keys, "single_device_reading", key_read_must_not_happen)
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert calls.stopped == [902]
    assert calls.log == ["resolve " + " ".join(argv)]
    assert tl.snapshot() == []
    assert capsys.readouterr().err == (
        "auth-turn: refusing a BatchMode ssh to root@office-tower-omarchy: it cannot prompt, "
        "open the connection with plain ssh first\n"
    )


def test_explicit_batch_mode_with_existing_turn_stops_nested_login(fake: FakeSystem, calls: Calls,
                                                                   capsys: pytest.CaptureFixture[str]) -> None:
    fake.process(1, "systemd", ppid=0)
    fake.process(902, "ssh", ppid=1, argv=["ssh", "old-tower"], start_ticks=777)
    fake.process(950, "ssh", ppid=902, argv=["ssh", "-oBatchMode=yes", "old-tower"], start_ticks=777,
                 tty_nr=1)
    fake.process(951, "sh", ppid=950)
    fake.process(os.getpid(), "auth-turn", ppid=951)
    tl = turns.TurnList()
    tl.register("ssh", 902, "root@office-tower-omarchy", "kitty (pid 900)", expected_start=777)
    assert run_gate(tl) == 1
    assert calls.stopped == [950]
    assert len(tl.snapshot()) == 1
    assert "refusing a BatchMode ssh" in capsys.readouterr().err


def test_explicit_batch_mode_with_live_control_master_is_untouched(fake: FakeSystem, calls: Calls,
                                                                    tmp_path: Path) -> None:
    chain(fake, ["ssh", "-oBatchMode=yes", "old-tower"], tty_nr=1)
    sock_path = tmp_path / "cm"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(sock_path))
    server.listen(1)
    calls.resolved = {**RESOLVED, "controlpath": str(sock_path), "controlmaster": "auto"}
    try:
        tl = turns.TurnList()
        assert run_gate(tl) == 1
    finally:
        server.close()
    assert calls.stopped == []
    assert tl.snapshot() == []
    assert not any(line.startswith("watchdog") for line in calls.log)


def test_batch_mode_from_resolved_config_stops_with_fallback_label(fake: FakeSystem, calls: Calls,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    chain(fake, ["ssh", "old-tower"], tty_nr=1)
    calls.resolved = {"batchmode": "yes"}
    assert run_gate(turns.TurnList()) == 1
    assert calls.stopped == [902]
    assert capsys.readouterr().err == (
        "auth-turn: refusing a BatchMode ssh to ntw@old-tower: it cannot prompt, "
        "open the connection with plain ssh first\n"
    )


@pytest.mark.parametrize("ssh_environment", [{}, {"SSH_ASKPASS": "/fake/askpass"}])
def test_detached_batch_mode_queues_and_reads_the_key(fake: FakeSystem, calls: Calls,
                                                       monkeypatch: pytest.MonkeyPatch,
                                                       ssh_environment: Mapping[str, str]) -> None:
    chain(fake, ["ssh", "-oBatchMode=yes", "old-tower"], env=ssh_environment)

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "1:7")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    [entry] = tl.snapshot()
    assert entry["pid"] == 902
    assert entry.get("pin_retries") == 8
    assert calls.stopped == []
    assert any(line.startswith("watchdog") for line in calls.log)


@pytest.mark.parametrize(("askpass_require", "queues"), [
    ("force", True),
    ("FoRcE", True),
    ("never", False),
    ("prefer", False),
    ("other", False),
])
def test_tty_batch_mode_honors_ssh_askpass_require(fake: FakeSystem, calls: Calls,
                                                    askpass_require: str, *, queues: bool) -> None:
    chain(fake, ["ssh", "-oBatchMode=yes", "old-tower"], tty_nr=1,
          env={"SSH_ASKPASS_REQUIRE": askpass_require})
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert bool(tl.snapshot()) is queues
    assert bool(calls.stopped) is not queues
    assert any(line.startswith("watchdog") for line in calls.log) is queues


def test_tty_batch_mode_uses_the_ssh_environment_not_the_gate_environment(fake: FakeSystem, calls: Calls,
                                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_ASKPASS_REQUIRE", "force")
    chain(fake, ["ssh", "-oBatchMode=yes", "old-tower"], tty_nr=1)
    assert run_gate(turns.TurnList()) == 1
    assert calls.stopped == [902]


def test_stale_control_socket_takes_a_turn(fake: FakeSystem, calls: Calls, tmp_path: Path) -> None:
    chain(fake, ["ssh", "old-tower"])
    calls.resolved = {**RESOLVED, "controlpath": str(tmp_path / "gone"), "controlmaster": "auto"}
    tl = turns.TurnList()
    run_gate(tl)
    assert len(tl.snapshot()) == 1


def test_unreachable_server_takes_no_turn(fake: FakeSystem, calls: Calls) -> None:
    """A login to a host that is down must not hold the queue or show "SSH connection pending"."""
    chain(fake, ["ssh", "old-tower"])
    calls.unreachable = True
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert tl.snapshot() == []
    assert calls.stopped == []                       # ssh itself fails on its own ConnectTimeout
    assert not any(line.startswith("watchdog") for line in calls.log)


def _listener() -> socket.socket:
    server = socket.socket(socket.AF_INET)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    return server


def _refused_port() -> str:
    closed = _listener()
    port = str(closed.getsockname()[1])
    closed.close()
    return port


@pytest.fixture
def real_probe(calls: Calls, monkeypatch: pytest.MonkeyPatch) -> Calls:
    """The gate with its real reachability probe (the calls fixture stubs it)."""
    monkeypatch.setattr(gate, "server_unreachable", REAL_SERVER_UNREACHABLE)
    return calls


def test_refused_port_takes_no_turn_through_the_real_probe(fake: FakeSystem, real_probe: Calls) -> None:
    chain(fake, ["ssh", "old-tower"])
    real_probe.resolved = {**RESOLVED, "hostname": "127.0.0.1", "port": _refused_port()}
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert tl.snapshot() == []
    assert real_probe.log == ["resolve ssh old-tower"]


def test_answering_server_takes_a_turn_through_the_real_probe(fake: FakeSystem, real_probe: Calls) -> None:
    chain(fake, ["ssh", "old-tower"])
    server = _listener()
    try:
        real_probe.resolved = {**RESOLVED, "hostname": "127.0.0.1", "port": str(server.getsockname()[1])}
        tl = turns.TurnList()
        assert run_gate(tl) == 1
        assert len(tl.snapshot()) == 1
    finally:
        server.close()


def test_server_unreachable_probes_the_resolved_port() -> None:
    server = _listener()
    port = server.getsockname()[1]
    try:
        assert not gate.server_unreachable({"hostname": "127.0.0.1", "port": str(port)})
    finally:
        server.close()
    assert gate.server_unreachable({"hostname": "127.0.0.1", "port": str(port)})   # now refused


def test_a_connect_timeout_counts_as_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def times_out(address: tuple[str, int], timeout: float) -> socket.socket:
        assert (address, timeout) == (("omarchy-asus-l203m", 22), 10.0)
        raise TimeoutError

    monkeypatch.setattr(socket, "create_connection", times_out)
    assert gate.server_unreachable({"hostname": "omarchy-asus-l203m", "port": "22", "connecttimeout": "10"})


def test_a_probe_past_its_deadline_counts_as_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Name lookup and several addresses share one deadline: a hung lookup cannot stall ssh."""
    release = threading.Event()

    def hangs(address: tuple[str, int], timeout: float) -> socket.socket:
        del address, timeout
        release.wait(5)
        raise TimeoutError

    monkeypatch.setattr(socket, "create_connection", hangs)
    started = time.monotonic()
    try:
        assert gate.server_unreachable({"hostname": "slow", "port": "22", "connecttimeout": "0.2"})
    finally:
        release.set()
    assert time.monotonic() - started < 2


def test_server_unreachable_never_claims_proxied_or_unknown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    refused = {"hostname": "127.0.0.1", "port": _refused_port()}
    assert gate.server_unreachable({**refused, "proxycommand": "none", "proxyjump": "none"})   # literal none: probed
    assert not gate.server_unreachable({**refused, "proxycommand": "nc %h %p"})
    assert not gate.server_unreachable({**refused, "proxyjump": "bastion"})
    for port in ("", "0", "99999", "x"):
        assert not gate.server_unreachable({"hostname": "127.0.0.1", "port": port})
    assert not gate.server_unreachable({"port": refused["port"]})

    def malformed(address: tuple[str, int], timeout: float) -> socket.socket:
        del address, timeout
        raise UnicodeError("label empty or too long")

    monkeypatch.setattr(socket, "create_connection", malformed)
    assert not gate.server_unreachable({"hostname": "a..b", "port": "22"})


@pytest.mark.parametrize(("value", "expected"),
                         [("", 10.0), ("none", 10.0), ("30", 10.0), ("10", 10.0), ("1", 1.0), ("0", 10.0), ("nan", 10.0)])
def test_probe_timeout_follows_connect_timeout_up_to_the_cap(value: str, expected: float) -> None:
    assert gate.probe_timeout({"connecttimeout": value}) == expected


def test_control_master_created_while_queued_takes_no_turn(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])
    sock_path = tmp_path / "cm"
    calls.resolved = {**RESOLVED, "controlpath": str(sock_path), "controlmaster": "auto"}
    server = socket.socket(socket.AF_UNIX)
    real_wait = gate.wait_turn

    def wait_then_master_appears(*args: Any, **kwargs: Any) -> str:
        outcome = real_wait(*args, **kwargs)
        server.bind(str(sock_path))           # another login's master came up while this one was queued
        server.listen(1)
        return outcome

    monkeypatch.setattr(gate, "wait_turn", wait_then_master_appears)
    try:
        tl = turns.TurnList()
        assert run_gate(tl) == 1
    finally:
        server.close()
    assert tl.snapshot() == []
    assert not any(line.startswith("watchdog") for line in calls.log)


FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])


def key_user(fake: FakeSystem, tmp_path: Path, pid: int, comm: str, *, lock: bool = False, ppid: int = 1) -> None:
    """A process of this test (it counts in test mode) with the fake key open, holding its flock or not."""
    node = fake.dev / "hidraw2"
    if not node.exists():
        fake.hidraw("hidraw2", FIDO)
    fake.process(pid, comm, ppid=ppid, fds={"5": node}, env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
    if lock:
        locks = fake.proc / "locks"
        locks.write_text(locks.read_text() + f"9: FLOCK ADVISORY WRITE {pid} {fake.lock_key(node)} 0 EOF\n")


@pytest.fixture
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_TURN_WAITER_POLL", "0.05")


@pytest.mark.usefixtures("fast")
def test_timeout_stops_the_login_and_names_the_program(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    chain(fake, ["ssh", "old-tower"])
    key_user(fake, tmp_path, 4120, "brave")
    tl = turns.TurnList()
    assert run_gate(tl, timeout=0.3) == 1
    assert calls.stopped == [902]
    assert tl.snapshot() == []
    err = capsys.readouterr().err
    assert "auth-turn: ssh root@office-tower-omarchy waits: security key in use by Brave" in err
    assert err.count("waits:") == 1                               # said once, not on every poll
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert (logged["kind"], logged["action"]) == ("ssh-turn-timeout", "SSH login to root@office-tower-omarchy")


@pytest.mark.usefixtures("fast")
def test_a_notification_click_cancels_a_waiting_login(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    chain(fake, ["ssh", "old-tower"])
    key_user(fake, tmp_path, 4120, "brave")
    tl = turns.TurnList()
    real_ready = gate.ready

    def ready_then_click(me: turns.AnyEntry, live: list[turns.AnyEntry], busy: Sequence[turns.KeyBusy] = (),
                         helpers: Sequence[turns.KeyBusy] = ()) -> turns.Verdict:
        tl.request_cancel(me["seq"], me["pid_start"])             # auth-turn cancel, from the toast
        return real_ready(me, live, busy, helpers)

    monkeypatch.setattr(gate, "ready", ready_then_click)
    assert run_gate(tl, timeout=5) == 1
    assert calls.stopped == [902]
    assert tl.snapshot() == []
    assert "auth-turn: cancelled" in capsys.readouterr().err
    assert not any(line.startswith("watchdog") for line in calls.log)     # no key reading, no watchdog


@pytest.mark.usefixtures("fast")
def test_waiting_notification_is_critical_with_a_token_and_a_click(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])
    key_user(fake, tmp_path, 4120, "brave")
    # One file per notifier call: the limit notice at the timeout (events.event) runs detached and
    # may land before or after this test reads, so it must never mix into the waiting toast's call.
    calls_dir, shell = tmp_path / "notify-calls", tmp_path / "shell.log"
    calls_dir.mkdir()
    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {calls_dir}/$$\necho 31\n')
    (tmp_path / "shell").write_text(f'#!/bin/sh\necho "$@" >> {shell}\n')
    for stub in ("notify", "shell"):
        (tmp_path / stub).chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
    run_gate(turns.TurnList(), timeout=0.5)
    # the waiting toast is the one posted with -p and a click (sent synchronously, before the gate returns)
    [args] = [lines for f in calls_dir.iterdir() if "--exec" in (lines := f.read_text().splitlines())]
    assert args[:5] == ["--app-name", "omarchy-action", "-p", "-u", "critical"]
    summary = args[5]
    assert summary.startswith("SSH login waiting · next in line · auth-")
    token = summary.rsplit(" · ", 1)[1]
    # the stub logs one line per line, so the body's line break shows as two entries
    assert args[6:8] == ["Security key in use by Brave. Click to cancel.", "SSH login to root@office-tower-omarchy"]
    assert args[8:10] == ["--exec", str(gate.ENTRY)]
    assert args[10:] == ["cancel", "--seq", args[12], "--start", "777"]
    assert f"notifications dismiss {token}" in shell.read_text()       # taken down at the limit


def test_records_the_fingerprint_facts_of_the_reading(fake: FakeSystem, calls: Calls,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """Spec v2.2: bio and uv_retries go into the turn entry (the SSH card's wording and tries line)
    and the plug record (the polkit companion's `bio`)."""
    chain(fake, ["ssh", "old-tower"])

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7", bio=True, uv_retries=2)

    monkeypatch.setattr(keys, "single_device_reading", reading)
    tl = turns.TurnList()
    run_gate(tl)
    [entry] = tl.snapshot()
    assert (entry.get("bio"), entry.get("uv_retries"), entry.get("pin_retries")) == (True, 2, 8)
    stored = json.loads((settings.state_dir() / "pin-retries.json").read_text())["devices"]["/sys/usb1/1-4"]
    assert (stored["bio"], stored["uv_retries"]) == (True, 2)


def test_a_key_without_a_sensor_records_bio_false(fake: FakeSystem, calls: Calls,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    tl = turns.TurnList()
    run_gate(tl)
    [entry] = tl.snapshot()
    assert entry.get("bio") is False
    assert "uv_retries" not in entry


def test_records_owner_token_and_plug(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    tl = turns.TurnList()
    run_gate(tl)
    [entry] = tl.snapshot()
    assert entry["kind"] == "ssh"
    assert entry.get("owners") == [[os.getpid(), 100]]
    assert entry.get("pin_plug") == "boot:1:7"
    assert str(entry.get("token", "")).startswith("auth-")


@pytest.mark.usefixtures("fast")
def test_own_and_polite_key_users_never_hold_the_login_back(fake: FakeSystem, calls: Calls, tmp_path: Path) -> None:
    chain(fake, ["ssh", "old-tower"])
    key_user(fake, tmp_path, 990, "fido2-token", lock=True, ppid=os.getpid())   # the gate's own read
    key_user(fake, tmp_path, 991, "fido2-token")                                # queueing on the lock
    tl = turns.TurnList()
    started = time.monotonic()
    run_gate(tl, timeout=5)
    assert time.monotonic() - started < 2
    assert [e["state"] for e in tl.snapshot()] == ["active"]


@pytest.mark.usefixtures("fast")
def test_an_unlisted_polkit_helper_holds_the_login_back(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    chain(fake, ["ssh", "old-tower"])
    fake.process(70, "polkit-agent-helper-1", uid=0,
                 cgroup=f"0::/system.slice/x/polkit-agent-helper@41-81921-1139633_1113947-{os.getuid()}.service",
                 env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
    assert run_gate(turns.TurnList(), timeout=0.3) == 1
    assert calls.stopped == [902]
    assert "security key in use by a polkit request" in capsys.readouterr().err


def test_replug_notice(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    chain(fake, ["ssh", "old-tower"])
    counts = iter([8, 7, 6, 5])

    def reading() -> keys.Reading:
        return keys.Reading("/dev/hidraw2", next(counts), "/sys/usb1/1-4", "1:7")

    monkeypatch.setattr(keys, "single_device_reading", reading)
    for _ in range(4):
        tl = turns.TurnList()
        run_gate(tl)
        for e in tl.snapshot():
            tl.remove(e["seq"])                    # the turn ends (the watchdog's job)
    kinds = [json.loads(line)["kind"] for line in (tmp_path / "state/events.log").read_text().splitlines()]
    assert kinds == ["ssh-pin-blocked"]


def test_crash_after_register_removes_the_entry(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])

    def broken(*args: object, **kwargs: object) -> str:
        raise RuntimeError("broken")

    monkeypatch.setattr(gate, "wait_turn", broken)
    tl = turns.TurnList()
    assert run_gate(tl) == 1
    assert tl.snapshot() == []


@pytest.mark.parametrize("error", [RuntimeError("broken"), KeyboardInterrupt()])
def test_errors_and_ctrl_c_fail_open(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch,
                                     error: BaseException) -> None:
    chain(fake, ["ssh", "old-tower"])

    def boom(argv: list[str]) -> dict[str, str]:
        raise error

    monkeypatch.setattr(gate, "resolve", boom)
    assert run_gate(turns.TurnList()) == 1


def test_lock_timeout_fails_open_without_an_entry(fake: FakeSystem, calls: Calls) -> None:
    import fcntl

    chain(fake, ["ssh", "old-tower"])
    tl = turns.TurnList(lock_wait=0.1)
    tl.ensure()
    fd = os.open(tl.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert run_gate(tl) == 1
    finally:
        os.close(fd)
    assert tl.snapshot() == []
    assert not any(line.startswith("watchdog") for line in calls.log)


def test_resolve_runs_ssh_dash_G_with_the_ssh_arguments(tmp_path: Path) -> None:
    cfg = tmp_path / "ssh_config"
    cfg.write_text("Host lab\n  HostName 127.0.0.9\n  User root\n  Port 2222\n"
                   f"  ControlPath {tmp_path}/cm-%r@%h:%p\n  ControlMaster auto\n")
    resolved = gate.resolve(["ssh", "-F", str(cfg), "lab", "true"])
    assert gate.label_for(resolved, "x") == "root@127.0.0.9"
    assert resolved["controlpath"] == f"{tmp_path}/cm-root@127.0.0.9:2222"
    assert resolved["controlmaster"] == "auto"
