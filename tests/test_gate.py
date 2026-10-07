"""gate: short circuits, sharing, ControlMaster by socket, label resolution, timeouts, fail-open."""

from __future__ import annotations

import json
import os
import socket
from typing import TYPE_CHECKING

import gate
import keys
import pytest
import turns

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

RESOLVED = {"user": "root", "hostname": "office-tower-omarchy", "port": "22"}


class Calls:
    """Stands in for the gate's side effects (resolve, watchdog, stopping ssh) and records them."""

    def __init__(self, resolved: dict[str, str] | None = None) -> None:
        self.log: list[str] = []
        self.resolved: dict[str, str] = dict(RESOLVED) if resolved is None else resolved
        self.stopped: list[int] = []

    def resolve(self, argv: list[str]) -> dict[str, str]:
        self.log.append("resolve " + " ".join(argv))
        return self.resolved

    def spawn_watchdog(self, seq: int, ssh: object) -> None:
        self.log.append(f"watchdog {seq}")

    def stop_ssh(self, pid: int, start: int) -> None:
        assert start == 777
        self.stopped.append(pid)


def chain(fake: FakeSystem, argv: list[str]) -> None:
    """kitty > bash > ssh (pid 902) > sh > this test process, as ssh runs the Match exec."""
    fake.process(1, "systemd", ppid=0)
    fake.process(900, "kitty", ppid=1)
    fake.process(901, "bash", ppid=900)
    fake.process(902, "ssh", ppid=901, argv=argv, start_ticks=777)
    fake.process(903, "sh", ppid=902)
    fake.process(os.getpid(), "auth-turn", ppid=903)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> Calls:
    c = Calls()
    monkeypatch.setattr(gate, "resolve", c.resolve)
    monkeypatch.setattr(gate, "_spawn_watchdog", c.spawn_watchdog)
    monkeypatch.setattr(gate, "_stop_ssh", c.stop_ssh)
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


def test_stale_control_socket_takes_a_turn(fake: FakeSystem, calls: Calls, tmp_path: Path) -> None:
    chain(fake, ["ssh", "old-tower"])
    calls.resolved = {**RESOLVED, "controlpath": str(tmp_path / "gone"), "controlmaster": "auto"}
    tl = turns.TurnList()
    run_gate(tl)
    assert len(tl.snapshot()) == 1


def test_control_master_created_while_queued_takes_no_turn(fake: FakeSystem, calls: Calls, tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    chain(fake, ["ssh", "old-tower"])
    sock_path = tmp_path / "cm"
    calls.resolved = {**RESOLVED, "controlpath": str(sock_path), "controlmaster": "auto"}
    server = socket.socket(socket.AF_UNIX)
    real_wait = gate.wait_turn

    def wait_then_master_appears(*args: object, **kwargs: object) -> str:
        outcome = real_wait(*args, **kwargs)  # type: ignore[arg-type]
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


def test_timeout_stops_the_login(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch,
                                 tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    chain(fake, ["ssh", "old-tower"])
    fake.process(990, "ssh-sk-helper", env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
    tl = turns.TurnList()
    assert run_gate(tl, timeout=0.3) == 1
    assert calls.stopped == [902]
    assert tl.snapshot() == []
    assert "waits for a polkit prompt or another security-key login" in capsys.readouterr().err
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert (logged["kind"], logged["action"]) == ("ssh-turn-timeout", "SSH root@office-tower-omarchy")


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
