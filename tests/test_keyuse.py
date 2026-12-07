"""keyuse: lock/open/waiting, ownership by process tree, other-uid helpers, tombstones, debounce."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest

from authprompts.base import procs
from authprompts.turns import keyuse

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

    from authprompts.turns import turns

FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
UID = 1000
UNIT = "0::/system.slice/x/polkit-agent-helper@{nr}-81921-1139633_1113947-{uid}.service"


class World:
    """A fake key, /proc/locks and processes that count in test mode."""

    def __init__(self, fake: FakeSystem, tmp_path: Path) -> None:
        self.fake: FakeSystem = fake
        self.env: dict[str, str] = {
            "OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")
        }
        self.node: Path = fake.hidraw("hidraw2", FIDO)
        self.locks: list[str] = []

    def proc(
        self,
        pid: int,
        comm: str,
        *,
        ppid: int = 1,
        start: int = 100,
        uid: int = UID,
        open_key: bool = False,
        cgroup: str = "0::/user.slice",
        argv: list[str] | None = None,
    ) -> None:
        self.fake.process(
            pid,
            comm,
            ppid=ppid,
            start_ticks=start,
            uid=uid,
            cgroup=cgroup,
            argv=argv,
            fds={"5": self.node} if open_key else None,
            env=self.env,
        )

    def lock(self, pid: int, *, waiting: bool = False) -> None:
        arrow = "-> " if waiting else ""
        self.locks.append(
            f"{len(self.locks) + 1}: {arrow}FLOCK ADVISORY WRITE {pid} {self.fake.lock_key(self.node)} 0 EOF"
        )
        (self.fake.proc / "locks").write_text("\n".join(self.locks) + "\n")

    def externals(
        self, entries: list[turns.AnyEntry] | None = None
    ) -> dict[int, tuple[str, str]]:
        found = keyuse.look(entries or [], UID).externals
        return {e.pid: (e.use, e.name) for e in found}


@pytest.fixture
def world(fake: FakeSystem, tmp_path: Path) -> World:
    return World(fake, tmp_path)


def ssh_entry(
    pid: int, start: int, owners: list[list[int]] | None = None
) -> turns.Entry:
    e: turns.Entry = {
        "v": 1,
        "seq": 1,
        "kind": "ssh",
        "state": "active",
        "label": "root@h",
        "requester": "r",
        "pid": pid,
        "pid_start": start,
    }
    if owners is not None:
        e["owners"] = owners
    return e


def polkit_entry(
    helpers: list[list[int]], *, cancelled: bool = False, companion: int | None = None
) -> turns.PolkitEntry:
    return {
        "v": 2,
        "seq": 2,
        "kind": "polkit",
        "state": "waiting",
        "label": "x",
        "requester": "r",
        "pid": companion or os.getpid(),
        "pid_start": 50,
        "agent": [1139633, 1],
        "links": None,
        "helpers": helpers,
        "since": 0.0,
        "deadline": 60.0,
        "cancelled": cancelled,
        "token": "t",
    }


def test_lock_open_and_waiting(world: World) -> None:
    world.proc(10, "ssh", argv=["ssh", "-p", "22", "old-tower"])
    world.proc(11, "ssh-sk-helper", ppid=10, open_key=True)
    world.lock(11)
    world.proc(20, "brave", open_key=True)
    world.proc(30, "fido2-token", open_key=True)  # polite libfido2: retrying the lock
    world.proc(40, "systemd-cryptenroll", open_key=True)
    world.lock(40, waiting=True)
    world.proc(50, "ykman", open_key=True)
    assert world.externals() == {
        11: ("lock", "SSH login to old-tower"),
        20: ("open", "Brave"),
        30: ("waiting", "fido2-token"),
        40: ("waiting", "systemd-cryptenroll"),
        50: ("open", "ykman"),
    }


def test_unknown_programs_are_named_with_their_pid(world: World) -> None:
    world.proc(60, "bitwarden", open_key=True)
    [e] = keyuse.look([], UID).externals
    assert (e.use, e.name, e.long_name) == (
        "open",
        "bitwarden (pid 60)",
        "bitwarden (pid 60)",
    )
    world.proc(61, "brave", open_key=True)
    assert keyuse.look([], UID).externals[1].long_name == "Brave (brave, pid 61)"


def test_everything_under_a_queued_ssh_is_ours(world: World) -> None:
    world.proc(902, "ssh", start=777)
    world.proc(903, "sh", ppid=902)
    world.proc(904, "yk-has-cred", ppid=903)
    world.proc(905, "fido2-token", ppid=904, open_key=True)
    world.lock(905)
    world.proc(906, "ssh-sk-helper", ppid=902, open_key=True)
    world.proc(
        907, "ssh", ppid=902, argv=["ssh", "-W", "[b]:22", "jump"]
    )  # ProxyJump's inner ssh
    world.proc(908, "ssh-sk-helper", ppid=907, open_key=True)
    assert world.externals([ssh_entry(902, 777)]) == {}
    assert set(world.externals([ssh_entry(902, 778)])) == {
        905,
        906,
        908,
    }  # another process: not ours


def test_owners_and_their_children_are_ours(world: World) -> None:
    world.proc(950, "auth-turn", start=800)  # the watchdog, in its own session
    world.proc(951, "fido2-token", ppid=950, open_key=True)  # the wrong-PIN check
    world.lock(951)
    entry = ssh_entry(902, 777, owners=[[950, 800]])  # the ssh itself has ended
    assert world.externals([entry]) == {}
    assert world.externals([ssh_entry(902, 777)]) == {951: ("lock", "fido2-token")}


def test_polkit_helpers_by_entry_and_uid(world: World) -> None:
    world.proc(os.getpid(), "auth-turn", start=50)  # the companion
    world.proc(
        70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID)
    )
    world.lock(70)
    assert world.externals() == {
        70: ("lock", "an earlier authorization")
    }  # ours, but no request lists it
    assert (
        world.externals([polkit_entry([[70, 60, 41]])]) == {}
    )  # listed by a live request: ours
    world.proc(
        71,
        "polkit-agent-helper-1",
        uid=0,
        start=61,
        cgroup=UNIT.format(nr=42, uid=1001),
    )
    world.lock(71)
    assert world.externals([polkit_entry([[70, 60, 41]])]) == {
        71: ("waiting", "polkit (uid 1001)")
    }


def test_a_tombstoned_helper_still_holding_the_lock_is_named(world: World) -> None:
    world.proc(
        70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID)
    )
    tomb = polkit_entry([[70, 60, 41]], cancelled=True)
    assert world.externals([tomb]) == {}  # waiting in our waiter: ours
    world.lock(70)
    assert world.externals([tomb]) == {70: ("lock", "a cancelled authorization")}


def test_a_dead_companions_helper_is_not_represented(world: World) -> None:
    world.proc(
        70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID)
    )
    world.lock(70)
    orphaned = polkit_entry([[70, 60, 41]], companion=4242)  # no such companion
    assert world.externals([orphaned]) == {70: ("lock", "an earlier authorization")}
    table = procs.scan()
    assert [b.name for b in keyuse.unlisted_helpers(table, [orphaned], UID)] == [
        "a polkit request"
    ]


def test_unlisted_helpers(world: World) -> None:
    world.proc(os.getpid(), "auth-turn", start=50)
    world.proc(
        70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID)
    )
    world.proc(
        71,
        "polkit-agent-helper-1",
        uid=0,
        start=61,
        cgroup=UNIT.format(nr=42, uid=1001),
    )
    table = procs.scan()
    assert [b.long_name for b in keyuse.unlisted_helpers(table, [], UID)] == [
        "a polkit request (polkit-agent-he, pid 70)"
    ]
    assert keyuse.unlisted_helpers(table, [polkit_entry([[70, 60, 41]])], UID) == []
    tomb = polkit_entry([[70, 60, 41]], cancelled=True, companion=4242)
    assert (
        keyuse.unlisted_helpers(table, [tomb], UID) == []
    )  # a tombstone still represents it


def test_busy_is_lock_and_open_only(world: World) -> None:
    world.proc(20, "brave", open_key=True)
    world.proc(30, "fido2-token", open_key=True)
    assert [b.name for b in keyuse.look([], UID).busy()] == ["Brave"]
    assert keyuse.look([], UID).busy()[0].browser


def test_debounce_ignores_an_open_seen_once_for_cancelling_only(world: World) -> None:
    debounce = keyuse.Debounce()
    world.proc(20, "brave", open_key=True)
    first = keyuse.look([], UID, debounce=debounce)
    assert first.steady == ()  # first sight: cancels nothing
    assert [b.name for b in first.busy()] == ["Brave"]  # but nobody starts on it
    assert first.taken() == []
    assert [e.pid for e in keyuse.look([], UID, debounce=debounce).steady] == [20]
    world.proc(11, "ssh-sk-helper", open_key=True)
    world.lock(11)
    assert {e.pid for e in keyuse.look([], UID, debounce=debounce).steady} == {
        11,
        20,
    }  # a lock at once


def test_other_tests_processes_do_not_count(fake: FakeSystem, world: World) -> None:
    fake.process(
        20, "brave", fds={"5": world.node}
    )  # no test runtime in its environment
    assert world.externals() == {}


def test_no_fido_node_no_scan(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(
        20, "brave", env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
    )
    assert keyuse.look([], UID).users == ()


def test_helper_procs_carry_their_agent(world: World) -> None:
    world.proc(
        70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID)
    )
    world.proc(
        71,
        "polkit-agent-helper-1",
        uid=0,
        start=61,
        cgroup=UNIT.format(nr=42, uid=1001),
    )
    world.proc(
        72, "polkit-agent-helper-1", uid=0, start=62, cgroup="0::/odd"
    )  # counted busy, not claimable
    [h] = keyuse.helper_procs(procs.scan(), UID)
    assert (h.pid, h.start, h.unit.nr, h.unit.peer, h.waiter) == (
        70,
        60,
        41,
        1139633,
        False,
    )
    world.proc(75, "auth-turn-pam", ppid=70, uid=0)  # its root waiter runs
    [h] = keyuse.helper_procs(procs.scan(), UID)
    assert h.waiter


def test_every_fido_node_counts_and_a_keyboard_never_does(
    world: World, fake: FakeSystem
) -> None:
    second = fake.hidraw("hidraw5", FIDO)  # a second key plugged in while waiting
    keyboard = fake.hidraw("hidraw0", bytes([0x05, 0x01, 0x09, 0x06]))
    fake.process(20, "brave", fds={"5": second}, env=world.env)
    fake.process(21, "ykman", fds={"5": keyboard}, env=world.env)
    assert world.externals() == {20: ("open", "Brave")}


def test_an_unreadable_process_counts_as_free(world: World, fake: FakeSystem) -> None:
    """Spec Failures: what the user-side scan cannot read is treated as free (the root waiter's
    safety check covers root-only openers)."""
    world.proc(60, "fwupd", uid=0, open_key=True)
    (fake.proc / "60" / "fd").chmod(0)
    try:
        assert world.externals() == {}
    finally:
        (fake.proc / "60" / "fd").chmod(0o755)


def test_external_json_carries_the_short_name_and_the_long_one(world: World) -> None:
    world.proc(61, "brave", open_key=True)
    [e] = keyuse.look([], UID).externals
    assert e.as_json() == {
        "kind": "external",
        "use": "open",
        "pid": 61,
        "comm": "brave",
        "name": "Brave",
        "long": "Brave (brave, pid 61)",
    }
