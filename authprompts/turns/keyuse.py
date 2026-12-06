"""Who uses the security key outside the turn list: the external entries, computed at read time.

The scan opens nothing. It reads the FIDO hidraw nodes from sysfs, the libfido2 flocks from
/proc/locks and the fd links of the processes this user may read. Each process using a key is:

  lock     it holds the flock (libfido2 takes it before talking to the key);
  open     it has a node open without the lock and is not a libfido2 program: a browser's
           WebAuthn request, ykman, python-fido2, anything unknown. This is the kind that wedges
           the key when it talks over someone else;
  waiting  a libfido2 program (names.is_libfido2) with a node open and no lock, or blocked on the
           flock: it is queueing on the lock behind whoever has it. It blocks nobody.

Ours, not external: a live ssh entry's ssh and every process under it (its ssh-sk-helpers, the
gate's fido2-token reads, a ProxyJump's inner ssh), each entry's `owners` and
everything under them (the gate, the watchdog and its fido2-token), and the helpers that a live
polkit entry lists. A tombstoned request's helper is ours too, except while it still holds the
flock (cancelled after pam_u2f started): the key really is busy then, and it is named as "a
cancelled authorization". A polkit helper of another uid is always "waiting": it cannot use the
key without this user's touch, so it never holds anyone back or cancels anything.

In test mode only the test's own processes count (busy.counts), like busy.py.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import fido_locks
from pam_waiter import HelperUnit, parse_helper_unit

from authprompts.base import names, procs
from authprompts.turns import busy, ssh_args
from authprompts.turns.turns import KeyBusy, is_tombstone

if TYPE_CHECKING:
    from collections.abc import Sequence

    from authprompts.turns.turns import AnyEntry

type Use = Literal["lock", "open", "waiting"]
CANCELLED_REQUEST = "a cancelled authorization"
EARLIER_REQUEST = "an earlier authorization"
WAITER_COMM = (
    "auth-turn-pam"  # the root PAM waiter, a child of its helper while it waits
)


@dataclass(frozen=True)
class KeyUser:
    pid: int
    start: int
    comm: str
    use: Use
    helper: HelperUnit | None = None  # a polkit helper's unit: agent pid, uid, counter


@dataclass(frozen=True)
class External:
    pid: int
    start: int
    comm: str
    use: Use
    name: str
    long_name: str
    browser: bool = False

    def key_busy(self) -> KeyBusy:
        return KeyBusy(name=self.name, long_name=self.long_name, browser=self.browser)

    def as_json(self) -> dict[str, object]:
        return {
            "kind": "external",
            "use": self.use,
            "pid": self.pid,
            "comm": self.comm,
            "name": self.name,
            "long": self.long_name,
        }


def key_users(
    table: procs.Table, exclude: frozenset[int] = frozenset()
) -> list[KeyUser]:
    """Every readable process using a FIDO node, classified (this process is never one)."""
    nodes, _ = fido_locks.fido_nodes()
    if not nodes:
        return []
    locks = fido_locks.parse_locks(nodes)
    locking = {(pid, path) for pid, path, _ in locks}
    found: dict[int, Use] = {}
    for pid, _path, waiting in locks:
        if not waiting:
            found[pid] = "lock"
    for pid, _path, waiting in locks:
        if waiting:
            found.setdefault(pid, "waiting")
    openers, _ = fido_locks.openers(nodes, exclude | {os.getpid()}, locking)
    for o in openers:
        found.setdefault(
            o["pid"], "waiting" if names.is_libfido2(o["comm"]) else "open"
        )
    users: list[KeyUser] = []
    for pid, use in sorted(found.items()):
        p = table.live(pid)
        if p is None or pid in exclude or pid == os.getpid() or not busy.counts(pid):
            continue
        unit = (
            parse_helper_unit(procs.cgroup(pid))
            if p.comm == names.POLKIT_HELPER
            else None
        )
        users.append(KeyUser(pid=pid, start=p.start, comm=p.comm, use=use, helper=unit))
    return users


def _alive(table: procs.Table, pid: int, start: int) -> bool:
    p = table.live(pid)
    return p is not None and p.start == start


def _polkit_counts(table: procs.Table, e: AnyEntry) -> bool:
    """A polkit entry whose helpers are represented: its companion lives, or it is a tombstone."""
    return e["kind"] == "polkit" and (
        is_tombstone(e) or _alive(table, e["pid"], e["pid_start"])
    )


def listed_helpers(
    table: procs.Table, entries: Sequence[AnyEntry]
) -> set[tuple[int, int]]:
    """(pid, start) of the helpers live polkit requests and tombstones list."""
    return {
        (pid, start)
        for e in entries
        if e["kind"] == "polkit" and _polkit_counts(table, e)
        for pid, start, _ in e["helpers"]
    }


def tombstone_helpers(entries: Sequence[AnyEntry]) -> set[tuple[int, int]]:
    return {
        (pid, start)
        for e in entries
        if e["kind"] == "polkit" and is_tombstone(e)
        for pid, start, _ in e["helpers"]
    }


def ours(table: procs.Table, entries: Sequence[AnyEntry]) -> frozenset[int]:
    """Processes that belong to an entry (see the module docstring)."""
    roots: set[int] = set()
    for e in entries:
        if e["kind"] == "polkit":
            if _polkit_counts(table, e):
                roots |= {
                    pid for pid, start, _ in e["helpers"] if _alive(table, pid, start)
                }
            continue
        if e["kind"] == "ssh" and _alive(table, e["pid"], e["pid_start"]):
            roots.add(e["pid"])
        roots |= {
            pid for pid, start in e.get("owners", []) if _alive(table, pid, start)
        }
    found = set(roots)
    for pid in roots:
        found |= table.descendants(pid)
    return frozenset(found)


def _serves(table: procs.Table, pid: int) -> str:
    """The login an ssh-sk-helper signs for: "SSH login to <destination>" from its ssh's arguments."""
    p = table.live(pid)
    parent = table.live(p.ppid) if p is not None else None
    if parent is None or parent.comm != "ssh":
        return ""
    dest = ssh_args.destination(procs.cmdline(parent.pid))
    return f"SSH login to {dest}" if dest else ""


def externals(
    table: procs.Table, users: Sequence[KeyUser], entries: Sequence[AnyEntry], uid: int
) -> list[External]:
    mine = ours(table, entries)
    tombs = tombstone_helpers(entries)
    found: list[External] = []
    for u in users:
        cancelled = (u.pid, u.start) in tombs and u.use == "lock"
        if u.pid in mine and not cancelled:
            continue
        use: Use = u.use
        helper_uid = u.helper.uid if u.helper is not None else None
        if helper_uid is not None and helper_uid != uid:
            use = "waiting"
        if cancelled:
            short, long = (
                CANCELLED_REQUEST,
                f"{CANCELLED_REQUEST} ({u.comm}, pid {u.pid})",
            )
        elif u.helper is not None and helper_uid == uid and u.use == "lock":
            # Our agent's helper on the key that no live request lists: a request without a companion,
            # or one cancelled while pam_u2f ran (it keeps the key until the touch times out).
            short, long = EARLIER_REQUEST, f"{EARLIER_REQUEST} ({u.comm}, pid {u.pid})"
        else:
            serves = _serves(table, u.pid) if u.comm == names.SK_HELPER else ""
            short = names.short(
                u.comm, u.pid, helper_uid=helper_uid, own_uid=uid, serves=serves
            )
            long = names.long(
                u.comm, u.pid, helper_uid=helper_uid, own_uid=uid, serves=serves
            )
        found.append(
            External(
                pid=u.pid,
                start=u.start,
                comm=u.comm,
                use=use,
                name=short,
                long_name=long,
                browser=u.comm in names.BROWSERS,
            )
        )
    return found


def unlisted_helpers(
    table: procs.Table, entries: Sequence[AnyEntry], uid: int
) -> list[KeyBusy]:
    """This user's polkit helpers that no live request or tombstone lists: a request whose companion
    is not running (old plugin, shell down) or not yet started. They hold back ssh and pkexec."""
    listed = listed_helpers(table, entries)
    return [
        KeyBusy(
            name="a polkit request",
            long_name=f"a polkit request (polkit-agent-he, pid {p.pid})",
        )
        for p in busy.polkit_helpers(table, uid)
        if (p.pid, p.start) not in listed
    ]


@dataclass(frozen=True)
class HelperProc:
    pid: int
    start: int
    unit: HelperUnit
    waiter: bool = False  # its root PAM waiter (auth-turn-pam) runs under it right now


def helper_procs(table: procs.Table, uid: int) -> list[HelperProc]:
    """This user's live polkit helpers with a readable unit name (the agent pid is in it), and
    whether the root waiter runs under each (a root process's stat and comm are world-readable)."""
    found: list[HelperProc] = []
    for p in busy.polkit_helpers(table, uid):
        unit = parse_helper_unit(procs.cgroup(p.pid))
        if unit is not None and unit.uid == uid:
            waiter = any(
                (c := table.live(child)) is not None and c.comm == WAITER_COMM
                for child in table.children.get(p.pid, [])
            )
            found.append(HelperProc(pid=p.pid, start=p.start, unit=unit, waiter=waiter))
    return found


@dataclass
class Debounce:
    """For cancelling only: an open shorter than one scan is ignored unless it is still there at
    the next scan (device enumeration opens every node for milliseconds); a lock counts at once.
    Waiting never uses it: an open seen now holds a request back for one more poll at most."""

    previous: set[tuple[int, int, Use]] = field(
        default_factory=set[tuple[int, int, Use]]
    )

    def __call__(self, found: Sequence[External]) -> list[External]:
        now: set[tuple[int, int, Use]] = {(e.pid, e.start, e.use) for e in found}
        keep = [
            e
            for e in found
            if e.use == "lock" or (e.pid, e.start, e.use) in self.previous
        ]
        self.previous = now
        return keep


@dataclass(frozen=True)
class Look:
    """One scan, for one decision."""

    table: procs.Table
    users: tuple[KeyUser, ...]
    externals: tuple[External, ...]  # everything seen in this scan
    steady: tuple[External, ...]  # those that passed the debounce (all, without one)
    unlisted: tuple[KeyBusy, ...]

    def busy(self) -> list[KeyBusy]:
        """What keeps the key from being free now: `lock` and `open` users (`waiting` ones queue)."""
        return [e.key_busy() for e in self.externals if e.use in ("lock", "open")]

    def taken(self, mine: frozenset[tuple[int, int]] = frozenset()) -> list[KeyBusy]:
        """`lock` and `open` users that are really there (debounced): only these cancel a request.
        `mine` are the asking request's own helpers (pid, start): a helper claimed after this scan
        was taken is still named here as another request, and must never cancel its own request."""
        return [
            e.key_busy()
            for e in self.steady
            if e.use in ("lock", "open") and (e.pid, e.start) not in mine
        ]


def look(
    entries: Sequence[AnyEntry],
    uid: int,
    *,
    debounce: Debounce | None = None,
    exclude: frozenset[int] = frozenset(),
) -> Look:
    table = procs.scan()
    users = key_users(table, exclude)
    found = externals(table, users, entries, uid)
    return Look(
        table=table,
        users=tuple(users),
        externals=tuple(found),
        steady=tuple(debounce(found) if debounce else found),
        unlisted=tuple(unlisted_helpers(table, entries, uid)),
    )
