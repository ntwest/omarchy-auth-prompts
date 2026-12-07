"""The turn list: one authentication at a time on the security key, in arrival order.

Entries are small JSON files in <runtime>/turns/, named by a counter taken under an flock on
turns/.lock. The lock is taken non-blocking with retries up to a deadline (LockTimeout after it:
callers fail open) and is never held while sleeping.

Two formats live side by side. ssh and pkexec entries stay version 1, so a C1 process still
running reads them (C1's validator accepts extra keys: owners, checking, pin_plug, bio, uv_retries,
token, cancel_requested). An ssh/pkexec entry lives while its process lives (pid and start time, not a
zombie); a pkexec entry in state "locked" lives while a process *holds* (not waits for) an FLOCK
on pkexec.lock; an ssh entry whose ssh has ended stays alive while `checking` (the wrong-PIN check
inside the turn) and one of its `owners` lives. polkit entries are version 2 (a C1 process ignores
them): one per request, written by its companion (`auth-turn polkit-session`). A polkit entry lives
while its companion lives; once the request ends it is a tombstone (`state` "done" or `cancelled`)
that stays, never blocking anyone, until every helper it lists is dead (at most `tombstone_max`).

ready() is the one rule every reader uses to decide whose turn it is.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import stat as stat_mod
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict, cast

import fido_locks
from pam_waiter import current_key

from authprompts.base import procs, settings
from authprompts.base.textutil import clean
from authprompts.turns.agent_context import ENVIRONMENT_VARIABLE, normalize, parse

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

    from authprompts.turns.agent_context import AgentContext

type Kind = Literal["ssh", "pkexec"]
type State = Literal["waiting", "active", "locked"]
type PolkitState = Literal["waiting", "turn", "done"]
type Outcome = Literal["turn", "timeout", "gone", "cancelled"]

VERSION = 1
POLKIT_VERSION = 2
MAX_ENTRY_BYTES = 4096
_POLKIT_LABEL = re.compile(r"^Authorize running '([^'\s]+)")


class LockTimeout(Exception):
    """turns/.lock stayed busy past the deadline."""


class Entry(TypedDict):
    """An ssh or pkexec entry (version 1)."""

    v: int
    seq: int
    kind: Kind
    state: State
    label: str
    requester: str
    pid: int
    pid_start: int
    pin_retries: NotRequired[int]
    pin_plug: NotRequired[str]  # keys.Reading.plug at the gate's reading
    bio: NotRequired[bool]  # keys.Reading.bio: the key has fingers enrolled
    uv_retries: NotRequired[int]  # keys.Reading.uv_retries: its fingerprint tries
    owners: NotRequired[
        list[list[int]]
    ]  # [pid, start] of our own processes on this entry
    checking: NotRequired[bool]  # the wrong-PIN check runs inside the turn
    token: NotRequired[str]  # the waiting notification's fixed summary token
    requesting_machine: NotRequired[str]  # local machine, independent of onward context
    agent_context: NotRequired[
        AgentContext
    ]  # optional requester-supplied display context
    cancel_requested: NotRequired[bool]  # `auth-turn cancel` (a notification click)


class PolkitEntry(TypedDict):
    """A polkit request (version 2), written by its companion."""

    v: int
    seq: int
    kind: Literal["polkit"]
    state: PolkitState
    label: str
    requester: str
    pid: int  # the companion
    pid_start: int
    agent: list[int]  # [pid, start] of our Quickshell
    links: int | None  # the pkexec entry this request continues
    helpers: list[list[int]]  # [pid, start, connection counter] of each claimed helper
    since: float  # wall clock: waiting started
    deadline: float  # wall clock: since + limit
    cancelled: bool
    token: str
    ended: NotRequired[float]  # wall clock: became a tombstone
    cancel_requested: NotRequired[bool]


type AnyEntry = Entry | PolkitEntry


@dataclass(frozen=True)
class KeyBusy:
    """Something outside the list that keeps the key from being free (display names only)."""

    name: str  # "Brave"
    long_name: str  # "Brave (brave, pid 4120)"
    browser: bool = False


@dataclass(frozen=True)
class Verdict:
    ready: bool
    place: int  # 1 + queued requests ahead (externals are named, not counted)
    ahead: AnyEntry | None = None  # the entry this one waits for
    busy: KeyBusy | None = None  # or what outside the list has the key


def _ints(value: object, length: int) -> bool:
    return (
        isinstance(value, list)
        and len(cast("list[object]", value)) == length
        and all(type(x) is int for x in cast("list[object]", value))
    )


def _valid_v1(d: dict[str, object]) -> Entry | None:
    if any(type(d.get(k)) is not int for k in ("v", "seq", "pid", "pid_start")):
        return None
    if d.get("kind") not in ("ssh", "pkexec") or d.get("state") not in (
        "waiting",
        "active",
        "locked",
    ):
        return None
    if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
        return None
    for key in ("pin_retries", "uv_retries"):
        if key in d and type(d[key]) is not int:
            return None
    for key in ("pin_plug", "token", "requesting_machine"):
        if key in d and not isinstance(d[key], str):
            return None
    for key in ("checking", "cancel_requested", "bio"):
        if key in d and type(d[key]) is not bool:
            return None
    if "agent_context" in d:
        value = d["agent_context"]
        normalized_context = normalize(value)
        if normalized_context is None:
            d.pop("agent_context")
        else:
            d["agent_context"] = normalized_context
    if "owners" in d:
        owners = d["owners"]
        if not isinstance(owners, list) or not all(
            _ints(o, 2) for o in cast("list[object]", owners)
        ):
            return None
    if d["v"] != VERSION:
        return None
    return cast("Entry", d)


def _valid_polkit(d: dict[str, object]) -> PolkitEntry | None:
    if d.get("v") != POLKIT_VERSION or d.get("kind") != "polkit":
        return None
    if any(type(d.get(k)) is not int for k in ("seq", "pid", "pid_start")):
        return None
    if (
        d.get("state") not in ("waiting", "turn", "done")
        or type(d.get("cancelled")) is not bool
    ):
        return None
    if not all(isinstance(d.get(k), str) for k in ("label", "requester", "token")):
        return None
    if not all(type(d.get(k)) in (int, float) for k in ("since", "deadline")):
        return None
    if not _ints(d.get("agent"), 2) or not (
        d.get("links") is None or type(d.get("links")) is int
    ):
        return None
    helpers = d.get("helpers")
    if not isinstance(helpers, list) or not all(
        _ints(h, 3) for h in cast("list[object]", helpers)
    ):
        return None
    if "ended" in d and type(d["ended"]) not in (int, float):
        return None
    if "cancel_requested" in d and type(d["cancel_requested"]) is not bool:
        return None
    return cast("PolkitEntry", d)


def _valid(data: object) -> AnyEntry | None:
    if not isinstance(data, dict):
        return None
    d = cast("dict[str, object]", data)
    return _valid_polkit(d) if d.get("kind") == "polkit" else _valid_v1(d)


def _read_small(path: Path, maxlen: int = MAX_ENTRY_BYTES) -> bytes | None:
    """Read a small file safely: no symlinks, FIFOs, or blocking, with a size cap."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat_mod.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, maxlen + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > maxlen:
        return None
    return data


def read_entry(path: Path) -> AnyEntry | None:
    """Read one entry without following links, blocking on FIFOs, or reading large files."""
    data = _read_small(path, MAX_ENTRY_BYTES)
    if data is None:
        return None
    try:
        return _valid(json.loads(data))
    except ValueError:
        return None


_MOUNTINFO_ESC = re.compile(r"\\([0-7]{3})")


def _unescape_mountinfo(field: str) -> str:
    return _MOUNTINFO_ESC.sub(lambda m: chr(int(m.group(1), 8)), field)


def _mount_device(path: Path) -> tuple[int, int] | None:
    """Superblock major:minor for `path` from mountinfo (matches /proc/locks on Btrfs)."""
    try:
        resolved = str(path.resolve())
        lines = (Path(procs.PROC) / "self" / "mountinfo").read_text().splitlines()
    except OSError:
        return None
    best_len = -1
    best_dev: tuple[int, int] | None = None
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        mount_point = _unescape_mountinfo(parts[4])
        if (
            mount_point == "/"
            or resolved == mount_point
            or resolved.startswith(mount_point + "/")
        ) and len(mount_point) > best_len:
            maj_s, sep, min_s = parts[2].partition(":")
            if sep and maj_s.isdigit() and min_s.isdigit():
                best_len = len(mount_point)
                best_dev = (int(maj_s), int(min_s))
    return best_dev


def flock_held(path: Path) -> bool:
    """True if some process holds (not merely waits for) an FLOCK on this file."""
    try:
        st = path.stat()
    except OSError:
        return False
    keys: dict[tuple[int, int, int], str] = {
        (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino): str(path)
    }
    mount_dev = _mount_device(path)
    if mount_dev is not None:
        keys[(mount_dev[0], mount_dev[1], st.st_ino)] = str(path)
    try:
        lines = (Path(procs.PROC) / "locks").read_text().splitlines()
    except OSError:
        return False
    return any(
        not waiting for _pid, _path, waiting in fido_locks.parse_locks(keys, lines)
    )


def is_tombstone(entry: PolkitEntry) -> bool:
    return entry["state"] == "done" or entry["cancelled"]


def refuses_turn(entry: PolkitEntry) -> bool:
    """`turn` may not be written over this entry: it is cancelled, ended, or a cancel is requested
    (a notification click, or the companion's own cancel)."""
    return (
        is_tombstone(entry) or "ended" in entry or entry.get("cancel_requested", False)
    )


def has_turn(entry: AnyEntry) -> bool:
    """The entry holds its turn: an ssh login on the key, a pkexec whose polkit flow runs, a polkit
    request shown to the user."""
    return entry["state"] in ("active", "locked", "turn")


def place_key(entry: AnyEntry) -> tuple[int, int]:
    """Queue order: a polkit request that continues a pkexec-queued entry takes that entry's place."""
    if entry["kind"] == "polkit" and entry["links"] is not None:
        return entry["links"], entry["seq"]
    return entry["seq"], entry["seq"]


# pkexec's own options before the program (polkit 127 pkexec.c): `--user NAME`, `--keep-cwd`,
# `--disable-internal-agent`, `--version`, `--help`.
_PKEXEC_VALUE_OPTS = frozenset({"--user", "-u"})


def program_of(label: str) -> str | None:
    """The program a pkexec entry ("pkexec [--user root] /usr/bin/true a") or a polkit request
    ("Authorize running '/usr/bin/true a'") runs, as a base name; None for anything else."""
    words = label.split()
    if words[:1] == ["pkexec"]:
        i = 1
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in _PKEXEC_VALUE_OPTS else 1
        return Path(words[i]).name if i < len(words) else None
    m = _POLKIT_LABEL.match(label)
    return Path(m.group(1)).name if m else None


def holds(entry: AnyEntry, polkit_live: bool) -> bool:
    """The entry holds the key's turn for everyone else. A locked pkexec entry does not while a
    polkit request is live: its key use happens only through a polkit flow, and that flow is (or,
    Quickshell running one flow at a time, waits behind) the live polkit request."""
    return has_turn(entry) and not (
        entry["kind"] == "pkexec" and entry["state"] == "locked" and polkit_live
    )


def places(live: Sequence[AnyEntry]) -> dict[int, tuple[int, int]]:
    """Each live entry's place in line (`place_key`), with one addition: while exactly one pkexec
    entry is locked and no polkit request links it, the first unlinked polkit request after it
    takes its place (its flow is almost certainly that pkexec's: the message named no program we
    could match, e.g. `--user`, a translation or a custom message)."""
    found = {e["seq"]: place_key(e) for e in live}
    locked = [e for e in live if e["kind"] == "pkexec" and e["state"] == "locked"]
    linked = {
        e["links"] for e in live if e["kind"] == "polkit" and e["links"] is not None
    }
    if len(locked) == 1 and locked[0]["seq"] not in linked:
        p = locked[0]
        heir = next(
            (
                e
                for e in sorted(live, key=lambda e: e["seq"])
                if e["kind"] == "polkit" and e["links"] is None and e["seq"] > p["seq"]
            ),
            None,
        )
        if heir is not None:
            found[heir["seq"]] = (p["seq"], heir["seq"])
    return found


def ready(
    me: AnyEntry,
    live: Sequence[AnyEntry],
    busy: Sequence[KeyBusy] = (),
    helpers: Sequence[KeyBusy] = (),
) -> Verdict:
    """Whether `me` may take its turn now, and if not, what it waits for.

    `live`: the live entries (`me` may be among them). `busy`: key users outside the list that
    hold the lock or have the key open. `helpers`: polkit helpers of this user that no entry lists
    (they hold back ssh and pkexec only).

    One head at a time, so no request can wait, directly or through others, for one that waits
    for it: an entry holding its turn (`holds`) blocks everyone; otherwise the head is the first
    eligible entry in place order (`places`), and everyone else waits for that head. While a
    polkit request is live, a pkexec entry is never the head and a locked one never blocks (so a
    polkit request never waits behind a pkexec-queued entry, linked or not), and a waiting pkexec
    entry keeps its place: ssh and pkexec entries behind it are not eligible either, only polkit
    requests (which the pkexec could not get past anyway, Quickshell running one flow at a time)."""
    everyone = [*(e for e in live if e["seq"] != me["seq"]), me]
    key = places(everyone)
    polkit_live = any(e["kind"] == "polkit" for e in everyone)
    waiting_pkexec = [
        key[e["seq"]] for e in everyone if e["kind"] == "pkexec" and not has_turn(e)
    ]
    held_back_after = min(waiting_pkexec) if polkit_live and waiting_pkexec else None

    def eligible(e: AnyEntry) -> bool:
        if has_turn(e) or (e["kind"] == "pkexec" and polkit_live):
            return False
        return not (
            e["kind"] != "polkit"
            and held_back_after is not None
            and key[e["seq"]] > held_back_after
        )

    holders = [e for e in everyone if e["seq"] != me["seq"] and holds(e, polkit_live)]
    queue = sorted((e for e in everyone if eligible(e)), key=lambda e: key[e["seq"]])
    mine = key[me["seq"]]
    ahead_count = sum(
        1
        for e in everyone
        if e["seq"] != me["seq"]
        and not has_turn(e)
        and key[e["seq"]] < mine
        and not (me["kind"] == "polkit" and e["kind"] == "pkexec")
    )
    place = 1 + len(holders) + ahead_count
    if holders:
        return Verdict(ready=False, place=place, ahead=holders[0])
    if has_turn(me):
        return Verdict(ready=True, place=place)
    if not eligible(me):
        head = queue[0] if queue else next(e for e in everyone if e["kind"] == "polkit")
        return Verdict(ready=False, place=place, ahead=head)
    if queue[0]["seq"] != me["seq"]:
        return Verdict(ready=False, place=place, ahead=queue[0])
    if busy:
        return Verdict(ready=False, place=place, busy=busy[0])
    if me["kind"] != "polkit" and helpers:
        return Verdict(ready=False, place=place, busy=helpers[0])
    return Verdict(ready=True, place=place)


def _helper_key(h: Sequence[int]) -> tuple[int, int]:
    """pam_waiter.current_key of a listed (pid, start, counter) helper: the one order for "newest"
    shared by the companion's claims and the root waiter."""
    return current_key((h[0], h[1], h[2]))


class TurnList:
    def __init__(
        self, root: Path | None = None, lock_wait: float | None = None
    ) -> None:
        self.root: Path = root or settings.runtime_dir()
        self.dir: Path = self.root / "turns"
        self.pkexec_lock: Path = self.root / "pkexec.lock"
        self.lock_wait: float = (
            settings.seconds("lock_wait") if lock_wait is None else lock_wait
        )

    def ensure(self) -> None:
        for d in (self.root, self.dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)

    @contextlib.contextmanager
    def locked(self) -> Generator[None]:
        self.ensure()
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + self.lock_wait
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(str(self.dir / ".lock")) from None
                    time.sleep(0.01)
            yield
        finally:
            os.close(fd)

    def _path(self, seq: int) -> Path:
        return self.dir / f"{seq}.json"

    def _write(self, path: Path, text: str) -> None:
        tmp = self.dir / f".tmp-{os.getpid()}"
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        tmp.replace(path)

    def _all(self) -> list[AnyEntry]:
        found: list[AnyEntry] = []
        for path in self.dir.glob("[0-9]*.json"):
            entry = read_entry(path)
            if entry is not None:
                found.append(entry)
        return sorted(found, key=lambda e: e["seq"])

    def _next_seq(self) -> int:
        try:
            data = _read_small(self.dir / ".seq", 20)
            current = int(data.decode().strip()) if data else 0
        except ValueError, UnicodeDecodeError, OSError:
            current = 0
        current = max([current, *(e["seq"] for e in self._all())])
        self._write(self.dir / ".seq", str(current + 1))
        return current + 1

    def register(
        self,
        kind: Kind,
        pid: int,
        label: str,
        requester: str,
        *,
        requesting_machine: str = "",
        expected_start: int | None = None,
        cleanup_owner: tuple[int, int] | None = None,
    ) -> Entry:
        proc = procs.stat(pid)
        if proc is None or (
            expected_start is not None and proc.start != expected_start
        ):
            raise ProcessLookupError(pid)
        with self.locked():
            seq = self._next_seq()
            entry: Entry = {
                "v": VERSION,
                "seq": seq,
                "kind": kind,
                "state": "waiting",
                "label": clean(label),
                "requester": clean(requester),
                "pid": pid,
                "pid_start": proc.start,
            }
            current, raw_context = procs.environ_value_current(
                proc, ENVIRONMENT_VARIABLE
            )
            if current and (agent_context := parse(raw_context)) is not None:
                entry["agent_context"] = agent_context
            if cleanup_owner is not None:
                if not procs.alive(*cleanup_owner):
                    raise ProcessLookupError(cleanup_owner[0])
                entry["owners"] = [list(cleanup_owner)]
                entry["checking"] = True
            if requesting_machine:
                entry["requesting_machine"] = clean(requesting_machine)
            encoded = json.dumps(entry)
            if (
                len(encoded.encode()) > MAX_ENTRY_BYTES - 256
                and "agent_context" in entry
            ):
                entry.pop("agent_context")
                encoded = json.dumps(entry)
            if len(encoded.encode()) > MAX_ENTRY_BYTES - 256:
                raise ValueError("turn context exceeds compatible queue entry limit")
            self._write(self._path(seq), encoded)
        return entry

    def _claim_link(self, program: str) -> Entry | None:
        """The oldest live, locked pkexec entry for `program` that no polkit request links yet."""
        taken = {
            e["links"]
            for e in self._all()
            if e["kind"] == "polkit" and e["links"] is not None
        }
        for e in self._all():
            if (
                e["kind"] == "pkexec"
                and e["state"] == "locked"
                and e["seq"] not in taken
                and program_of(e["label"]) == program
                and self.is_alive(e)
            ):
                return e
        return None

    def register_polkit(
        self,
        pid: int,
        label: str,
        requester: str,
        *,
        agent: tuple[int, int],
        token: str,
        limit: float,
        now: float | None = None,
    ) -> PolkitEntry:
        """A polkit request's entry; it links the pkexec-queued entry it continues (at most one
        request per pkexec entry, and only one that runs the same program)."""
        proc = procs.stat(pid)
        if proc is None:
            raise ProcessLookupError(pid)
        since = time.time() if now is None else now
        program = program_of(clean(label))
        with self.locked():
            seq = self._next_seq()
            link = self._claim_link(program) if program else None
            entry: PolkitEntry = {
                "v": POLKIT_VERSION,
                "seq": seq,
                "kind": "polkit",
                "state": "waiting",
                "label": clean(label),
                "requester": link["requester"] if link else clean(requester),
                "pid": pid,
                "pid_start": proc.start,
                "agent": [agent[0], agent[1]],
                "links": link["seq"] if link else None,
                "helpers": [],
                "since": since,
                "deadline": since + limit,
                "cancelled": False,
                "token": clean(token, 40),
            }
            self._write(self._path(seq), json.dumps(entry))
        return entry

    def update(
        self,
        seq: int,
        *,
        state: State | None = None,
        pin_retries: int | None = None,
        pin_plug: str | None = None,
        bio: bool | None = None,
        uv_retries: int | None = None,
        checking: bool | None = None,
        token: str | None = None,
        add_owner: tuple[int, int] | None = None,
    ) -> bool:
        """Change an ssh or pkexec entry; False if it is gone (or is not one)."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["kind"] == "polkit":
                return False
            if state is not None:
                entry["state"] = state
            if pin_retries is not None:
                entry["pin_retries"] = pin_retries
            if pin_plug is not None:
                entry["pin_plug"] = pin_plug
            if bio is not None:
                entry["bio"] = bio
            if uv_retries is not None:
                entry["uv_retries"] = uv_retries
            if checking is not None:
                entry["checking"] = checking
            if token is not None:
                entry["token"] = token
            if add_owner is not None and list(add_owner) not in entry.get("owners", []):
                entry["owners"] = [*entry.get("owners", []), list(add_owner)]
            self._write(self._path(seq), json.dumps(entry))
            return True

    def update_polkit(
        self,
        seq: int,
        *,
        state: PolkitState | None = None,
        cancelled: bool | None = None,
        ended: float | None = None,
        cancel_requested: bool | None = None,
    ) -> PolkitEntry | None:
        """Change a polkit entry; None if it is gone. `turn` is never written over a cancelled,
        ended or cancel-requested entry (`refuses_turn`: a cancel that landed first wins; the other
        fields are still written). A cancel after the turn keeps `state: "turn"` beside
        `cancel_requested: true` (written at once by the companion; the waiter then waits) and,
        once marked, `cancelled: true` (the waiter skips)."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["kind"] != "polkit":
                return None
            if state is not None and not (state == "turn" and refuses_turn(entry)):
                entry["state"] = state
            if cancel_requested is not None:
                entry["cancel_requested"] = cancel_requested
            if cancelled is not None:
                entry["cancelled"] = cancelled
            if ended is not None:
                entry["ended"] = ended
            self._write(self._path(seq), json.dumps(entry))
            return entry

    def request_cancel(self, seq: int, start: int) -> bool:
        """Request cancellation with PID/start checks. The entry must still be waiting."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if (
                entry is None
                or entry["pid_start"] != start
                or entry["state"] != "waiting"
            ):
                return False
            if entry["kind"] == "polkit" and is_tombstone(entry):
                return False
            if not self.is_alive(entry):
                return False
            entry["cancel_requested"] = True
            self._write(self._path(seq), json.dumps(entry))
            return True

    def _mark(self) -> tuple[int, int]:
        """The helper high-water mark: (start ticks, connection counter) of the newest helper any
        request has claimed."""
        data = _read_small(self.dir / ".helpers", 64)
        try:
            start, nr = (int(x) for x in (data or b"").decode().split())
        except ValueError:
            return 0, 0
        return start, nr

    def claim_helpers(
        self,
        seq: int,
        candidates: Sequence[tuple[int, int, int]],
        *,
        state: PolkitState | None = None,
    ) -> PolkitEntry | None:
        """Add to request `seq` the candidate helpers (pid, start, counter) that are its own; set
        `state` in the same write (so its waiter never sees the helper listed with a stale state).

        The caller passes only helpers of its own agent and uid. A candidate is taken when no entry
        lists it, it is newer than the high-water mark, and newer than every helper a tombstone of
        the same agent lists (a lingering helper of an earlier request is never adopted, and the
        next request's own helper, which starts before that tombstone is written, still is). The
        first claim takes only the newest candidate; later ones (a wrong password restarts the PAM
        session on the same request) only candidates newer than the request's current helper.
        Order and "newest" are by (start ticks, counter), the waiter's `current_key`. The mark
        advances. None if `seq` is gone or a tombstone (a tombstone never claims). A `turn` asked of
        a cancel-requested entry is refused (`refuses_turn`); the claim itself still happens."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["kind"] != "polkit" or is_tombstone(entry):
                return None
            everything = self._all()
            listed = {
                (h[0], h[1])
                for e in everything
                if e["kind"] == "polkit"
                for h in e["helpers"]
            }
            floor = max(
                (
                    _helper_key(h)
                    for e in everything
                    if e["kind"] == "polkit"
                    and is_tombstone(e)
                    and e["agent"][0] == entry["agent"][0]
                    for h in e["helpers"]
                ),
                default=(0, 0),
            )
            mark = max(self._mark(), floor)
            new = sorted(
                (
                    c
                    for c in candidates
                    if (c[0], c[1]) not in listed and _helper_key(c) > mark
                ),
                key=_helper_key,
            )
            if entry["helpers"]:
                newest = max(_helper_key(h) for h in entry["helpers"])
                new = [c for c in new if _helper_key(c) > newest]
            else:
                new = new[-1:]
            if new:
                entry["helpers"] = [
                    *entry["helpers"],
                    *([pid, start, nr] for pid, start, nr in new),
                ]
                self._write(self.dir / ".helpers", f"{new[-1][1]} {new[-1][2]}")
            if new or state is not None:
                if state is not None and not (state == "turn" and refuses_turn(entry)):
                    entry["state"] = state
                self._write(self._path(seq), json.dumps(entry))
            return entry

    def get(self, seq: int) -> AnyEntry | None:
        return read_entry(self._path(seq))

    def remove(self, seq: int) -> None:
        with self.locked():
            self._path(seq).unlink(missing_ok=True)

    def is_alive(self, entry: AnyEntry) -> bool:
        if entry["kind"] == "polkit":
            return not is_tombstone(entry) and procs.alive(
                entry["pid"], entry["pid_start"]
            )
        if procs.alive(entry["pid"], entry["pid_start"]):
            if entry["kind"] == "pkexec" and entry["state"] == "locked":
                return flock_held(self.pkexec_lock)
            return True
        return entry.get("checking", False) and any(
            procs.alive(p, s) for p, s in entry.get("owners", [])
        )

    def _stale(self, entry: AnyEntry, now: float) -> bool:
        """Not live, and not a tombstone worth keeping (some helper alive, within tombstone_max)."""
        if self.is_alive(entry):
            return False
        if entry["kind"] != "polkit":
            return True
        if not any(procs.alive(pid, start) for pid, start, _ in entry["helpers"]):
            return True
        try:
            ended = entry.get("ended", self._path(entry["seq"]).stat().st_mtime)
        except OSError:
            return True
        return now - ended >= settings.seconds("tombstone_max")

    def live(self) -> list[AnyEntry]:
        """Live entries in order; prunes stale entries and dead writers' temp files (under the lock).
        Tombstones whose helpers still live are kept on disk but not returned."""
        now = time.time()
        with self.locked():
            keep: list[AnyEntry] = []
            for entry in self._all():
                if self.is_alive(entry):
                    keep.append(entry)
                elif self._stale(entry, now):
                    self._path(entry["seq"]).unlink(missing_ok=True)
            for tmp in self.dir.glob(".tmp-*"):
                pid = tmp.name.removeprefix(".tmp-")
                if pid.isdigit() and procs.stat(int(pid)) is None:
                    tmp.unlink(missing_ok=True)
            return keep

    def entries(self) -> list[AnyEntry]:
        """Every readable entry, live or not (tombstones too), for ownership: no lock, no cleanup."""
        if not self.dir.is_dir():
            return []
        return self._all()

    def snapshot(self) -> list[AnyEntry]:
        """Live entries in order, for display: no lock, no cleanup."""
        return [e for e in self.entries() if self.is_alive(e)]

    def find_pid(self, pid: int, start: int) -> AnyEntry | None:
        return next(
            (e for e in self.snapshot() if e["pid"] == pid and e["pid_start"] == start),
            None,
        )


def wait_turn(
    tl: TurnList,
    seq: int,
    *,
    timeout: float,
    verdict: Callable[[AnyEntry, list[AnyEntry]], Verdict] = ready,
    poll: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    on_wait: Callable[[Verdict, float], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> Outcome:
    """Wait until `verdict` says `seq` may go; then mark it active.

    "gone": the entry disappeared (its process died, or someone removed it). "cancelled": a cancel
    was requested (`auth-turn cancel`). `on_wait` is called on every poll while waiting, with the
    verdict and the seconds waited so far."""
    interval = settings.seconds("waiter_poll") if poll is None else poll
    started = clock()
    while True:
        if cancelled is not None and cancelled():
            return "cancelled"
        entries = tl.live()
        me = next((e for e in entries if e["seq"] == seq), None)
        if me is None:
            return "gone"
        if me.get("cancel_requested", False):
            return "cancelled"
        v = verdict(me, entries)
        if v.ready:
            if cancelled is not None and cancelled():
                return "cancelled"
            if not tl.update(seq, state="active"):
                return "gone"
            return "turn"
        if on_wait is not None:
            on_wait(v, clock() - started)
        if clock() - started >= timeout:
            return "timeout"
        sleep(interval)
