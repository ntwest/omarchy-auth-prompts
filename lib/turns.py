"""The turn list: one live authentication prompt at a time, in arrival order.

Entries are small JSON files in <runtime>/turns/, named by a counter taken under an flock on
turns/.lock. The lock is taken non-blocking with retries up to a deadline (LockTimeout after it:
callers fail open) and is never held while sleeping. An entry lives while its process lives (pid
and start time, not a zombie), except a pkexec entry in state "locked", which lives while a
process *holds* (not waits for) an FLOCK on pkexec.lock: flock(1) takes it from a child process,
and pkexec's close-on-exec sweep drops it when the root command starts.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import stat as stat_mod
import time
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict, cast

import fido_locks
import procs
import settings
from textutil import clean

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

type Kind = Literal["ssh", "pkexec"]
type State = Literal["waiting", "active", "locked"]
type Outcome = Literal["turn", "timeout", "gone"]

VERSION = 1
MAX_ENTRY_BYTES = 4096


class LockTimeout(Exception):
    """turns/.lock stayed busy past the deadline."""


class Entry(TypedDict):
    v: int
    seq: int
    kind: Kind
    state: State
    label: str
    requester: str
    pid: int
    pid_start: int
    pin_retries: NotRequired[int]


def _valid(data: object) -> Entry | None:
    if not isinstance(data, dict):
        return None
    d = cast("dict[str, object]", data)
    if any(type(d.get(k)) is not int for k in ("v", "seq", "pid", "pid_start")):
        return None
    if d.get("kind") not in ("ssh", "pkexec") or d.get("state") not in ("waiting", "active", "locked"):
        return None
    if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
        return None
    if "pin_retries" in d and type(d["pin_retries"]) is not int:
        return None
    if d["v"] != VERSION:
        return None
    return cast("Entry", d)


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


def read_entry(path: Path) -> Entry | None:
    """Read one entry without following links, blocking on FIFOs, or reading large files."""
    data = _read_small(path, MAX_ENTRY_BYTES)
    if data is None:
        return None
    try:
        return _valid(json.loads(data))
    except ValueError:
        return None


def flock_held(path: Path) -> bool:
    """True if some process holds (not merely waits for) an FLOCK on this file."""
    try:
        st = path.stat()
    except OSError:
        return False
    key = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    try:
        lines = (Path(procs.PROC) / "locks").read_text().splitlines()
    except OSError:
        return False
    return any(not waiting for _pid, _path, waiting in fido_locks.parse_locks({key: str(path)}, lines))


class TurnList:
    def __init__(self, root: Path | None = None, lock_wait: float | None = None) -> None:
        self.root: Path = root or settings.runtime_dir()
        self.dir: Path = self.root / "turns"
        self.pkexec_lock: Path = self.root / "pkexec.lock"
        self.lock_wait: float = settings.seconds("lock_wait") if lock_wait is None else lock_wait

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

    def _all(self) -> list[Entry]:
        found: list[Entry] = []
        for path in self.dir.glob("[0-9]*.json"):
            entry = read_entry(path)
            if entry is not None:
                found.append(entry)
        return sorted(found, key=lambda e: e["seq"])

    def _next_seq(self) -> int:
        try:
            data = _read_small(self.dir / ".seq", 20)
            current = int(data.decode().strip()) if data else 0
        except (ValueError, UnicodeDecodeError, OSError):
            current = 0
        current = max([current, *(e["seq"] for e in self._all())])
        self._write(self.dir / ".seq", str(current + 1))
        return current + 1

    def register(self, kind: Kind, pid: int, label: str, requester: str) -> Entry:
        proc = procs.stat(pid)
        if proc is None:
            raise ProcessLookupError(pid)
        with self.locked():
            seq = self._next_seq()
            entry: Entry = {"v": VERSION, "seq": seq, "kind": kind, "state": "waiting",
                            "label": clean(label), "requester": clean(requester),
                            "pid": pid, "pid_start": proc.start}
            self._write(self._path(seq), json.dumps(entry))
        return entry

    def update(self, seq: int, *, state: State | None = None, pin_retries: int | None = None) -> bool:
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None:
                return False
            if state is not None:
                entry["state"] = state
            if pin_retries is not None:
                entry["pin_retries"] = pin_retries
            self._write(self._path(seq), json.dumps(entry))
            return True

    def remove(self, seq: int) -> None:
        with self.locked():
            self._path(seq).unlink(missing_ok=True)

    def is_alive(self, entry: Entry) -> bool:
        if not procs.alive(entry["pid"], entry["pid_start"]):
            return False
        if entry["kind"] == "pkexec" and entry["state"] == "locked":
            return flock_held(self.pkexec_lock)
        return True

    def live(self) -> list[Entry]:
        """Live entries in order; removes stale ones and dead writers' temp files (under the lock)."""
        with self.locked():
            keep: list[Entry] = []
            for entry in self._all():
                if self.is_alive(entry):
                    keep.append(entry)
                else:
                    self._path(entry["seq"]).unlink(missing_ok=True)
            for tmp in self.dir.glob(".tmp-*"):
                pid = tmp.name.removeprefix(".tmp-")
                if pid.isdigit() and procs.stat(int(pid)) is None:
                    tmp.unlink(missing_ok=True)
            return keep

    def snapshot(self) -> list[Entry]:
        """Live entries in order, for display: no lock, no cleanup."""
        if not self.dir.is_dir():
            return []
        return [e for e in self._all() if self.is_alive(e)]

    def find_pid(self, pid: int, start: int) -> Entry | None:
        return next((e for e in self.snapshot() if e["pid"] == pid and e["pid_start"] == start), None)


def wait_turn(tl: TurnList, seq: int, *, timeout: float, busy: Callable[[], bool],
              poll: float | None = None, clock: Callable[[], float] = time.monotonic,
              sleep: Callable[[float], None] = time.sleep,
              on_wait: Callable[[Entry | None], None] | None = None) -> Outcome:
    """Wait until `seq` is the first live entry and `busy()` is false; then mark it active.

    "gone" if the entry disappeared (its process died, or someone removed it). `on_wait` is called
    once, the first time it must wait, with the entry ahead (None: busy without an entry, i.e. a
    polkit dialog or another ssh's key use)."""
    interval = settings.seconds("waiter_poll") if poll is None else poll
    deadline = clock() + timeout
    announced = False
    while True:
        entries = tl.live()
        if not any(e["seq"] == seq for e in entries):
            return "gone"
        if entries[0]["seq"] == seq and not busy():
            if not tl.update(seq, state="active"):
                return "gone"
            return "turn"
        if not announced and on_wait is not None:
            on_wait(entries[0] if entries[0]["seq"] != seq else None)
            announced = True
        if clock() >= deadline:
            return "timeout"
        sleep(interval)
