"""Read-only views of /proc: stat, liveness, cmdline, uid, cgroup, wchan, environment, the tree.

Nothing here signals anything or opens anything but /proc files; PROC is a seam for tests.
`scan()` reads every process once; callers that look at several processes per poll use one scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

PROC = "/proc"


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    state: str
    start: int  # field 22 of stat: clock ticks after boot
    comm: str
    tty_nr: int = 0  # field 7 of stat: controlling terminal device number


def _read(pid: int, name: str) -> str | None:
    try:
        return (Path(PROC) / str(pid) / name).read_text(errors="replace")
    except OSError:
        return None


def stat(pid: int) -> Proc | None:
    raw = _read(pid, "stat")
    if raw is None:
        return None
    try:
        comm = raw[raw.index("(") + 1 : raw.rindex(")")]
        fields = raw[
            raw.rindex(")") + 2 :
        ].split()  # the name may contain spaces and ")"
        return Proc(
            pid=pid,
            ppid=int(fields[1]),
            state=fields[0],
            start=int(fields[19]),
            comm=comm,
            tty_nr=int(fields[4]),
        )
    except ValueError, IndexError:
        return None


def alive(pid: int, start: int) -> bool:
    p = stat(pid)
    return p is not None and p.start == start and p.state != "Z"


def cmdline(pid: int) -> list[str]:
    try:
        raw = (Path(PROC) / str(pid) / "cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode(errors="surrogateescape") for part in raw.split(b"\0") if part]


def uid(pid: int) -> int | None:
    status = _read(pid, "status")
    if status is None:
        return None
    for line in status.splitlines():
        if line.startswith("Uid:"):
            try:
                return int(line.split()[1])
            except IndexError, ValueError:
                return None
    return None


def cgroup(pid: int) -> str:
    return (_read(pid, "cgroup") or "").strip()


def wchan(pid: int) -> str:
    """Kernel function the process sleeps in, without a ".constprop.0"-style suffix."""
    return (_read(pid, "wchan") or "").strip().split(".", 1)[0]


def connecting(pid: int) -> bool:
    """True while one of the process's TCP sockets is still in SYN_SENT (a blocking connect)."""
    inodes: set[str] = set()
    try:
        for link in (Path(PROC) / str(pid) / "fd").iterdir():
            try:
                target = str(link.readlink())
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes.add(target[8:-1])
    except OSError:
        return False
    if not inodes:
        return False
    for name in ("tcp", "tcp6"):
        try:
            lines = (
                (Path(PROC) / "net" / name).read_text(errors="replace").splitlines()[1:]
            )
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) > 9 and cols[3] == "02" and cols[9] in inodes:
                return True
    return False


def holds_open(path: Path) -> bool:
    """True if a live process (one whose fd links we may read: our own) has `path` open."""
    want = str(path)
    try:
        names = [p.name for p in Path(PROC).iterdir() if p.name.isdigit()]
    except OSError:
        return False
    for name in names:
        try:
            for link in (Path(PROC) / name / "fd").iterdir():
                try:
                    if str(link.readlink()) == want:
                        return True
                except OSError:
                    continue
        except OSError:
            continue
    return False


def _environ_value(raw: bytes, name: str) -> str | None:
    """One named value from a NUL-separated process environment."""
    prefix = name.encode() + b"="
    for item in raw.split(b"\0"):
        if item.startswith(prefix):
            return item[len(prefix) :].decode(errors="replace")
    return None


def _environ(pid: int) -> bytes | None:
    try:
        return (Path(PROC) / str(pid) / "environ").read_bytes()
    except OSError:
        return None


def environ_value(pid: int, name: str) -> str | None:
    """One variable of a process's starting environment (own processes only; else None)."""
    raw = _environ(pid)
    return _environ_value(raw, name) if raw is not None else None


def environ_value_current(proc: Proc, name: str) -> tuple[bool, str | None]:
    """Whether `proc` still names one process, and one environment value when it does.

    PID reuse or an unreadable environment leaves the caller without a value, rather than reading
    configuration from a different process.
    """
    before = stat(proc.pid)
    if before is None or before.start != proc.start:
        return False, None
    raw = _environ(proc.pid)
    after = stat(proc.pid)
    if raw is None or after is None or after.start != proc.start:
        return False, None
    return True, _environ_value(raw, name)


@dataclass
class Table:
    """Every process, read once."""

    procs: dict[int, Proc] = field(default_factory=dict[int, Proc])
    children: dict[int, list[int]] = field(default_factory=dict[int, list[int]])

    def descendants(self, pid: int) -> set[int]:
        found: set[int] = set()
        stack = [pid]
        while stack:
            for child in self.children.get(stack.pop(), []):
                if child not in found:
                    found.add(child)
                    stack.append(child)
        return found

    def live(self, pid: int) -> Proc | None:
        p = self.procs.get(pid)
        return p if p is not None and p.state != "Z" else None


def scan() -> Table:
    table = Table()
    try:
        names = [p.name for p in Path(PROC).iterdir() if p.name.isdigit()]
    except OSError:
        return table
    for name in names:
        p = stat(int(name))
        if p is not None:
            table.procs[p.pid] = p
            table.children.setdefault(p.ppid, []).append(p.pid)
    return table


def processes() -> list[Proc]:
    return list(scan().procs.values())


def ancestors(pid: int) -> list[Proc]:
    """`pid` itself, then its parent, and so on up the tree."""
    chain: list[Proc] = []
    current = stat(pid)
    while current is not None and len(chain) < 64:
        chain.append(current)
        if current.ppid <= 0 or current.ppid == current.pid:
            break
        current = stat(current.ppid)
    return chain


def descendants(pid: int) -> set[int]:
    return scan().descendants(pid)
