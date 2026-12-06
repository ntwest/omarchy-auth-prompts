"""Shared FIDO device discovery and /proc/locks parsing.

This exists because the same parser was written three times -- in security-key-status.py,
fido-wait-free.py and fido-contention-watch.py -- and two of the copies were wrong, in opposite
and dangerous directions. An adversarial review on 2026-09-20 found:

  * a blocked waiter prints as "2: -> FLOCK ADVISORY WRITE 4343 00:07:1556 0 EOF", so indexing a
    fixed field lands on "WRITE"; the ValueError was swallowed and the waiter dropped. A second
    libfido2 caller *blocked on the flock* -- the safe, serialising case -- was then reported as
    lockless and flagged DANGEROUS.
  * matching only the inode, as a suffix, attributed locks on unrelated files to the key. Hidraw
    inodes here are 770-1556 and live /proc/locks routinely holds entries at 69, 70, 111, 143 on
    other devices, so a process holding any such lock was wrongly exempted from the risky set --
    reopening the very collision the check exists to prevent.
  * no lock-type filter, so POSIX and OFDLCK entries counted; libfido2 uses flock(2), and only an
    flock holder is the safe kind. OFD entries also report pid -1.

None of that is hypothetical; each was reproduced. One correct implementation, imported everywhere.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from collections.abc import Iterable, Set

FIDO_USAGE_PAGE = bytes(
    [0x06, 0xD0, 0xF1]
)  # HID item: Usage Page (vendor-defined 0xF1D0, FIDO)
LOCKS_PATH = "/proc/locks"
# Roots of the trees read below; tests point them at a fake tree.
SYSFS_HIDRAW = "/sys/class/hidraw"
DEV_DIR = "/dev"
PROC = "/proc"

type NodeKey = tuple[int, int, int]
"""(major, minor, inode) of a device file, as /proc/locks identifies it."""
type Nodes = dict[NodeKey, str]


class Opener(TypedDict):
    pid: int
    comm: str
    hidraw: str
    locked: bool


def _descriptor(name: str) -> bytes:
    return (Path(SYSFS_HIDRAW) / name / "device/report_descriptor").read_bytes()


def is_fido(path: str) -> bool:
    """True if this hidraw node's HID report descriptor declares the FIDO usage page.

    Read from sysfs, so it opens no device: the descriptor is kernel-cached and world-readable,
    while /dev/hidrawN is not. Opening the device to find out what the device is would risk the
    concurrent-access wedge this whole area exists to avoid.
    """
    try:
        return FIDO_USAGE_PAGE in _descriptor(Path(path).name)
    except OSError:
        return False


def fido_nodes() -> tuple[Nodes, int]:
    """{(major, minor, inode): path} for every FIDO hidraw node, and how many nodes could not be
    read. Keyed so a device reachable under two names is counted once, and so locks can be matched
    exactly."""
    nodes: Nodes = {}
    unreadable = 0
    for node in sorted(Path(DEV_DIR).glob("hidraw*")):
        path = str(node)
        try:
            if FIDO_USAGE_PAGE not in _descriptor(Path(path).name):
                continue
            st = Path(path).stat()
        except OSError:
            unreadable += 1
            continue
        nodes[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = path
    return nodes, unreadable


def parse_locks(
    nodes: Nodes, lines: Iterable[str] | None = None
) -> list[tuple[int, str, bool]]:
    """[(pid, path, waiting)] for flock holders and waiters on any of these nodes.

    Tokens are read from the front after stripping the ordinal and an optional "->", never by a
    fixed index from either end, because a waiter line has one extra leading token.
    """
    if lines is None:
        try:
            lines = Path(LOCKS_PATH).read_text().splitlines()
        except OSError:
            return []
    found: list[tuple[int, str, bool]] = []
    for line in lines:
        tokens = line.split()
        if not tokens:
            continue
        if tokens[0].endswith(":"):  # the ordinal, "1:"
            tokens = tokens[1:]
        waiting = False
        if tokens and tokens[0] == "->":  # blocked waiter on the lock above
            waiting = True
            tokens = tokens[1:]
        # Only flock(2) matters: libfido2 takes one, and only an flock holder serialises safely.
        if len(tokens) < 5 or tokens[0] != "FLOCK":
            continue
        try:
            pid = int(tokens[3])
            major, minor, inode = tokens[4].split(":")
            key = (int(major, 16), int(minor, 16), int(inode))
        except ValueError:
            continue
        if pid <= 0:  # OFD locks report -1; no owning pid to blame
            continue
        if key in nodes:
            found.append((pid, nodes[key], waiting))
    return found


def process_name(pid: int) -> str:
    try:
        return (Path(PROC) / str(pid) / "comm").read_text().strip()
    except OSError:
        return "?"


def openers(
    nodes: Nodes,
    exclude: Set[int] = frozenset(),
    locking: Set[tuple[int, str]] = frozenset(),
) -> tuple[list[Opener], int]:
    """Processes with a FIDO node open, each tagged with whether they also lock *that* node.

    `locking` is a set of (pid, path): a process may hold an flock on one key while having a
    second key open without one, and the unlocked one is still dangerous.

    `unreadable` counts processes whose /proc/<pid>/fd could not be read -- other users' when
    running unprivileged, or any user's when running as root without CAP_DAC_READ_SEARCH and
    CAP_SYS_PTRACE. Those are not absences, and must not be reported as "nothing there".
    """
    wanted = set(nodes.values())
    found: list[Opener] = []
    unreadable = 0
    for fd_dir in Path(PROC).glob("[0-9]*/fd"):
        try:
            pid = int(fd_dir.parent.name)
        except ValueError:
            continue
        if pid in exclude:
            continue
        try:
            links = {str(fd.readlink()) for fd in fd_dir.iterdir()}
        except OSError:
            unreadable += 1
            continue
        found.extend(
            {
                "pid": pid,
                "comm": process_name(pid),
                "hidraw": path,
                "locked": (pid, path) in locking,
            }
            for path in sorted(links & wanted)
        )
    return found, unreadable
