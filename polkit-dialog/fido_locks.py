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

import glob
import os

FIDO_USAGE_PAGE = bytes([0x06, 0xD0, 0xF1])  # HID item: Usage Page (vendor-defined 0xF1D0, FIDO)
LOCKS_PATH = "/proc/locks"


def is_fido(path):
    """True if this hidraw node's HID report descriptor declares the FIDO usage page.

    Read from sysfs, so it opens no device: the descriptor is kernel-cached and world-readable,
    while /dev/hidrawN is not. Opening the device to find out what the device is would risk the
    concurrent-access wedge this whole area exists to avoid.
    """
    name = os.path.basename(path)
    try:
        with open(f"/sys/class/hidraw/{name}/device/report_descriptor", "rb") as fh:
            return FIDO_USAGE_PAGE in fh.read()
    except OSError:
        return False


def fido_nodes():
    """{(major, minor, inode): path} for every FIDO hidraw node. Keyed so a device reachable
    under two names is counted once, and so locks can be matched exactly."""
    nodes = {}
    unreadable = 0
    for path in sorted(glob.glob("/dev/hidraw*")):
        name = os.path.basename(path)
        try:
            with open(f"/sys/class/hidraw/{name}/device/report_descriptor", "rb") as fh:
                if FIDO_USAGE_PAGE not in fh.read():
                    continue
            st = os.stat(path)
        except OSError:
            unreadable += 1
            continue
        nodes[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = path
    return nodes, unreadable


def parse_locks(nodes, lines=None):
    """[(pid, path, waiting)] for flock holders and waiters on any of these nodes.

    Tokens are read from the front after stripping the ordinal and an optional "->", never by a
    fixed index from either end, because a waiter line has one extra leading token.
    """
    if lines is None:
        try:
            with open(LOCKS_PATH) as fh:
                lines = fh.readlines()
        except OSError:
            return []
    found = []
    for line in lines:
        tokens = line.split()
        if not tokens:
            continue
        if tokens[0].endswith(":"):          # the ordinal, "1:"
            tokens = tokens[1:]
        waiting = False
        if tokens and tokens[0] == "->":     # blocked waiter on the lock above
            waiting = True
            tokens = tokens[1:]
        # Only flock(2) matters: libfido2 takes one, and only an flock holder serialises safely.
        if len(tokens) < 5 or tokens[0] != "FLOCK":
            continue
        try:
            pid = int(tokens[3])
            major, minor, inode = tokens[4].split(":")
            key = (int(major, 16), int(minor, 16), int(inode))
        except (ValueError, IndexError):
            continue
        if pid <= 0:                          # OFD locks report -1; no owning pid to blame
            continue
        if key in nodes:
            found.append((pid, nodes[key], waiting))
    return found


def process_name(pid):
    try:
        with open(f"/proc/{pid}/comm") as fh:
            return fh.read().strip()
    except OSError:
        return "?"


def openers(nodes, exclude=frozenset(), locking=frozenset()):
    """Processes with a FIDO node open, each tagged with whether they also lock *that* node.

    `locking` is a set of (pid, path): a process may hold an flock on one key while having a
    second key open without one, and the unlocked one is still dangerous.

    `unreadable` counts processes whose /proc/<pid>/fd could not be read -- other users' when
    running unprivileged, or any user's when running as root without CAP_DAC_READ_SEARCH and
    CAP_SYS_PTRACE. Those are not absences, and must not be reported as "nothing there".
    """
    wanted = set(nodes.values())
    found = []
    unreadable = 0
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        try:
            pid = int(fd_dir.split("/")[2])
        except ValueError:
            continue
        if pid in exclude:
            continue
        try:
            links = {os.readlink(os.path.join(fd_dir, fd)) for fd in os.listdir(fd_dir)}
        except OSError:
            unreadable += 1
            continue
        for path in sorted(links & wanted):
            found.append({"pid": pid, "comm": process_name(pid), "hidraw": path,
                          "locked": (pid, path) in locking})
    return found, unreadable
