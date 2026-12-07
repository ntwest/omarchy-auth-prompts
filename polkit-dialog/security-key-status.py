#!/usr/bin/env python3
"""Report which processes hold or wait for a security key's device lock. Read-only.

pam_u2f opens a key's /dev/hidraw node through libfido2, which takes an exclusive flock and keeps it
while waiting for a touch. Cancelling a polkit request does not stop that wait: the helper keeps the
lock until the key times out (~30 s) or is touched (a touch then only ends the wait; polkit refuses
the late result with "No session for cookie"). A new request's helper waits for the same lock, so
its dialog would sit silent. The dialog runs this script to tell those cases apart: a polkit helper
holding the lock that started before the current request is an orphan from a cancelled one; any
other holder (ssh, ssh-keygen, systemd-cryptenroll, fido2-* tools: libfido2 users) is a different
program waiting for its own touch, which a touch would approve, so the dialog must not suggest one.
Browsers take no lock: Brave keeps the device open (no flock) while its security-key window is on
screen, and a request it has sent makes pam_u2f's check fail at once. So the script also lists
same-user processes that have a key's device open ("openers"), for the dialog to explain a fast
drop to the password field.

Only FIDO devices count: hidraw nodes whose HID report descriptor declares usage page 0xF1D0
(/sys/class/hidraw/hidrawN/device/report_descriptor), so keyboards, mice or a UPS opened by other
software are ignored.

Prints one JSON line:

  {"holders": [{"pid": 1, "comm": "polkit-agent-he", "hidraw": "/dev/hidraw1", "ageMs": 31250}],
   "waiters": [{"pid": 2, "comm": "polkit-agent-he", "hidraw": "/dev/hidraw1", "ageMs": 480}],
   "openers": [{"pid": 3, "comm": "brave", "hidraw": "/dev/hidraw1", "locked": false}]}

`"locked": false` is the dangerous class: device open, no flock. See openers() for why.

comm is the process name as the kernel keeps it (15 characters; polkit-agent-helper-1 is
"polkit-agent-he").

ageMs is how long the helper has been running, measured on the boot clock its start time uses
(10 ms resolution). The caller compares it with the age of its own request; wall-clock start times
would inherit the whole-second precision of the boot time in /proc/stat. Nothing is opened or
changed: the script only reads /proc/locks, /proc/<pid>/comm, /proc/<pid>/stat, /proc/<pid>/fd
links (readable for the user's own processes), the report descriptors in /sys, and stats
/dev/hidraw*.

  security-key-status.py [--locks FILE]
  security-key-status.py --count      print how many FIDO devices are present, and nothing else

--count exists so the polkit dialog can count keys without opening one. `fido2-token -L` was used
for this until 2026-09-20, when it was shown to wedge the key's FIDO applet if it lands alongside
pam_u2f's assertion -- five seconds of overlap was enough, and the dialog ran it concurrently with
every authentication. This reads the HID report descriptor out of sysfs instead: no open, no
flock, no CTAPHID traffic, so it cannot collide with anything.

--locks reads another locks file, for testing.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fido_locks


class LockEntry(TypedDict):
    pid: int
    comm: str
    hidraw: str
    ageMs: int | None


class Status(TypedDict, total=False):
    holders: list[LockEntry]
    waiters: list[LockEntry]
    openers: list[fido_locks.Opener]
    error: str
    unreadable: int


def process_age_ms(pid: int, now_ms: int, ticks: int) -> int | None:
    """Age from field 22 of /proc/<pid>/stat: start time in clock ticks after boot."""
    try:
        stat = (Path(fido_locks.PROC) / str(pid) / "stat").read_text()
    except OSError:
        return None
    fields = stat[stat.rindex(")") + 2 :].split()  # the command name may contain spaces
    return now_ms - int(fields[19]) * 1000 // ticks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--count",
        action="store_true",
        help="print the number of FIDO devices present, then exit",
    )
    parser.add_argument("--locks", default="/proc/locks")
    args = parser.parse_args(argv)
    count: bool = args.count
    locks_path: str = args.locks

    if count:
        # Opens nothing: the report descriptor is read out of sysfs.
        nodes, unreadable = fido_locks.fido_nodes()
        print(len(nodes))
        if unreadable:
            # Exit non-zero so the caller can tell a degraded count from a real zero. The count is
            # still printed, so a caller that ignores the status is no worse off than before.
            print(f"{unreadable} hidraw node(s) could not be read", file=sys.stderr)
            return 1
        return 0

    result: Status = {"holders": [], "waiters": [], "openers": []}
    try:
        lines = Path(locks_path).read_text().splitlines()
        ticks = os.sysconf("SC_CLK_TCK")
    except OSError as error:
        result["error"] = str(error)
        print(json.dumps(result))
        return 1

    nodes, _ = fido_locks.fido_nodes()
    holders: list[LockEntry] = []
    waiters: list[LockEntry] = []
    locking: set[tuple[int, str]] = set()
    for pid, path, waiting in fido_locks.parse_locks(nodes, lines):
        now_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        entry: LockEntry = {
            "pid": pid,
            "comm": fido_locks.process_name(pid),
            "hidraw": path,
            "ageMs": process_age_ms(pid, now_ms, ticks),
        }
        (waiters if waiting else holders).append(entry)
        # Keyed by (pid, node): a process may flock one key and hold a second open without a lock,
        # and the unlocked one is still dangerous.
        locking.add((pid, path))
    result["holders"] = holders
    result["waiters"] = waiters
    found, unreadable = fido_locks.openers(nodes, {os.getpid()}, locking)
    result["openers"] = found
    if unreadable and os.geteuid() == 0:
        # Running as root, an unreadable /proc/<pid>/fd means missing CAP_DAC_READ_SEARCH or
        # CAP_SYS_PTRACE, and the opener list is silently incomplete. Run unprivileged it is just
        # every other user's processes -- expected, constant, and not worth reporting.
        result["unreadable"] = unreadable
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
