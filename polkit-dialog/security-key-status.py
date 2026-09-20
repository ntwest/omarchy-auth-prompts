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

import argparse
import glob
import json
import os
import sys
import time

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import fido_locks



FIDO_USAGE_PAGE = bytes([0x06, 0xD0, 0xF1])  # HID item: Usage Page (vendor-defined 0xF1D0, FIDO)


def is_fido(path):
    name = os.path.basename(path)
    try:
        with open(f"/sys/class/hidraw/{name}/device/report_descriptor", "rb") as f:
            return FIDO_USAGE_PAGE in f.read()
    except OSError:
        return False


def hidraw_nodes():
    """FIDO hidraw nodes, keyed by (major, minor, inode) of the device file."""
    nodes = {}
    for path in glob.glob("/dev/hidraw*"):
        if not is_fido(path):
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        nodes[(os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)] = path
    return nodes


def openers(paths, exclude, locking=frozenset()):
    """Same-user processes with a FIDO hidraw node open; other users' fd links are unreadable.

    `locked` says whether that pid also holds or waits on the node's flock. It is the distinction
    that matters: libfido2 takes an exclusive flock, so two locking callers serialise safely and
    the authentication is merely slow. A caller with the device open and NO lock -- ykman
    (python-fido2), `fido2-token -L`, a browser -- interleaves CTAPHID conversations with one that
    believes it is protected, and that wedges the key's FIDO applet for about 30 s. Five seconds of
    overlap was enough to reproduce it on 2026-09-20.
    """
    found = []
    wanted = set(paths)
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        pid = int(fd_dir.split("/")[2])
        if pid in exclude:
            continue
        try:
            links = {os.readlink(os.path.join(fd_dir, fd)) for fd in os.listdir(fd_dir)}
        except OSError:
            continue
        for path in sorted(links & wanted):
            found.append({"pid": pid, "comm": process_name(pid), "hidraw": path,
                          "locked": pid in locking})
    return found


def process_name(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return None


def process_age_ms(pid, now_ms, ticks):
    """Age from field 22 of /proc/<pid>/stat: start time in clock ticks after boot."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
    except OSError:
        return None
    fields = stat[stat.rindex(")") + 2:].split()  # the command name may contain spaces
    return now_ms - int(fields[19]) * 1000 // ticks


def parse_locks(lines, nodes):
    """(pid, hidraw path, waiting) for flocks on hidraw nodes.

    Lines look like "1: FLOCK  ADVISORY  WRITE 1234 00:07:2441 0 EOF"; "->" before the type marks a
    process waiting for the lock above it.
    """
    found = []
    for line in lines:
        tokens = line.split()
        if tokens and tokens[0].endswith(":"):
            tokens = tokens[1:]
        waiting = bool(tokens) and tokens[0] == "->"
        if waiting:
            tokens = tokens[1:]
        if len(tokens) < 5 or tokens[0] != "FLOCK":
            continue
        try:
            pid = int(tokens[3])
            major, minor, inode = tokens[4].split(":")
            key = (int(major, 16), int(minor, 16), int(inode))
        except ValueError:
            continue
        if key in nodes:
            found.append((pid, nodes[key], waiting))
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", action="store_true",
                        help="print the number of FIDO devices present, then exit")
    parser.add_argument("--locks", default="/proc/locks")
    args = parser.parse_args()

    if args.count:
        # Opens nothing: the report descriptor is read out of sysfs.
        nodes, unreadable = fido_locks.fido_nodes()
        print(len(nodes))
        if unreadable:
            # Exit non-zero so the caller can tell a degraded count from a real zero. The count is
            # still printed, so a caller that ignores the status is no worse off than before.
            print(f"{unreadable} hidraw node(s) could not be read", file=sys.stderr)
            return 1
        return 0

    result = {"holders": [], "waiters": [], "openers": []}
    try:
        with open(args.locks) as f:
            lines = f.readlines()
        ticks = os.sysconf("SC_CLK_TCK")
    except OSError as error:
        result["error"] = str(error)
        print(json.dumps(result))
        return 1

    nodes, _ = fido_locks.fido_nodes()
    locking = set()
    for pid, path, waiting in fido_locks.parse_locks(nodes, lines):
        now_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        entry = {"pid": pid, "comm": fido_locks.process_name(pid), "hidraw": path,
                 "ageMs": process_age_ms(pid, now_ms, ticks)}
        result["waiters" if waiting else "holders"].append(entry)
        # Keyed by (pid, node): a process may flock one key and hold a second open without a lock,
        # and the unlocked one is still dangerous.
        locking.add((pid, path))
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
