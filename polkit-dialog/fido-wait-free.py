#!/usr/bin/env python3
"""Wait briefly for a FIDO key to be free before pam_u2f reaches for it. Bounded, and fails open.

Two programs talking to a YubiKey's FIDO applet at once wedges it for about 30 s: pam_u2f then
reports "Key not found in authenticator" and the dialog silently falls through to the password
field. The dangerous caller is one with the device open and NO flock -- a browser doing WebAuthn,
ykman, `fido2-token -L` -- because it interleaves CTAPHID conversations with a caller that believes
its lock protects it. Reproduced 2026-09-20 in five seconds.

Run from `auth optional pam_exec.so` **before** pam_u2f, so the key check starts on a free device.

THIS RUNS IN THE AUTHENTICATION PATH OF EVERY POLKIT REQUEST. Three rules follow, and none of them
is negotiable:

1. **It always exits 0.** Any failure -- unreadable /proc, a bug, anything -- must let the
   authentication proceed. `optional` means PAM ignores the result anyway; this is belt and braces.
2. **It is bounded.** At most `--max-ms` (default 2000) of waiting, then it gives up and returns
   regardless. A wedge clears itself in ~30 s, so blocking longer than the problem lasts would be
   worse than the problem. `signal.alarm` is a hard backstop in case the loop itself misbehaves.
3. **It never opens the key.** Detection is a /proc scan and a sysfs report-descriptor read.
   Opening the device to check whether the device is busy would cause the collision it prevents.

What it cannot do: a lockless open lasting microseconds will not be visible to a /proc scan, so
this catches a *sustained* holder (a browser with its security-key window up) and not a brief one.
That is the right trade -- the brief ones came from the dialog itself and were fixed at source by
counting keys from sysfs instead of running `fido2-token -L`.
"""

import argparse
import glob
import os
import signal
import sys
import time

FIDO_USAGE_PAGE = bytes([0x06, 0xD0, 0xF1])


def fido_nodes():
    found = []
    for path in glob.glob("/dev/hidraw*"):
        name = os.path.basename(path)
        try:
            with open(f"/sys/class/hidraw/{name}/device/report_descriptor", "rb") as fh:
                if FIDO_USAGE_PAGE in fh.read():
                    found.append(path)
        except OSError:
            continue
    return found


def locking_pids(nodes):
    """pids holding or waiting on an flock for any of these nodes."""
    pids = set()
    inodes = set()
    for node in nodes:
        try:
            inodes.add(str(os.stat(node).st_ino))
        except OSError:
            continue
    try:
        with open("/proc/locks") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 6:
                    continue
                if parts[-3].split(":")[-1] in inodes:
                    try:
                        pids.add(int(parts[4]))
                    except ValueError:
                        pass
    except OSError:
        pass
    return pids


def risky_openers(nodes, me):
    """Processes with a node open and no lock on it. Best effort; unreadable pids are skipped."""
    wanted = set(nodes)
    locking = locking_pids(nodes)
    found = []
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        try:
            pid = int(fd_dir.split("/")[2])
        except ValueError:
            continue
        if pid == me or pid in locking:
            continue
        try:
            links = {os.readlink(os.path.join(fd_dir, fd)) for fd in os.listdir(fd_dir)}
        except OSError:
            continue
        if links & wanted:
            try:
                comm = open(f"/proc/{pid}/comm").read().strip()
            except OSError:
                comm = "?"
            found.append(f"{comm}[{pid}]")
    return found


def log(message):
    """Best effort; never let logging break an authentication."""
    try:
        import syslog
        syslog.openlog("fido-wait-free")
        syslog.syslog(syslog.LOG_INFO, message)
        syslog.closelog()
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-ms", type=int, default=2000, help="upper bound on waiting")
    ap.add_argument("--poll-ms", type=int, default=100)
    args = ap.parse_args()

    # Hard backstop: if anything below hangs, die rather than hold the authentication open.
    # SIGALRM's default action terminates, pam_exec sees a failure, and `optional` ignores it.
    signal.alarm(max(1, args.max_ms // 1000) + 2)

    nodes = fido_nodes()
    if not nodes:
        return 0

    me = os.getpid()
    busy = risky_openers(nodes, me)
    if not busy:
        return 0  # the common case, and it must stay fast

    deadline = time.monotonic() + args.max_ms / 1000.0
    while time.monotonic() < deadline:
        time.sleep(args.poll_ms / 1000.0)
        still = risky_openers(nodes, me)
        if not still:
            log(f"key was busy ({', '.join(busy)}); free now, proceeding")
            return 0
    log(f"key still busy after {args.max_ms} ms ({', '.join(busy)}); proceeding anyway")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 -- must never block an authentication
        log(f"error, proceeding: {error}")
        sys.exit(0)
