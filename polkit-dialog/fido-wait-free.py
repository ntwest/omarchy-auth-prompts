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

import os
import signal
import sys
import time

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import fido_locks


def risky_openers(nodes, me):
    """Processes with a node open and no flock on it.

    Parsing lives in fido_locks: the local copy this replaced dropped blocked waiters (labelling
    the safe serialising case as risky) and matched locks by inode suffix regardless of device
    (exempting unrelated processes, which reopened the collision this exists to prevent).
    """
    locking = {(pid, path) for pid, path, _ in fido_locks.parse_locks(nodes)}
    found, unreadable = fido_locks.openers(nodes, {me}, locking)
    names = [f"{e['comm']}[{e['pid']}]" for e in found if not e["locked"]]
    if unreadable and not names:
        log(f"{unreadable} process(es) unreadable; cannot tell whether the key is free")
    return names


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

    # Clamp before anything derives from these. Unclamped, a --max-ms in the 4.3e6..4.3e9 band
    # scaled the backstop with it, hanging every polkit request for days.
    max_ms = min(max(0, args.max_ms), 10_000)
    poll_ms = min(max(10, args.poll_ms), 1_000)

    # Hard backstop: if anything below hangs, die rather than hold the authentication open.
    # SIGALRM's default action terminates, pam_exec sees a failure, and `optional` ignores it.
    # Derived from the real worst case -- bound plus one poll plus one scan -- not the bound alone.
    signal.alarm((max_ms + poll_ms + 2_000) // 1000 + 1)

    nodes, _ = fido_locks.fido_nodes()
    if not nodes:
        return 0

    me = os.getpid()
    busy = risky_openers(nodes, me)
    if not busy:
        return 0  # the common case, and it must stay fast

    deadline = time.monotonic() + max_ms / 1000.0
    while True:
        # Never sleep past the deadline: checking only at the top of the loop overshot the stated
        # bound by a whole poll interval plus a scan.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_ms / 1000.0, remaining))
        if not risky_openers(nodes, me):
            log(f"key was busy ({', '.join(busy)}); free now, proceeding")
            return 0
    log(f"key still busy after {max_ms} ms ({', '.join(busy)}); proceeding anyway")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 -- must never block an authentication
        log(f"error, proceeding: {error}")
        sys.exit(0)
