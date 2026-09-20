#!/usr/bin/env python3
"""Watch for two programs holding a FIDO key open at once, which wedges its applet.

Concurrent access to a YubiKey's FIDO applet leaves it unable to serve credentials for about 30 s:
pam_u2f then reports "Key not found in authenticator" and the polkit dialog silently falls through
to the password field. Reproduced 2026-09-20 in five seconds. Which caller is dangerous is decided
by the flock, not the library: libfido2's open path takes an exclusive one, so two locking callers
serialise safely, while `ykman` (python-fido2), `fido2-token -L` and browsers open the device
without one and interleave CTAPHID conversations with a caller that believes it is protected.

DETECTION USES TWO SOURCES, BECAUSE NEITHER IS SUFFICIENT ALONE.

An earlier version counted inotify OPEN and CLOSE events and claimed they "cannot be missed". That
was wrong, and an adversarial review reproduced both failure modes: the kernel coalesces an event
with the one ahead of it in the queue when wd, mask, cookie and name match, so

  * two opens back-to-back arrive as ONE event -- exactly the tight race this tool exists to catch,
    silently missed; and
  * two closes back-to-back also arrive as one, so the counter never returns to zero and every
    later single open is reported as an overlap, for ever.

So the /proc scan is authoritative where it can see, the counter is a hint that catches opens too
brief for a scan, and an overlap is reported when EITHER says so. The counter is resynchronised
from the scan on every event, so coalescing drift cannot accumulate, and it is seeded from a scan
at startup so a process already holding the key -- a browser with its security-key window up, the
motivating case -- is not invisible until it happens to reopen.

RUN AS ROOT, WITH CAPABILITIES. Reading another user's /proc/<pid>/fd needs CAP_DAC_READ_SEARCH,
and readlink there additionally needs PTRACE_MODE_READ, i.e. CAP_SYS_PTRACE. Root with an empty
CapabilityBoundingSet cannot do either, so every opener owned by the desktop user -- Brave, ykman,
fido2-token, precisely the dangerous lockless class -- silently reads as absent. The unit grants
both, and `unreadable` below reports when the view is incomplete rather than implying the key is
free.

Output is one line per event on stdout, for the journal. Nothing is written to disk.

    fido-contention-watch.py [--quiet-opens] [--resync-sec N]

--quiet-opens logs only overlaps, not every open.
"""

import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fido_locks


def scan(nodes):
    """{path: [(comm, pid, locked)]}, plus how many processes could not be read."""
    locking = {(pid, path) for pid, path, _ in fido_locks.parse_locks(nodes)}
    found, unreadable = fido_locks.openers(nodes, {os.getpid()}, locking)
    by_node = {}
    for entry in found:
        by_node.setdefault(entry["hidraw"], []).append(
            (entry["comm"], entry["pid"], entry["locked"]))
    return by_node, unreadable


def describe(who, unreadable):
    if not who:
        return ("(open too brief to attribute)" if not unreadable
                else f"(unattributable: {unreadable} process(es) unreadable -- missing capabilities?)")
    return ", ".join(f"{comm}[{pid}]{'' if locked else ' NOLOCK'}" for comm, pid, locked in who)


def severity(who, unreadable):
    """Lockless openers are the ones that wedge the applet. Unknown is treated as dangerous:
    under-reporting a wedge is worse than over-reporting one."""
    if any(not locked for _, _, locked in who):
        return "DANGEROUS"
    if not who or unreadable:
        return "UNKNOWN"
    return "serialising"  # every opener holds an flock; they will queue


def watch(nodes, args):
    paths = sorted(nodes.values())
    by_node, unreadable = scan(nodes)
    depth = {p: len(by_node.get(p, [])) for p in paths}
    print(f"watching {' '.join(paths)} (uid {os.geteuid()}, "
          f"starting depth {dict(depth)}, {unreadable} unreadable)", flush=True)
    for path, who in by_node.items():
        if len(who) > 1:
            print(f"{time.strftime('%H:%M:%S')} OVERLAP {path} depth={len(who)} "
                  f"{severity(who, unreadable)} (present at startup): {describe(who, unreadable)}",
                  flush=True)

    cmd = ["inotifywait", "-m", "-e", "open", "-e", "close", "--format", "%e %w", *paths]
    try:
        # stderr is NOT discarded: it carries the reason inotifywait failed, and inotify's
        # queue-overflow warning -- the one signal that the counter may have drifted.
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except FileNotFoundError:
        print("inotifywait not found (pacman -S inotify-tools)", file=sys.stderr)
        return 2

    last_resync = time.monotonic()
    for line in proc.stdout:
        parts = line.split()
        if len(parts) < 2 or parts[1] not in depth:
            if line.strip() and not line.startswith("Setting up"):
                print(f"inotifywait: {line.strip()}", flush=True)
            continue
        events, path = parts[0], parts[1]
        now = time.strftime("%H:%M:%S")

        if "OPEN" in events:
            depth[path] += 1
            who, unreadable = scan(nodes)
            here = who.get(path, [])
            # The scan is authoritative where it can see; the counter catches what it cannot.
            observed = max(len(here), depth[path])
            depth[path] = max(len(here), depth[path])
            if observed > 1:
                print(f"{now} OVERLAP {path} depth={observed} {severity(here, unreadable)}: "
                      f"{describe(here, unreadable)}", flush=True)
            elif not args.quiet_opens:
                print(f"{now} open {path} {describe(here, unreadable)}", flush=True)
        if "CLOSE" in events:
            depth[path] = max(0, depth[path] - 1)

        # Periodic resync, because a coalesced CLOSE leaves the counter high and no OPEN may
        # follow for a long time.
        if time.monotonic() - last_resync > args.resync_sec:
            fresh, _ = scan(nodes)
            depth = {p: len(fresh.get(p, [])) for p in paths}
            last_resync = time.monotonic()

    proc.wait()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet-opens", action="store_true", help="log only overlaps")
    ap.add_argument("--resync-sec", type=float, default=30.0,
                    help="how often to resynchronise the counter from a /proc scan")
    args = ap.parse_args()

    # The key is removable, and a replug can hand out a different hidraw number. Rediscover rather
    # than die -- and notice a SECOND key appearing, which a one-shot discovery never would.
    known = None
    backoff = 2.0
    while True:
        nodes, _ = fido_locks.fido_nodes()
        if not nodes:
            known = None
            time.sleep(5)
            continue
        started = time.monotonic()
        if set(nodes.values()) != known:
            known = set(nodes.values())
        rc = watch(nodes, args)
        if rc:
            return rc
        elapsed = time.monotonic() - started
        if elapsed < 5:
            # inotifywait is failing fast (bad permissions, watch limit). Back off rather than
            # fill the journal at ~86k lines a day.
            backoff = min(backoff * 2, 300.0)
            print(f"watch ended after {elapsed:.1f}s; backing off {backoff:.0f}s", flush=True)
        else:
            backoff = 2.0
            print("watch ended (key unplugged?); rediscovering", flush=True)
        time.sleep(backoff)


if __name__ == "__main__":
    sys.exit(main())
