#!/usr/bin/env python3
"""Watch for two programs holding a FIDO key open at once, which wedges its applet.

Concurrent access to a YubiKey's FIDO applet leaves it unable to serve credentials for about 30 s:
pam_u2f then reports "Key not found in authenticator" and the polkit dialog silently falls through
to the password field. Reproduced 2026-09-20 in five seconds. Which caller is dangerous is decided
by the flock, not the library: libfido2's open path takes an exclusive one, so two locking callers
serialise safely, while `ykman` (python-fido2), `fido2-token -L` and browsers open the device
without one and interleave CTAPHID conversations with a caller that believes it is protected.

**Detection is event-counted, not sampled.** A `fido2-token -L` open lasts microseconds; polling
/proc misses it entirely -- 40 consecutive scans during a tight -L loop saw nothing. So the depth
of concurrent opens is tracked from inotify OPEN and CLOSE events, which cannot be missed. The
/proc scan is used only to put names to them, and is explicitly best-effort: a process that has
already exited is reported as unknown rather than skipped, because the overlap still happened.

Run as root to see every process. As an ordinary user the /proc fd links of other users are
unreadable, so opens by the polkit helper (pam_u2f, running as root) cannot be attributed -- and
an overlap *with pam_u2f* is the failure condition worth catching.

Output is one line per event on stdout, for the journal. Nothing is written to disk.

    fido-contention-watch.py [--quiet-opens]

--quiet-opens logs only overlaps, not every open.
"""

import argparse
import glob
import json
import os
import subprocess
import sys
import time

FIDO_USAGE_PAGE = bytes([0x06, 0xD0, 0xF1])


def fido_nodes():
    found = []
    for path in sorted(glob.glob("/dev/hidraw*")):
        name = os.path.basename(path)
        try:
            with open(f"/sys/class/hidraw/{name}/device/report_descriptor", "rb") as fh:
                if FIDO_USAGE_PAGE in fh.read():
                    found.append(path)
        except OSError:
            continue
    return found


def holders_and_openers(node):
    """Best-effort attribution. Returns (list of (pid, comm, locked)), possibly empty."""
    out = []
    locking = set()
    try:
        with open("/proc/locks") as fh:
            lock_lines = fh.readlines()
        st = os.stat(node)
        tag = f"{st.st_dev >> 8:02x}:{st.st_dev & 0xff:02x}:{st.st_ino}"
        for line in lock_lines:
            parts = line.split()
            if len(parts) >= 6 and parts[-3].endswith(tag.split(":")[-1]):
                try:
                    locking.add(int(parts[4]))
                except (ValueError, IndexError):
                    pass
    except OSError:
        pass
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        try:
            pid = int(fd_dir.split("/")[2])
            links = {os.readlink(os.path.join(fd_dir, fd)) for fd in os.listdir(fd_dir)}
        except (OSError, ValueError):
            continue
        if node in links:
            try:
                comm = open(f"/proc/{pid}/comm").read().strip()
            except OSError:
                comm = "?"
            out.append((pid, comm, pid in locking))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet-opens", action="store_true", help="log only overlaps")
    args = ap.parse_args()

    # Outer loop: the key is removable. Unplugging it makes the node vanish and inotifywait exit,
    # and replugging may hand out a different hidraw number, so rediscover rather than die.
    while True:
        nodes = fido_nodes()
        if not nodes:
            time.sleep(5)
            continue
        rc = watch(nodes, args)
        if rc:
            return rc
        time.sleep(2)


def watch(nodes, args):
    print(f"watching {' '.join(nodes)} (uid {os.geteuid()})", flush=True)

    cmd = ["inotifywait", "-m", "-e", "open", "-e", "close", "--format", "%e %w", *nodes]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except FileNotFoundError:
        print("inotifywait not found (pacman -S inotify-tools)", file=sys.stderr)
        return 2

    depth = {node: 0 for node in nodes}
    peak = {node: 0 for node in nodes}
    for line in proc.stdout:
        parts = line.split()
        if len(parts) < 2:
            continue
        events, node = parts[0], parts[1]
        if node not in depth:
            continue
        now = time.strftime("%H:%M:%S")
        if "OPEN" in events:
            depth[node] += 1
            if depth[node] > 1:
                # The overlap is established by the counter; naming is a bonus.
                who = holders_and_openers(node)
                named = ", ".join(
                    f"{comm}[{pid}]{'' if locked else ' NOLOCK'}" for pid, comm, locked in who
                ) or "(processes already gone -- overlap still occurred)"
                lockless = [w for w in who if not w[2]]
                sev = "DANGEROUS" if lockless or not who else "serialising"
                peak[node] = max(peak[node], depth[node])
                print(f"{now} OVERLAP {node} depth={depth[node]} {sev}: {named}", flush=True)
            elif not args.quiet_opens:
                who = holders_and_openers(node)
                named = ", ".join(f"{comm}[{pid}]" for pid, comm, _ in who) or "(gone)"
                print(f"{now} open {node} {named}", flush=True)
        if "CLOSE" in events:
            depth[node] = max(0, depth[node] - 1)
    proc.wait()
    print("watch ended (key unplugged?); rediscovering", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
