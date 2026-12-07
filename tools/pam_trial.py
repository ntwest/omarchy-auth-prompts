#!/usr/bin/python3 -I
"""The pamtester trial's user half: it stands in for a polkit companion for one pamtester run.

The root waiter is first tried on a throwaway PAM service, /etc/pam.d/auth-turn-trial (install.py
install --system --trial), with pamtester run as root in a transient unit named like a polkit
helper (auth-turn-trial@1-0-0-<uid>.service) and given the real helper unit's sandbox (its
[Service] settings and drop-ins from `systemctl cat`, plus the pty and a 90 s run limit), so the
waiter takes the uid from its cgroup, reads /run/user and logs exactly as it does for polkit.

    tools/pam_trial.py command                print the pkexec-queued systemd-run ... pamtester line
    tools/pam_trial.py run                    run that line (the user does, in their own terminal)
    tools/pam_trial.py cleanup                stop a trial unit left behind (one polkit card)
    tools/pam_trial.py cancelled              stand in: the waiter skips pam_u2f at once
    tools/pam_trial.py turn                   stand in: the waiter lets pam_u2f run at once
    tools/pam_trial.py wait-then-turn [-s N]  stand in: waiting for N seconds (default 3), then the turn
    tools/pam_trial.py force-turn             mark the newest live polkit request "turn" (Task 18's
                                              check that a PAM message shows a hidden card)

The stand-in modes wait for that pamtester, write a polkit entry that lists it, and remove the entry
when pamtester ends. They write to the real turn list: run them only while nothing else
authenticates.
"""

from __future__ import annotations

import argparse
import os
import pwd
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path[:0] = [
    str(Path(__file__).resolve().parent.parent / d)
    for d in (".", "lib", "polkit-dialog")
]

from pam_waiter import parse_helper_unit  # noqa: E402

from authprompts.base import procs, settings  # noqa: E402
from authprompts.turns.turns import PolkitEntry, TurnList, is_tombstone  # noqa: E402

LABEL = "Authorize running 'pamtester trial'"
# Settings of the helper unit that concern how it is started, not its sandbox.
NOT_SANDBOX = frozenset(
    {
        "ExecStart",
        "Type",
        "StandardInput",
        "StandardOutput",
        "StandardError",
        "SuccessExitStatus",
    }
)
# List settings: every line adds, an empty one resets (systemd.exec); the rest: the last one wins.
ACCUMULATE = frozenset(
    {
        "DeviceAllow",
        "SystemCallFilter",
        "RestrictAddressFamilies",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "InaccessiblePaths",
        "SystemCallArchitectures",
        "CapabilityBoundingSet",
    }
)


def unit_name(uid: int) -> str:
    return f"auth-turn-trial@1-0-0-{uid}.service"


def sandbox_properties(cat_text: str) -> list[str]:
    """The helper unit's effective [Service] sandbox, from `systemctl cat` (the unit, then its
    drop-ins in order: later settings win; list settings accumulate), as systemd-run -p values."""
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    section = ""
    for raw in cat_text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        key, sep, value = line.partition("=")
        if section != "[Service]" or not sep or key in NOT_SANDBOX:
            continue
        if key in ACCUMULATE:
            multi[key] = [] if value == "" else [*multi.get(key, []), value]
        else:
            single[key] = value
    return [f"{k}={v}" for k, v in single.items()] + [
        f"{k}={v}" for k, vs in multi.items() for v in vs
    ]


def trial_command(user: str, uid: int, cat_text: str, pkexec_queued: str) -> list[str]:
    props = [
        *sandbox_properties(cat_text),
        "DeviceAllow=char-pts rw",
        "RuntimeMaxSec=90",
    ]
    return [
        pkexec_queued,
        "/usr/bin/systemd-run",
        "--pty",
        "--wait",
        "--quiet",
        "--collect",
        f"--unit={unit_name(uid)}",
        *(x for prop in props for x in ("-p", prop)),
        "/usr/bin/pamtester",
        "auth-turn-trial",
        user,
        "authenticate",
    ]


def helper_unit_text() -> str:
    tool = settings.tool("systemctl")
    if tool is None:
        raise SystemExit("pam_trial.py: no systemctl")
    done = subprocess.run(
        [tool, "cat", "polkit-agent-helper@.service"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0 or "[Service]" not in done.stdout:
        raise SystemExit("pam_trial.py: cannot read polkit-agent-helper@.service")
    return done.stdout


def force_turn(tl: TurnList) -> PolkitEntry | None:
    """The newest live polkit request, marked "turn" (its waiter then runs pam_u2f)."""
    live = [e for e in tl.live() if e["kind"] == "polkit" and not is_tombstone(e)]
    if not live:
        return None
    return tl.update_polkit(live[-1]["seq"], state="turn")


def find_trial(table: procs.Table, uid: int) -> tuple[int, int, int, int] | None:
    """(pid, start, counter, peer) of a live pamtester in an auth-turn-trial unit of this uid."""
    for p in sorted(table.procs.values(), key=lambda q: q.pid):
        if p.comm != "pamtester" or p.state == "Z":
            continue
        unit = parse_helper_unit(procs.cgroup(p.pid), "auth-turn-trial")
        if unit is not None and unit.uid == uid:
            return p.pid, p.start, unit.nr, unit.peer
    return None


def stage(tl: TurnList, helper: tuple[int, int, int, int], mode: str) -> PolkitEntry:
    """The entry the waiter will obey: listing the pamtester, cancelled or in its turn or waiting."""
    pid, start, nr, peer = helper
    entry = tl.register_polkit(
        os.getpid(),
        LABEL,
        "pam_trial.py",
        agent=(peer, 0),
        token="auth-trial",
        limit=60,
    )
    claimed = tl.claim_helpers(entry["seq"], [(pid, start, nr)])
    if claimed is None or not claimed["helpers"]:
        raise SystemExit(
            "pam_trial.py: could not list the pamtester (an older helper mark?)"
        )
    if mode == "cancelled":
        tl.update_polkit(entry["seq"], cancelled=True)
    elif mode == "turn":
        tl.update_polkit(entry["seq"], state="turn")
    return claimed


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="pam_trial.py")
    p.add_argument(
        "mode",
        choices=[
            "command",
            "run",
            "cleanup",
            "cancelled",
            "turn",
            "wait-then-turn",
            "force-turn",
        ],
    )
    p.add_argument("-s", "--seconds", type=float, default=3.0)
    args = p.parse_args(argv)
    uid = os.getuid()
    pq = settings.tool("pkexec-queued")
    if args.mode in ("command", "run"):
        if pq is None:
            raise SystemExit("pam_trial.py: no pkexec-queued")
        argv_ = trial_command(pwd.getpwuid(uid).pw_name, uid, helper_unit_text(), pq)
        if args.mode == "command":
            print(shlex.join(argv_))
            return 0
        os.execv(argv_[0], argv_)
    if args.mode == "cleanup":
        ctl = settings.tool("systemctl")
        if ctl is None or pq is None:
            raise SystemExit("pam_trial.py: no systemctl or pkexec-queued")
        try:
            state = subprocess.run(
                [ctl, "is-active", unit_name(uid)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                stdin=subprocess.DEVNULL,
            ).stdout.strip()
        except subprocess.TimeoutExpired:
            state = ""  # unknown: stop it to be sure
        if state in ("inactive", "failed"):
            print(f"pam_trial.py: no {unit_name(uid)} running")
            return 0
        return subprocess.run(
            [pq, ctl, "stop", unit_name(uid)], check=False, timeout=720
        ).returncode
    tl = TurnList()
    if args.mode == "force-turn":
        done = force_turn(tl)
        print(
            f"pam_trial.py: {'request ' + str(done['seq']) + ' set to turn' if done else 'no live polkit request'}"
        )
        return 0 if done else 1
    print("pam_trial.py: start pamtester now (60 s)", flush=True)
    end = time.monotonic() + 60
    helper = None
    while helper is None and time.monotonic() < end:
        helper = find_trial(procs.scan(), uid)
        if helper is None:
            time.sleep(0.05)
    if helper is None:
        print(
            "pam_trial.py: no pamtester in an auth-turn-trial unit appeared",
            file=sys.stderr,
        )
        return 1
    began = time.monotonic()
    entry = stage(tl, helper, args.mode)
    print(f"pam_trial.py: pamtester {helper[0]} listed as {args.mode}", flush=True)
    try:
        if args.mode == "wait-then-turn":
            time.sleep(args.seconds)
            tl.update_polkit(entry["seq"], state="turn")
            print(
                f"pam_trial.py: turn after {time.monotonic() - began:.1f} s", flush=True
            )
        while procs.alive(helper[0], helper[1]):
            time.sleep(0.1)
        print(
            f"pam_trial.py: pamtester ended after {time.monotonic() - began:.1f} s",
            flush=True,
        )
    finally:
        tl.remove(entry["seq"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
