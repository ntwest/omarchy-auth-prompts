#!/usr/bin/python3 -I
"""Who opens the security key, and for how long: a read-only survey for planning C2.

Watches every FIDO hidraw node with inotify (no device is opened) and, on each open or close and
once a second, reads /proc/locks, the fd links of this user's processes and the polkit helpers'
unit names. Prints one JSON line whenever what it sees changes, and a summary per program at the
end (Ctrl-C or --minutes). Nothing touches the key, PAM or polkit.

    tools/key_survey.py [--minutes N]          the survey
    tools/key_survey.py --probe [--runs N]      time a full key scan (the companion does one per poll)
    tools/key_survey.py --companion [--runs N]  time this tree's companion from its start to its first
                                                line (test mode, a temporary runtime: nothing real is
                                                registered), the brief show of a card that must wait
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path[:0] = [
    str(Path(__file__).resolve().parent.parent / d)
    for d in (".", "lib", "polkit-dialog")
]

import fido_locks  # noqa: E402

from authprompts.base import procs  # noqa: E402
from authprompts.turns.keywatch import KeyWatch  # noqa: E402


@dataclass(frozen=True)
class Look:
    """One read-only look: FIDO nodes, lock holders and waiters, this user's openers, polkit helpers."""

    nodes: tuple[str, ...]
    locks: tuple[tuple[int, str, str, bool], ...]  # pid, comm, node, waiting
    openers: tuple[tuple[int, str, str, bool], ...]  # pid, comm, node, locked
    helpers: tuple[tuple[int, int, str], ...]  # pid, start ticks, unit name
    unreadable: int

    def users(self) -> set[tuple[str, int]]:
        return {(comm, pid) for pid, comm, _, _ in (*self.locks, *self.openers)}

    def as_json(self) -> dict[str, object]:
        return {
            "nodes": list(self.nodes),
            "locks": [
                {"pid": p, "comm": c, "node": n, "waiting": w}
                for p, c, n, w in self.locks
            ],
            "openers": [
                {"pid": p, "comm": c, "node": n, "locked": k}
                for p, c, n, k in self.openers
            ],
            "helpers": [{"pid": p, "start": s, "unit": u} for p, s, u in self.helpers],
            "unreadable": self.unreadable,
        }


def look() -> Look:
    nodes, _ = fido_locks.fido_nodes()
    locks = fido_locks.parse_locks(nodes)
    locking = {(pid, path) for pid, path, _ in locks}
    openers, unreadable = fido_locks.openers(nodes, frozenset(), locking)
    table = procs.scan()
    return Look(
        nodes=tuple(sorted(nodes.values())),
        locks=tuple(
            (pid, fido_locks.process_name(pid), path, waiting)
            for pid, path, waiting in locks
        ),
        openers=tuple((o["pid"], o["comm"], o["hidraw"], o["locked"]) for o in openers),
        helpers=tuple(
            (p.pid, p.start, procs.cgroup(p.pid).rsplit("/", 1)[-1])
            for p in sorted(table.procs.values(), key=lambda q: q.pid)
            if p.comm == "polkit-agent-he" and p.state != "Z"
        ),
        unreadable=unreadable,
    )


@dataclass
class Tally:
    """Per program: how often it was seen using the key, and the longest stretch."""

    first: dict[tuple[str, int], float] = field(
        default_factory=dict[tuple[str, int], float]
    )
    longest: dict[str, float] = field(default_factory=dict[str, float])
    sightings: dict[str, int] = field(default_factory=dict[str, int])

    def update(self, seen: Look, now: float) -> None:
        current = seen.users()
        for key in current - set(self.first):
            self.first[key] = now
            self.sightings[key[0]] = self.sightings.get(key[0], 0) + 1
        for key in set(self.first) - current:
            began = self.first.pop(key)
            self.longest[key[0]] = max(self.longest.get(key[0], 0.0), now - began)

    def summary(self, now: float) -> dict[str, dict[str, float]]:
        for key, began in self.first.items():
            self.longest[key[0]] = max(self.longest.get(key[0], 0.0), now - began)
        return {
            comm: {
                "seen": float(self.sightings[comm]),
                "longest_s": round(self.longest.get(comm, 0.0), 2),
            }
            for comm in sorted(self.sightings)
        }


def survey(minutes: float) -> int:
    """Until Ctrl-C (or `minutes`): a line per change; at the end, per program, how often and how
    long, and how many opens no readable process explains (another uid's or root's: fwupd, a
    polkit helper's pam_u2f)."""
    tally = Tally()
    last: Look | None = None
    end = time.monotonic() + minutes * 60 if minutes > 0 else float("inf")
    watch = KeyWatch()
    woke = False
    unattributed = 0
    try:
        while time.monotonic() < end:
            seen = look()
            if woke and not seen.users() and not seen.helpers:
                unattributed += 1
            before = (watch.paths, watch.nodes)
            watch.ensure(seen.nodes)  # a no-op unless the set or an inode changed
            if (watch.paths, watch.nodes) != before:
                print(
                    json.dumps(
                        {"watching": list(watch.paths), "watched": watch.watched}
                    ),
                    flush=True,
                )
            tally.update(seen, time.monotonic())
            if seen != last:
                print(
                    json.dumps(
                        {"t": round(time.time(), 3), "woke": woke, **seen.as_json()}
                    ),
                    flush=True,
                )
                last = seen
            woke = watch.wait(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        watch.close()
    print(
        json.dumps(
            {
                "summary": tally.summary(time.monotonic()),
                "unattributed_opens": unattributed,
            }
        ),
        flush=True,
    )
    return 0


def _stats(times: list[float]) -> dict[str, float]:
    return {
        "min_ms": round(min(times), 1),
        "median_ms": round(statistics.median(times), 1),
        "max_ms": round(max(times), 1),
    }


def probe(runs: int) -> int:
    times: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        look()
        times.append((time.perf_counter() - start) * 1000)
    print(json.dumps({"runs": runs, **_stats(times)}))
    return 0


def probe_companion(runs: int) -> int:
    """Start `auth-turn polkit-session` the way the card does and time its first stdout line."""
    entry = Path(__file__).resolve().parent.parent / "bin/auth-turn"
    times: list[float] = []
    with tempfile.TemporaryDirectory(prefix="c2-companion-probe-") as d:
        env = {
            **os.environ,
            "OMARCHY_AUTH_PROMPTS_TEST": "1",
            "OMARCHY_AUTH_PROMPTS_RUNTIME": f"{d}/rt",
            "OMARCHY_AUTH_PROMPTS_STATE": f"{d}/state",
        }
        for _ in range(runs):
            began = time.perf_counter()
            child = subprocess.Popen(
                [str(entry), "polkit-session"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            assert child.stdin is not None
            assert child.stdout is not None
            child.stdin.write(b'{"cookie": "probe", "label": "probe"}\n')
            child.stdin.flush()
            child.stdout.readline()
            times.append((time.perf_counter() - began) * 1000)
            child.stdin.close()
            child.wait(timeout=30)
    print(json.dumps({"companion_runs": runs, **_stats(times)}))
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="key_survey.py")
    p.add_argument("--minutes", type=float, default=0.0)
    p.add_argument("--probe", action="store_true")
    p.add_argument("--companion", action="store_true")
    p.add_argument("--runs", type=int, default=20)
    args = p.parse_args(argv)
    if args.probe:
        return probe(max(1, int(args.runs)))
    if args.companion:
        return probe_companion(max(1, int(args.runs)))
    return survey(float(args.minutes))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
