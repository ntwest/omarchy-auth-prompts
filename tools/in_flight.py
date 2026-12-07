#!/usr/bin/python3 -I
"""What is in flight, for the live steps' guards: never a `pgrep -f` / `pkill -f` pattern, which
also matches the shell that runs it (an agent's `bash -c '... polkit-agent-helper-1 ...'`).

    tools/in_flight.py              pkexec, polkit helpers, an SSH askpass card (by process name,
                                    install.shell_busy) or "nothing in flight"; exit 0 only then
    tools/in_flight.py companions   the running polkit companions, one "pid start" per line (by
                                    process name `auth-turn` and an argv word `polkit-session`),
                                    so a live step can show a pid before it signals exactly that pid
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path[:0] = [
    str(Path(__file__).resolve().parent.parent / d)
    for d in (".", "lib", "polkit-dialog")
]

import install  # noqa: E402
from authprompts.base import procs  # noqa: E402
from authprompts.turns import busy  # noqa: E402


def companions() -> list[procs.Proc]:
    return sorted(
        (
            p
            for p in procs.scan().procs.values()
            if p.comm == "auth-turn"
            and p.state != "Z"
            and "polkit-session" in procs.cmdline(p.pid)[1:]
            and busy.counts(p.pid)
        ),
        key=lambda p: p.pid,
    )


def main(argv: list[str]) -> int:
    if argv == ["companions"]:
        for p in companions():
            print(f"{p.pid} {p.start}")
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    found = install.shell_busy()
    for line in found:
        print(line)
    if not found:
        print("nothing in flight")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
