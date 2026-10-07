"""auth-turn: the turn list's command line.

  register --kind {ssh,pkexec} --pid N --label L   print the new entry's seq
  wait SEQ [--timeout S]     0 when it is SEQ's turn, 75 on timeout, 1 if the entry is gone
  mark SEQ --state S         waiting | active | locked
  release SEQ
  list [--json]              entries in order (and whether a polkit helper is live)
  cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
  polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
  ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
  watchdog SEQ PID START     started by the gate, detached
  self-test                  exercise the list in a temporary directory (the installer runs it)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import busy
import events
import polkit_session
import procs
import settings
import watchdog
from gate import ssh_gate
from requester import describe
from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn

KEY_LOGIN = KeyBusy("a security-key login", "a security-key login")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auth-turn")
    p.add_argument("--version", action="store_true")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("register")
    r.add_argument("--kind", choices=["ssh", "pkexec"], required=True)
    r.add_argument("--pid", type=int, required=True)
    r.add_argument("--label", required=True)
    w = sub.add_parser("wait")
    w.add_argument("seq", type=int)
    w.add_argument("--timeout", type=float, default=600.0)
    m = sub.add_parser("mark")
    m.add_argument("seq", type=int)
    m.add_argument("--state", choices=["waiting", "active", "locked"], required=True)
    rel = sub.add_parser("release")
    rel.add_argument("seq", type=int)
    ls = sub.add_parser("list")
    ls.add_argument("--json", action="store_true")
    g = sub.add_parser("ssh-gate")
    g.add_argument("label")
    g.add_argument("original_host")
    g.add_argument("port")
    wd = sub.add_parser("watchdog")
    wd.add_argument("seq", type=int)
    wd.add_argument("pid", type=int)
    wd.add_argument("start", type=int)
    c = sub.add_parser("cancel")
    c.add_argument("--seq", type=int, required=True)
    c.add_argument("--start", type=int, required=True)
    sub.add_parser("polkit-session")
    sub.add_parser("self-test")
    return p


def self_test() -> int:
    with tempfile.TemporaryDirectory() as d:
        tl = TurnList(Path(d))
        entry = tl.register("pkexec", os.getpid(), "self-test", "auth-turn")
        if [e["seq"] for e in tl.live()] != [entry["seq"]]:
            return 1
        if wait_turn(tl, entry["seq"], timeout=1) != "turn":
            return 1
        tl.remove(entry["seq"])
        if tl.live():
            return 1
    print("ok")
    return 0


def _wait(tl: TurnList, seq: int, timeout: float) -> int:
    uid = os.getuid()

    def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
        return ready(me, live, helpers=[KEY_LOGIN] if busy.for_pkexec(uid) else [])

    announced: list[str] = []

    def announce(v: Verdict, waited: float) -> None:
        if announced:
            return
        what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else KEY_LOGIN.long_name)
        announced.append(what)
        print(f"pkexec-queued: waiting for another authentication to finish: {what}", file=sys.stderr)

    outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=announce)
    if outcome == "turn":
        return 0
    if outcome == "gone":
        return 1
    entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
    tl.remove(seq)
    if entry is not None:
        events.event("pkexec-turn-timeout", "Privileged request not started", entry["label"],
                     entry["requester"], detail=f"Another authentication prompt stayed open for {int(timeout)} s.")
    return 75


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.version:
        print(settings.release_version())
        return 0
    cmd: str | None = args.cmd
    if cmd is None:
        _parser().print_usage(sys.stderr)
        return 2
    if cmd == "ssh-gate":
        return ssh_gate(args.label, args.original_host, args.port)
    if cmd == "self-test":
        return self_test()
    if cmd == "polkit-session":
        return polkit_session.run()
    tl = TurnList()
    if cmd == "register":
        print(tl.register(args.kind, args.pid, args.label, describe(args.pid))["seq"])
        return 0
    if cmd == "wait":
        return _wait(tl, args.seq, args.timeout)
    if cmd == "mark":
        tl.update(args.seq, state=args.state)
        return 0
    if cmd == "release":
        tl.remove(args.seq)
        return 0
    if cmd == "cancel":
        if tl.request_cancel(args.seq, args.start):
            print("auth-turn: cancel requested")
            return 0
        print("auth-turn: nothing to cancel (it has its turn, or has ended)", file=sys.stderr)
        return 1
    if cmd == "list":
        entries = tl.snapshot()
        if args.json:
            print(json.dumps({"entries": entries,
                              "polkit_busy": bool(busy.polkit_helpers(procs.scan(), os.getuid()))}))
        else:
            for e in entries:
                print(f"{e['seq']} {e['kind']} {e['state']} {e['label']} ({e['requester']})")
        return 0
    action = watchdog.run(tl, args.seq, args.pid, args.start, watchdog.Timings.current())
    return 0 if action == "release" else 1
