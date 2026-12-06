"""auth-turn: the turn list's command line.

register --kind {ssh,pkexec} --pid N --label L   print the new entry's seq
wait SEQ [--timeout S]     0 when it is SEQ's turn, 75 on timeout, 130 if cancelled, 1 if gone
mark SEQ --state S         waiting | active | locked
release SEQ
list [--json]              entries by place, and the programs outside the list using the key
cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
pam-settings               JSON: /etc/pam.d/polkit-1's order and PIN, whether each helper would
                           change them (its own checks, its polkit action installed), and whether
                           the plugged-in key has a PIN (its latest reading) (spec v2.4-v2.6)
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

import pam_edit
import system_apply

from authprompts.base import events, settings
from authprompts.base.requester import describe
from authprompts.polkit import key_recovery, polkit_session, system_checks
from authprompts.ssh import watchdog
from authprompts.ssh.gate import ssh_gate
from authprompts.turns import keys, keyuse, notices, waiting
from authprompts.turns.turns import TurnList, places, ready, wait_turn

USE_TEXT = {
    "lock": "holds the key",
    "open": "has the key open, not queued",
    "waiting": "waiting for the key",
}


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
    for name in ("reset-key-port", "reset-key-port-root"):
        recovery = sub.add_parser(name)
        recovery.add_argument("--usb", required=True)
        recovery.add_argument("--plug", required=True)
    sub.add_parser("polkit-session")
    sub.add_parser("pam-settings")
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
    """pkexec-queued's turn, by the shared wait (never while a polkit request is live, nor while an
    outside program has the key). A cancelled turn returns 130 without launching pkexec."""
    entry = tl.get(seq)
    outcome, _last = waiting.wait_for_turn(
        tl,
        seq,
        timeout=timeout,
        line=notices.pkexec_line,
        ready=ready,
        wait_turn=wait_turn,
    )
    if outcome == "turn":
        return 0
    if outcome == "gone":
        return 1
    if outcome == "cancelled":
        tl.remove(seq)
        print("pkexec-queued: cancelled", file=sys.stderr)
        return 130
    entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
    tl.remove(seq)
    if entry is not None:
        events.event(
            "pkexec-turn-timeout",
            "Privileged request not started",
            entry["label"],
            entry["requester"],
            detail=f"Another authentication prompt stayed open for {int(timeout)} s.",
        )
    return 75


def list_turns(tl: TurnList, *, as_json: bool) -> int:
    """The queue by place, and the programs outside it that use the key (computed now, never stored)."""
    live = tl.snapshot()
    key = places(live)
    entries = sorted(live, key=lambda e: key[e["seq"]])
    look = keyuse.look(tl.entries(), os.getuid())
    if as_json:
        print(
            json.dumps(
                {
                    "entries": entries,
                    "externals": [e.as_json() for e in look.externals],
                    "polkit_busy": bool(look.unlisted),
                }
            )
        )
        return 0
    for e in look.externals:
        print(f"  key    {e.long_name} — {USE_TEXT[e.use]}")
    for place, e in enumerate(entries, 1):
        who = f" — {e['requester']}" if e["requester"] else ""
        print(f"{place} {e['kind']:<6} {e['state']:<8} {notices.action(e)}{who}")
    for b in look.unlisted:
        print(f"  key    {b.long_name} — not queued (its card has no companion)")
    return 0


def pam_settings() -> dict[str, object]:
    """What the polkit plugin needs before it runs a root helper (as the user: polkit-1 and the
    policy files are world-readable): the file's order, and whether the helper would apply an order
    (its own refusals: pam_edit.order_problems) with its action installed. The plugin never starts
    pkexec otherwise, so no unexpected admin card can appear. The PIN (spec v2.5): the line's
    setting, whether turning it on would succeed, whether the pin-off helper is installed, and the
    plugged-in key's PIN state and plug (the refusal is re-checked when either changes)."""
    text = system_checks.pam_text()
    system_auth = system_checks.system_auth_text()
    root = settings.file("system-root")
    apply_ready = system_apply.action_ready(root, system_apply.APPLY_ACTION)
    pin = pam_edit.pin_of(text, system_auth)
    reading = keys.plugged_reading()
    return {
        "order": pam_edit.order_of(text, system_auth),
        "orderReady": (
            apply_ready
            and pam_edit.order_of(text, system_auth) is not None
            and not pam_edit.order_problems(text, system_auth)
        ),
        "pin": pin,
        "pinOnReady": apply_ready
        and pin == "off"
        and not pam_edit.pin_problems(text, system_auth),
        "pinOffReady": system_apply.action_ready(root, system_apply.PIN_OFF_ACTION)
        and pin == "required",
        "keyPin": {True: "set", False: "unset", None: "unknown"}[
            reading[1] if reading else None
        ],
        "keyPlug": reading[0] if reading else "",
    }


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
    if cmd == "reset-key-port":
        return key_recovery.reset(args.usb, args.plug)
    if cmd == "reset-key-port-root":
        try:
            key_recovery.cycle(args.usb, args.plug)
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            print(f"Key port reset refused: {error}", file=sys.stderr)
            return 1
        return 0
    if cmd == "polkit-session":
        return polkit_session.run()
    if cmd == "pam-settings":
        print(json.dumps(pam_settings()))
        return 0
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
        print(
            "auth-turn: nothing to cancel (it has its turn, or has ended)",
            file=sys.stderr,
        )
        return 1
    if cmd == "list":
        return list_turns(tl, as_json=args.json)
    action = watchdog.run(
        tl, args.seq, args.pid, args.start, watchdog.Timings.current()
    )
    return 0 if action == "release" else 1
