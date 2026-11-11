"""Command line lifecycle for finite reusable SSH sessions."""

from __future__ import annotations

import argparse
from pathlib import Path

from diagnostics import emit
from seat_policy import load_roster
from seat_session import SessionManager, run_daemon


class Arguments(argparse.Namespace):
    command: str
    on: str | None
    ttl: str


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "--daemon":
        try:
            return run_daemon(Path(argv[1]), int(argv[2]))
        except ValueError:
            return 1
    parser = argparse.ArgumentParser(prog="ssh-seat-session")
    commands = parser.add_subparsers(dest="command", required=True)
    opening = commands.add_parser("open")
    opening.add_argument("--on", required=True)
    opening.add_argument("--ttl", default="600s")
    commands.add_parser("list")
    closing = commands.add_parser("close")
    closing.add_argument("--on", required=True)
    args = parser.parse_args(argv, namespace=Arguments())
    try:
        roster = load_roster()
        roster.validate_local_seat()
        manager = SessionManager()
        if args.command == "open":
            if args.on is None:
                raise ValueError("session host is required")
            lease = manager.open(roster, args.on, args.ttl, lambda: False)
            print(lease.session_id)
            return 0
        if args.command == "list":
            for lease in manager.list():
                print(f"{lease.session_id} ntw@{lease.binding.requester_fingerprint} {lease.deadline:.3f}")
            return 0
        if args.on is None:
            raise ValueError("session host is required")
        lease = manager.find(roster, args.on)
        if lease is None:
            raise ValueError("no current reusable session for pinned host")
        manager.close(lease.session_id)
        return 0
    except (InterruptedError, OSError, RuntimeError, TimeoutError, ValueError) as error:
        emit(f"ssh-seat-session: {error}")
        return 1
