"""CLI admission for an explicitly pinned, finite delegated signing job."""

from __future__ import annotations

import argparse
import sys

from seat_policy import load_roster, make_policy, quote_command
from seat_remote import SeatTransport
from seat_supervisor import SeatHooks, SeatSupervisor


class Arguments(argparse.Namespace):
    on: str
    to: list[str]
    ttl: str
    signatures: str
    label: str
    command: list[str]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="ssh-seat-job")
    parser.add_argument("--on", required=True)
    parser.add_argument("--to", action="append", required=True)
    parser.add_argument("--ttl", default="600s")
    parser.add_argument("--signatures", default="1")
    parser.add_argument("--label", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv, namespace=Arguments())
    try:
        words = args.command
        if words[:1] == ["--"]:
            words = words[1:]
        quote_command(words)
        roster = load_roster()
        roster.validate_local_seat()
        policy = make_policy(
            roster,
            args.on,
            args.to,
            label=args.label,
            ttl=args.ttl,
            signatures=args.signatures,
        )
        print(
            f"Job {policy.job_id}: expires after {args.ttl}; signature budget {policy.signatures}",
            file=sys.stderr,
        )
        return SeatSupervisor(transport=SeatTransport(), hooks=SeatHooks()).run(policy, words)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"ssh-seat-job: {exc}", file=sys.stderr)
        return 1
