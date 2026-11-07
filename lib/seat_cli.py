"""CLI admission for an explicitly pinned, finite delegated signing job."""

from __future__ import annotations

import argparse
import os
import time
from dataclasses import replace

import agent_context
from diagnostics import emit
from seat_policy import load_roster, make_policy, quote_command
from seat_remote import SeatTransport
from seat_session import SessionManager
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
        manager = SessionManager()
        lease = manager.find(roster, args.on)
        if lease is None:
            if not emit(
                f"Opening reusable SSH session for ntw@{policy.requester.name} before starting the job signer."
            ):
                return 1
            lease = manager.open(roster, args.on, args.ttl, lambda: False)
        policy = replace(policy, deadline=min(policy.deadline, lease.deadline))
        if not emit(
            f"Job {policy.job_id}: expires in {max(0, policy.deadline - time.monotonic()):.1f}s; signature budget {policy.signatures}"
            "\nBudget counts issued signatures; failed logins can consume it. "
            "Job expiry stops further signing and stops the managed job. "
            "Signer removal or expiry does not revoke other authenticated sessions."
        ):
            return 1
        return SeatSupervisor(
            transport=SeatTransport(
                lease,
                manager,
                agent_context.parse(os.environ.get(agent_context.ENVIRONMENT_VARIABLE)),
            ),
            hooks=SeatHooks(),
        ).run(policy, words)
    except (ValueError, OSError, RuntimeError) as exc:
        emit(f"ssh-seat-job: {exc}")
        return 1
