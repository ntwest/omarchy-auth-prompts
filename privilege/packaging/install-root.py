#!/usr/bin/python3
"""Fail-closed placeholder for the later root privilege lifecycle executor.

This source artifact is not installed or invoked by normal user staging. It
recognizes the reviewed lifecycle command names so package templates can state
their intended ordering, but it deliberately performs no root operation until
an independently reviewed production lock and executor exist.
"""

from __future__ import annotations

import argparse
import sys
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

_COMMANDS: Final = (
    "check",
    "enroll",
    "activate-profile",
    "maintenance",
    "disable",
    "rollback",
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="omarchy-privilege-root")
    parser.add_argument(
        "--inactive-template",
        action="store_true",
        help="acknowledge that this uninstalled template must not mutate root state",
    )
    parser.add_argument("command", choices=_COMMANDS)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Refuse a live lifecycle command; template mode is a documented no-op."""
    arguments = _parser().parse_args(argv)
    if not arguments.inactive_template:
        print(
            "omarchy-privilege-root: not installed; no root lifecycle action was performed",
            file=sys.stderr,
        )
        return 2
    print(
        f"omarchy-privilege-root: inactive template accepts {arguments.command}; "
        "no root lifecycle action was performed"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
