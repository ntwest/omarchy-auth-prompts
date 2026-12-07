"""Recognise ssh invocations that never authenticate: -G, -O, -V, -Q (OpenSSH option letters).

ssh parses options before the destination and, once more, after it (`ssh host -G` prints the
config); the first word after that is the remote command, whose own options are not ssh's.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

# Options that take a value: the rest of the word (or the next word) is that value.
VALUE_OPTS = frozenset("BbcDEeFIiJLlmOoPpQRSWw")
STOP = frozenset("GOVQ")


def short_circuit(argv: Sequence[str]) -> bool:
    args = argv[1:]
    i = 0
    destination_seen = False
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return False  # what follows is the destination and the command: no more options
        if not arg.startswith("-") or arg == "-":
            if destination_seen:
                return False  # the remote command
            destination_seen = True
            i += 1
            continue
        letters = arg[1:]
        for j, ch in enumerate(letters):
            if ch in STOP:
                return True
            if ch in VALUE_OPTS:
                if j == len(letters) - 1:
                    i += 1  # the value is the next word
                break
        i += 1
    return False


def explicit_batch_mode_yes(argv: Sequence[str]) -> bool:
    """Whether the first command-line BatchMode setting explicitly enables BatchMode.

    SSH accepts options before and after the destination, until the first remote-command word.
    As with OpenSSH config options, the first BatchMode setting wins.
    """
    return not short_circuit(argv) and _command_option(argv, "batchmode") == "yes"


def excludes_security_keys(argv: Sequence[str]) -> bool:
    """Whether SSH explicitly disables the local provider and all FIDO signature algorithms."""
    return (
        _command_option(argv, "securitykeyprovider") == "none"
        and _command_option(argv, "pubkeyacceptedalgorithms") == "-sk-*"
    )


def _command_option(argv: Sequence[str], wanted: str) -> str | None:
    args = argv[1:]
    i = 0
    destination_seen = False
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return None
        if not arg.startswith("-") or arg == "-":
            if destination_seen:
                return None
            destination_seen = True
            i += 1
            continue
        letters = arg[1:]
        for j, ch in enumerate(letters):
            if ch == "o":
                value = (
                    letters[j + 1 :]
                    if j < len(letters) - 1
                    else (args[i + 1] if i + 1 < len(args) else "")
                )
                key, separator, setting = value.partition("=")
                if separator and key.lower() == wanted:
                    return setting.lower()
                if j == len(letters) - 1:
                    i += 1
                break
            if ch in VALUE_OPTS:
                if j == len(letters) - 1:
                    i += 1
                break
        i += 1
    return None


def destination(argv: list[str]) -> str | None:
    """The destination word of an ssh command line (the first word that is not an option or an
    option's value), or None."""
    args = argv[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if not arg.startswith("-") or arg == "-":
            return arg
        letters = arg[1:]
        for j, ch in enumerate(letters):
            if ch in VALUE_OPTS:
                if j == len(letters) - 1:
                    i += 1  # the value is the next word
                break
        i += 1
    return None
