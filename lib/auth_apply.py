"""The root helpers behind the [polkit] settings (spec v2.4 auth-order, v2.5 security-key-pin, v2.6
helper authorization). Installed root-owned with the waiter (install.py --system), run through
pkexec. Two programs, one polkit action each, split by security direction; which one runs is the
program pkexec ran (its realpath matched the action's exec.path), never an argument or the
environment:

  auth-prompts-apply --order key-first|finger-first          org.ntw.auth-prompts.apply
  auth-prompts-apply --pin required                          (allow_active yes: changes that keep
  auth-prompts-apply --order key-first|finger-first --pin required    or strengthen authentication)
  auth-prompts-pin-off                                       org.ntw.auth-prompts.pin-off
                                                             (auth_admin: the PIN off weakens it)

Exactly those argvs (the two options of the first in either order); anything else, `--pin off`
included, exits 2 before anything is read. Not root: exit 1. They read and write only
/etc/pam.d/polkit-1 (a regular root-owned file, not writable by group or others), the backup
directory and the lock, under the installer's lock and with its safety (system_apply.edit_pam): the
file must be a known shape the step fits (pam_edit.order_problems: both pam_u2f and the clamshell gate
+ pam_fprintd pair; pam_edit.pin_problems: one `sufficient` pam_u2f), the new text is checked before
it is written, a backup is taken, temp + fsync + rename + directory fsync, and a failed post-
condition puts the backup back. Only the known lines move, verbatim, our line's N is rewritten, and
exactly `pinverification=1` is added or removed. auth-prompts-pin-off also refuses while a
credential in the line's authfile requires a PIN by itself (`+pin`, pamu2fcfg -N: pam_u2f asks for the
PIN whatever the line says). No path comes from the caller or the environment.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Literal

import pam_edit
import system_apply

if TYPE_CHECKING:
    from collections.abc import Callable

    from pam_edit import Order, Pin

USAGE = (
    "usage: auth-prompts-apply --order key-first|finger-first\n"
    "       auth-prompts-apply --pin required\n"
    "       auth-prompts-apply --order key-first|finger-first --pin required\n"
    "       auth-prompts-pin-off   (turning the PIN off needs an administrator)"
)
ORDERS: dict[str, Order] = {"key-first": "key-first", "finger-first": "finger-first"}
type Mode = Literal["apply", "pin-off"]


def apply(
    order: Order | None,
    root: Path = Path("/"),
    owner: int = 0,
    out: Callable[[str], None] = print,
    pin: Pin | None = None,
) -> int:
    """Change root/etc/pam.d/polkit-1: the order, then the PIN; 0 when it is so afterwards, 1 when a
    step could not be done (that step and any after it changed nothing). `root` and `owner` are for
    tests; main() passes / and 0."""
    pam = root / system_apply.PAM
    with system_apply.locked(
        root
    ):  # one writer at a time: read, check, write, re-check
        problem = system_apply.pam_file_problem(pam)
        if problem:
            out(f"{pam}: {problem}; nothing changed")
            return 1
        if (
            order is not None
            and _step(
                pam,
                root,
                owner,
                out,
                lambda text: _order_problems(text, root),
                lambda text: _reorder(text, order, root),
                lambda before, new: _after_order_problems(before, new, order, root),
            )
            != 0
        ):
            return 1
        if (
            pin is not None
            and _step(
                pam,
                root,
                owner,
                out,
                lambda text: (
                    pin_off_problems(text, root, owner, system_apply.system_auth(root))
                    if pin == "off"
                    else _pin_problems(text, root)
                ),
                lambda text: _set_pin(text, pin, root),
                lambda before, new: _after_pin_problems(before, new, pin, root),
            )
            != 0
        ):
            return 1
    return 0


def _order_problems(text: str, root: Path) -> list[str]:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.order_problems(text)
        if system_auth is None
        else pam_edit.order_problems(text, system_auth)
    )


def _reorder(text: str, order: Order, root: Path) -> str:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.reorder(text, order)
        if system_auth is None
        else pam_edit.reorder(text, order, system_auth)
    )


def _after_order_problems(
    before: str, after: str, order: Order, root: Path
) -> list[str]:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.after_order_problems(before, after, order)
        if system_auth is None
        else pam_edit.after_order_problems(before, after, order, system_auth)
    )


def _pin_problems(text: str, root: Path) -> list[str]:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.pin_problems(text)
        if system_auth is None
        else pam_edit.pin_problems(text, system_auth)
    )


def _set_pin(text: str, pin: Pin, root: Path) -> str:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.set_pin(text, pin)
        if system_auth is None
        else pam_edit.set_pin(text, pin, system_auth)
    )


def _after_pin_problems(before: str, after: str, pin: Pin, root: Path) -> list[str]:
    system_auth = system_apply.system_auth(root)
    return (
        pam_edit.after_pin_problems(before, after, pin)
        if system_auth is None
        else pam_edit.after_pin_problems(before, after, pin, system_auth)
    )


def needs_pin(data: str) -> bool:
    """Whether any credential of the authfile (`user:keyHandle,publicKey,coseType,options[:...]`, the
    options a `+`-separated list such as `+presence+pin`) was registered with the `pin` option."""
    for line in data.splitlines():
        for credential in line.split(":")[1:]:
            fields = credential.split(",")
            if len(fields) > 3 and "pin" in fields[3].split("+"):
                return True
    return False


def pin_off_problems(
    text: str, root: Path, owner: int, system_auth: str | None = None
) -> list[str]:
    """pin_problems, and the authfile: a credential registered with `+pin` needs the PIN whatever the
    line says, so turning it off would only claim to. The authfile is read as root (it is 0600). Per-user
    u2f_keys files (a line without `authfile=`) are not checked."""
    found = pam_edit.pin_problems(text, system_auth)
    path = pam_edit.authfile_of(text)
    if found or path is None:
        return found
    authfile = root / path.lstrip("/")
    try:
        st = authfile.lstat()
        data = system_apply.read_regular(authfile).decode("utf-8", errors="replace")
    except OSError as e:
        return [f"cannot read the authfile {path} ({e})"]
    if st.st_uid != owner:
        return [f"the authfile {path} is not owned by uid {owner}"]
    if needs_pin(data):
        return [
            f"a credential in {path} was registered with +pin (pamu2fcfg -N): pam_u2f asks for its PIN "
            "whatever the line says; register it again without -N first"
        ]
    return []


def _step(
    pam: Path,
    root: Path,
    owner: int,
    out: Callable[[str], None],
    problems: Callable[[str], list[str]],
    change: Callable[[str], str],
    after: Callable[[str, str], list[str]],
) -> int:
    """One change, under the caller's lock: the owner and mode are those of the file read (its fstat),
    and edit_pam checks them again on its own read and refuses a file replaced before its write."""
    try:
        text, st = system_apply.read_pam(pam)
    except (OSError, UnicodeDecodeError) as e:
        out(f"{pam}: cannot read it ({e}); nothing changed")
        return 1
    problem = system_apply.owner_problem(st, owner)
    if problem:
        out(f"{pam}: {problem}; nothing changed")
        return 1
    found = problems(text)
    if found:
        out(f"{pam}: refusing: {'; '.join(found)}")
        return 1
    return (
        0
        if system_apply.edit_pam(
            root, change, lambda new: after(text, new), out, owner=owner
        )
        else 1
    )


def parse(
    argv: list[str], mode: Mode = "apply"
) -> tuple[Order | None, Pin | None] | None:
    """(order, pin) for this program: auth-prompts-apply takes exactly `--order X`, `--pin required`,
    or both in either order (never `--pin off`); auth-prompts-pin-off takes no argument. None for
    anything else."""
    if mode == "pin-off":
        return (None, "off") if argv == [] else None
    if len(argv) not in (2, 4):
        return None
    pairs = dict(zip(argv[::2], argv[1::2], strict=True))
    if len(pairs) != len(argv) // 2 or not set(pairs) <= {"--order", "--pin"}:
        return None
    order, pin = pairs.get("--order"), pairs.get("--pin")
    if (order is not None and order not in ORDERS) or (
        pin is not None and pin != "required"
    ):
        return None
    return (ORDERS[order] if order is not None else None), (
        "required" if pin is not None else None
    )


def main(argv: list[str], mode: Mode = "apply") -> int:
    """`mode` is fixed by the launcher pkexec ran (bin/auth-prompts-apply or bin/auth-prompts-pin-off)."""
    parsed = parse(argv, mode)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    name = "auth-prompts-apply" if mode == "apply" else "auth-prompts-pin-off"
    if os.geteuid() != 0:
        print(
            f"{name}: run it as root (through pkexec); nothing changed", file=sys.stderr
        )
        return 1
    try:
        return apply(parsed[0], pin=parsed[1])
    except (OSError, ValueError) as e:
        print(f"{name}: FAILED: {e}", file=sys.stderr)
        return 1
