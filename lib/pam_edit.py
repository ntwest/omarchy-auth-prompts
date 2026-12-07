"""/etc/pam.d/polkit-1 as text: what install.py --system checks, inserts and removes (pure).

Our line goes directly above the lines that ask the user, which must be one of the known shapes
(pam_waiter.SHAPES): pam_u2f alone, or Omarchy's clamshell gate and pam_fprintd, with or without
pam_u2f right after or right before them; a direct pam_unix or checked system-auth fallback follows.
Its `[success=N default=ignore]`, N the
shape's length, skips exactly those lines. No package owns the file and Omarchy's setup/remove
scripts edit it with sed, so the edit is a single inserted line and uninstall removes exactly that
line (a backup restore would undo Omarchy's later edits).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from pam_waiter import (
    MARK,
    SHAPES,
    asks_user,
    has_continuation,
    has_jump,
    is_fprintd_line,
    is_gate_line,
    is_system_auth_include,
    is_u2f_line,
    is_unix_line,
    is_waiter_line,
    module,
    names_gate,
    pam_fields,
    shape_at,
    stack_lines,
    waiter_line,
    waiter_shape,
)

if TYPE_CHECKING:
    from pam_waiter import Shape

type Order = Literal["key-first", "finger-first"]
type Pin = Literal["required", "off"]

# Modules that talk to the user or use the key: above our line, one runs before the waiter can hold
# it back, so a request never waits hidden.
TALKERS = frozenset({"pam_fprintd.so", "pam_u2f.so"})
SHAPE_TEXT: dict[Shape, str] = {
    "fingerprint+fido2": "the clamshell gate, pam_fprintd and pam_u2f",
    "fido2+fingerprint": "pam_u2f, the clamshell gate and pam_fprintd",
    "fingerprint": "the clamshell gate and pam_fprintd",
    "fido2": "pam_u2f",
    "fido2+system-auth": "pam_u2f",
}
# How many clamshell gate, pam_fprintd and pam_u2f lines the whole file has in each shape.
_COUNTS: dict[Shape, tuple[int, int, int]] = {
    "fingerprint+fido2": (1, 1, 1),
    "fido2+fingerprint": (1, 1, 1),
    "fingerprint": (1, 1, 0),
    "fido2": (0, 0, 1),
    "fido2+system-auth": (0, 0, 1),
}
KNOWN = (
    "pam_u2f alone, or the clamshell gate and pam_fprintd with or without pam_u2f right after or right "
    "before them, followed directly by pam_unix, or pam_u2f followed by checked `auth include system-auth`; "
    "pam_u2f and pam_fprintd `auth sufficient`"
)


@dataclass(frozen=True)
class PamState:
    u2f: int  # active pam_u2f auth lines
    cue: bool  # exactly one pam_u2f line, and it has `cue` (pam_u2f speaks before the key blinks)
    fallback: bool  # an active pam_unix auth line or exact auth include system-auth
    ours: int  # lines that are exactly ours (any N)
    foreign: int  # other active lines naming auth-turn-pam (an edited copy of ours)
    shape: (
        Shape | None
    )  # pam_waiter.waiter_shape: our one line, right above a known shape (the waiter's rule)
    planned: (
        Shape | None
    )  # the known shape starting at the first line that asks the user, ours left out
    fprintd: int = 0  # active pam_fprintd auth lines
    gate: int = 0  # active lines naming the clamshell gate
    talker_first: bool = (
        False  # a talker, the gate, a jump or an included stack runs before our line
    )
    continued: bool = (
        False  # an active line ends in a backslash (PAM joins it with the next)
    )


APPROVE_PAM = "/usr/local/lib/remote-approval/approve-pam"
_APPROVE_OPTIONS = frozenset({"quiet", "quiet_log"})


def is_approve_pam_line(line: str) -> bool:
    """Exactly the two remote-approval lines the seat setup writes above everything else:
    `auth [success=done default=ignore] pam_exec.so quiet [quiet_log] approve-pam` and
    `auth [success=die default=ignore] pam_exec.so quiet [quiet_log] approve-pam --was-refused`.
    They never talk to the user (no `stdout`, no `expose_authtok`) and their jumps only end the
    stack, so a request waiting hidden below them is safe. `quiet` is required: without it pam_exec
    sends a pam_error on every non-zero exit (the step-aside path), the card turns that PAM event
    into a `pam` word and the companion promotes the hidden request. Any other shape is not exempt."""
    f = pam_fields(line)
    if f is None or f[0] != "auth" or f[2] != "pam_exec.so":
        return False
    args = f[3]
    at = next((i for i, a in enumerate(args) if a not in _APPROVE_OPTIONS), len(args))
    if args[at : at + 1] != [APPROVE_PAM] or "quiet" not in args[:at]:
        return False
    tail = args[at + 1 :]
    return (f[1], tail) in (
        ("[success=done default=ignore]", []),
        ("[success=die default=ignore]", ["--was-refused"]),
    )


def _runs_first_unseen(line: str) -> bool:
    """A line above ours that may talk to the user, use the key, or jump over our line before our
    waiter runs: a talker module, the clamshell gate, a jump control (`[success=N ...]`, `=done`), or an
    included stack (`auth include|substack`, `@include`), which may run anything, a pam_u2f without `cue`
    included. The two exact remote-approval lines (is_approve_pam_line) are none of these."""
    if is_approve_pam_line(line):
        return False
    if (
        line.split("#", 1)[0].strip().startswith("@include")
        or names_gate(line)
        or has_jump(line)
    ):
        return True
    f = pam_fields(line)
    if f is None or f[0] not in ("auth", "-auth"):
        return False
    return f[1] in ("include", "substack") or module(line) in TALKERS


def _lines_above_waiter(
    stack: list[str], bare: list[str], first: int | None
) -> list[str]:
    """Lines above our waiter when present, else above where it would be inserted."""
    ours_at = next((i for i, line in enumerate(stack) if is_waiter_line(line)), None)
    if ours_at is not None:
        return stack[:ours_at]
    return bare[:first] if first is not None else bare


def _u2f_lines(stack: list[str]) -> list[tuple[str, str, str, list[str]]]:
    result: list[tuple[str, str, str, list[str]]] = []
    for line in stack:
        if is_u2f_line(line):
            fields = pam_fields(line)
            if fields is not None:
                result.append(fields)
    return result


def analyse(text: str, system_auth: str | None = None) -> PamState:
    stack = stack_lines(text)
    bare = [line for line in stack if not is_waiter_line(line)]
    first = next((i for i, line in enumerate(bare) if asks_user(line)), None)
    above = _lines_above_waiter(stack, bare, first)
    u2f = _u2f_lines(stack)
    return PamState(
        u2f=len(u2f),
        cue=len(u2f) == 1 and "cue" in u2f[0][3],
        fallback=any(
            is_unix_line(line) or is_system_auth_include(line) for line in stack
        ),
        ours=sum(is_waiter_line(line) for line in stack),
        foreign=sum(MARK in line and not is_waiter_line(line) for line in stack),
        shape=waiter_shape(text, system_auth),
        planned=shape_at(bare, first, system_auth) if first is not None else None,
        fprintd=sum(module(line) == "pam_fprintd.so" for line in stack),
        gate=sum(names_gate(line) for line in stack),
        talker_first=any(_runs_first_unseen(line) for line in above),
        continued=has_continuation(text),
    )


def shape_problems(state: PamState, shape: Shape) -> list[str]:
    """What else in the file does not fit `shape`: another gate, pam_fprintd or pam_u2f line anywhere
    (it would ask the user outside what our line skips), or a pam_u2f without `cue`."""
    found: list[str] = []
    for name, want, have in zip(
        ("clamshell gate", "pam_fprintd", "pam_u2f"),
        _COUNTS[shape],
        (state.gate, state.fprintd, state.u2f),
        strict=True,
    ):
        if have != want:
            found.append(
                f"expected {'exactly one' if want else 'no'} {name} auth line, found {have}"
            )
    if _COUNTS[shape][2] and state.u2f == 1 and not state.cue:
        found.append(
            "the pam_u2f line has no `cue`: a hidden card would not be shown before the key blinks"
        )
    return found


def describe(shape: Shape) -> str:
    n = len(SHAPES[shape])
    return (
        f"shape {shape}: our line is directly above {SHAPE_TEXT[shape]} and skips {n} "
        f"line{'s' if n > 1 else ''} to {'checked system-auth' if shape == 'fido2+system-auth' else 'pam_unix'}"
    )


def install_problems(state: PamState) -> list[str]:
    """Why our line cannot go in (an empty list: it can)."""
    found: list[str] = []
    if state.planned is None:
        found.append(
            f"the lines that ask the user are not a known shape (found {state.u2f} pam_u2f, "
            f"{state.fprintd} pam_fprintd and {state.gate} clamshell gate lines; known: {KNOWN})"
        )
    else:
        found += shape_problems(state, state.planned)
    if state.continued:
        found.append("a line ends in a backslash (PAM joins it with the next line)")
    if not state.fallback:
        found.append("no pam_unix auth line or auth include system-auth fallback")
    if state.foreign:
        found.append("a line naming auth-turn-pam that is not exactly ours")
    if state.ours > 1 or (
        state.ours == 1 and state.shape != state.planned and not state.foreign
    ):
        where = (
            SHAPE_TEXT[state.planned]
            if state.planned is not None
            else "the lines that ask the user"
        )
        found.append(
            f"our line is there but not directly above {where} (pam_u2f or the fingerprint reader "
            "set up again? run install.py uninstall --system, then install --system)"
        )
    return found


def insert(text: str, system_auth: str | None = None) -> str:
    """Our line, with the planned shape's N, directly above that shape's first line. Unchanged when it
    is already there, when a line of ours is anywhere, or with no known shape (install_problems
    refuses those first)."""
    state = analyse(text, system_auth)
    if state.ours or state.planned is None or state.continued:
        return text
    out: list[str] = []
    placed = False
    for line in text.splitlines(keepends=True):
        if not placed and asks_user(line):
            out.append(waiter_line(len(SHAPES[state.planned])) + "\n")
            placed = True
        out.append(line)
    return "".join(out)


def remove(text: str) -> str:
    """Every line that is exactly ours (any N), removed; nothing else changes."""
    return "".join(
        line for line in text.splitlines(keepends=True) if not is_waiter_line(line)
    )


def after_install_problems(text: str, system_auth: str | None = None) -> list[str]:
    s = analyse(text, system_auth)
    found = [] if text.strip() else ["the file is empty"]
    if not s.fallback:
        found.append("pam_unix is missing")
    if not (s.ours == 1 and s.shape is not None and s.shape == s.planned):
        found.append("our line is not directly above a known shape")
    return found


# Spec v2.4: with both a key and a reader the file has one of two orders ([polkit] auth-order).
ORDERS: dict[Order, Shape] = {
    "key-first": "fido2+fingerprint",
    "finger-first": "fingerprint+fido2",
}
_ORDER_LINES: dict[Order, tuple[str, ...]] = {
    "key-first": ("u2f", "gate", "fprintd"),
    "finger-first": ("gate", "fprintd", "u2f"),
}


def order_of(text: str, system_auth: str | None = None) -> Order | None:
    """The file's key / fingerprint order, from the shape where our line goes (our line itself is not
    needed); None without both a key and a reader in a known shape."""
    planned = analyse(text, system_auth).planned
    return next((order for order, shape in ORDERS.items() if shape == planned), None)


def needs_apply_action(text: str, system_auth: str | None = None) -> bool:
    """Whether the apply helper has anything it could do to this file (its polkit action is installed
    only then): a key / fingerprint order to choose, or a pam_u2f whose PIN can be turned on."""
    return (
        order_of(text, system_auth) is not None or pin_of(text, system_auth) is not None
    )


# Spec v2.5: [polkit] security-key-pin. "required" is exactly this option on the pam_u2f line (which
# stays `sufficient`: the password stays the fallback).
PIN_OPTION = "pinverification=1"
_PIN_TOKEN = re.compile(r"[ \t]+pinverification=1(?=[ \t#]|$)")


def _u2f_index(lines: list[str]) -> int | None:
    found = [i for i, line in enumerate(lines) if is_u2f_line(line)]
    return found[0] if len(found) == 1 else None


def pin_of(text: str, system_auth: str | None = None) -> Pin | None:
    """The pam_u2f line's PIN: "required" (`pinverification=1`), "off" (no pinverification option),
    or None (no single pam_u2f in a known shape, or another pinverification value)."""
    state = analyse(text, system_auth)
    if state.planned is None or not _COUNTS[state.planned][2] or state.u2f != 1:
        return None
    fields = next(
        f
        for line in text.splitlines()
        if is_u2f_line(line) and (f := pam_fields(line)) is not None
    )
    if any("[" in a for a in fields[3]):
        return None  # a bracketed argument is not a shape this edit understands
    options = [a for a in fields[3] if a.startswith("pinverification=")]
    if not options:
        return "off"
    return "required" if options == [PIN_OPTION] else None


def authfile_of(text: str) -> str | None:
    """The `authfile=` of the pam_u2f line (an absolute path), when there is one."""
    for line in text.splitlines():
        f = pam_fields(line) if is_u2f_line(line) else None
        for arg in f[3] if f is not None else []:
            if arg.startswith("authfile=") and arg[len("authfile=") :].startswith("/"):
                return arg[len("authfile=") :]
    return None


def pin_problems(text: str, system_auth: str | None = None) -> list[str]:
    """Why the PIN option cannot be changed (an empty list: it can)."""
    state = analyse(text, system_auth)
    found = install_problems(state)
    if state.planned is not None and not _COUNTS[state.planned][2]:
        found.append(f"no pam_u2f line to set a PIN on (this file: {state.planned})")
    elif not found and pin_of(text, system_auth) is None:
        found.append(
            "the pam_u2f line has a pinverification value other than 1, or a `[` argument: change it by hand"
        )
    return found


def set_pin(text: str, pin: Pin, system_auth: str | None = None) -> str:
    """Exactly `pinverification=1` added at the end of the pam_u2f line's options (before a trailing
    comment) or taken out; nothing else on that line or in the file changes. Unchanged when it is
    already so, or when pin_problems finds anything."""
    if pin_problems(text, system_auth) or pin_of(text, system_auth) == pin:
        return text
    lines = text.splitlines(keepends=True)
    i = _u2f_index(lines)
    assert i is not None
    line = lines[i]
    if pin == "off":
        lines[i] = _PIN_TOKEN.sub("", line, count=1)
    else:
        body, newline = (line[:-1], "\n") if line.endswith("\n") else (line, "")
        code, hash_, comment = body.partition("#")
        stripped = code.rstrip()
        lines[i] = (
            f"{stripped} {PIN_OPTION}{code[len(stripped) :]}{hash_}{comment}{newline}"
        )
    return "".join(lines)


def after_pin_problems(
    before: str, after: str, pin: Pin, system_auth: str | None = None
) -> list[str]:
    """Post-conditions of a PIN change: the PIN asked for, our line still right (or still absent),
    the shape unchanged, and nothing else changed: every other line identical, the pam_u2f line
    identical once the option is taken out."""
    found = (
        after_install_problems(after, system_auth)
        if analyse(before, system_auth).ours
        else after_remove_problems(after)
    )
    if pin_of(after, system_auth) != pin:
        found.append(f"the PIN is not {pin}")
    if analyse(after, system_auth).planned != analyse(before, system_auth).planned:
        found.append("the shape changed")

    def bare(text: str) -> list[str]:
        return [
            _PIN_TOKEN.sub("", line, count=1) if is_u2f_line(line) else line
            for line in text.splitlines()
        ]

    if bare(before) != bare(after):
        found.append("a line changed beyond the PIN option")
    return found


def order_problems(text: str, system_auth: str | None = None) -> list[str]:
    """Why the file's order cannot be changed (an empty list: it can): the installer's own checks,
    and both a key and a reader."""
    state = analyse(text, system_auth)
    found = install_problems(state)
    if state.planned is not None and state.planned not in ORDERS.values():
        found.append(
            f"only a file with both pam_u2f and the fingerprint reader has an order (this one: {state.planned})"
        )
    return found


def _kind(line: str) -> str:
    if is_waiter_line(line):
        return "ours"
    if is_u2f_line(line):
        return "u2f"
    if is_gate_line(line):
        return "gate"
    return "fprintd" if is_fprintd_line(line) else ""


def reorder(text: str, order: Order, system_auth: str | None = None) -> str:
    """The key / fingerprint lines in `order`, our line (when there) directly above them with the new
    shape's N. Every line outside that block stays unchanged and in place; comments or blanks between
    the known lines keep their order and go below them. Unchanged when order_problems finds anything."""
    if order_problems(text, system_auth):
        return text
    lines = text.splitlines(keepends=True)
    at = [i for i, line in enumerate(lines) if _kind(line)]
    block = lines[at[0] : at[-1] + 1]
    known = {_kind(line): line for line in block if _kind(line)}
    new = [waiter_line(len(SHAPES[ORDERS[order]])) + "\n"] if "ours" in known else []
    new += [known[k] for k in _ORDER_LINES[order]]
    return "".join(
        [
            *lines[: at[0]],
            *new,
            *(line for line in block if not _kind(line)),
            *lines[at[-1] + 1 :],
        ]
    )


def after_order_problems(
    before: str, after: str, order: Order, system_auth: str | None = None
) -> list[str]:
    """Post-conditions of a reorder: the order asked for, our line still right (or still absent), the
    known lines verbatim (only moved), every line outside their block identical and in place, and the
    comments or blanks inside it in their order (reorder puts them below the known lines)."""
    found = (
        after_install_problems(after, system_auth)
        if analyse(before, system_auth).ours
        else after_remove_problems(after)
    )
    if order_of(after, system_auth) != order:
        found.append(f"the order is not {order}")
    if _others_moved(before.splitlines(), after.splitlines()):
        found.append("a line other than ours changed or moved")
    return found


def _others_moved(before: list[str], after: list[str]) -> bool:
    """Whether `after` differs from `before` in anything but the order of the known lines (our line
    aside): the same lines above and below the block, the same known lines, the same in-block others."""
    at, bt = (
        [i for i, x in enumerate(before) if _kind(x)],
        [i for i, x in enumerate(after) if _kind(x)],
    )
    if not at or not bt:
        return before != after
    head, tail = before[: at[0]], before[at[-1] + 1 :]
    if (
        after[: bt[0]] != head
        or len(after) < bt[0] + len(tail)
        or after[len(after) - len(tail) :] != tail
    ):
        return True
    block, new = before[at[0] : at[-1] + 1], after[bt[0] : len(after) - len(tail)]

    def known(lines: list[str]) -> list[str]:
        return sorted(x for x in lines if _kind(x) and _kind(x) != "ours")

    def others(lines: list[str]) -> list[str]:
        return [x for x in lines if not _kind(x)]

    return known(block) != known(new) or others(block) != others(new)


def after_remove_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.fallback:
        found.append("pam_unix is missing")
    if s.ours or s.foreign:
        found.append("a line of ours is still there")
    return found
