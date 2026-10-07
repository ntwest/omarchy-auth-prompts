"""/etc/pam.d/polkit-1 as text: what install.py --system checks, inserts and removes (pure).

Our line goes directly above the lines that ask the user, which must be one of the known shapes
(pam_waiter.SHAPES): pam_u2f alone, or Omarchy's clamshell gate and pam_fprintd, with or without
pam_u2f right after or right before them; pam_unix follows directly. Its `[success=N default=ignore]`, N the
shape's length, skips exactly those lines. No package owns the file and Omarchy's setup/remove
scripts edit it with sed, so the edit is a single inserted line and uninstall removes exactly that
line (a backup restore would undo Omarchy's later edits).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pam_waiter import (
    GATE,
    MARK,
    SHAPES,
    is_u2f_line,
    is_unix_line,
    is_waiter_line,
    pam_fields,
    shape_at,
    stack_lines,
    waiter_line,
    waiter_shape,
)

if TYPE_CHECKING:
    from pam_waiter import Shape

# Modules that talk to the user or use the key: above our line, one runs before the waiter can hold
# it back, so a request never waits hidden.
TALKERS = frozenset({"pam_fprintd.so", "pam_u2f.so"})
SHAPE_TEXT: dict[Shape, str] = {
    "fingerprint+fido2": "the clamshell gate, pam_fprintd and pam_u2f",
    "fido2+fingerprint": "pam_u2f, the clamshell gate and pam_fprintd",
    "fingerprint": "the clamshell gate and pam_fprintd",
    "fido2": "pam_u2f",
}
# How many clamshell gate, pam_fprintd and pam_u2f lines the whole file has in each shape.
_COUNTS: dict[Shape, tuple[int, int, int]] = {
    "fingerprint+fido2": (1, 1, 1),
    "fido2+fingerprint": (1, 1, 1),
    "fingerprint": (1, 1, 0),
    "fido2": (0, 0, 1),
}
KNOWN = ("pam_u2f alone, or the clamshell gate and pam_fprintd with or without pam_u2f right after or right "
         "before them, followed directly by pam_unix; pam_u2f and pam_fprintd `auth sufficient`")


@dataclass(frozen=True)
class PamState:
    u2f: int            # active pam_u2f auth lines
    cue: bool           # exactly one pam_u2f line, and it has `cue` (pam_u2f speaks before the key blinks)
    unix: bool          # an active pam_unix auth line
    ours: int           # lines that are exactly ours (any N)
    foreign: int        # other active lines naming auth-turn-pam (an edited copy of ours)
    shape: Shape | None     # pam_waiter.waiter_shape: our one line, right above a known shape (the waiter's rule)
    planned: Shape | None   # the known shape starting at the first line that asks the user, ours left out
    fprintd: int = 0    # active pam_fprintd auth lines
    gate: int = 0       # active lines naming the clamshell gate
    talker_first: bool = False   # a talker, the gate or an included stack runs before our line


def _names_gate(line: str) -> bool:
    return GATE in line.split("#", 1)[0]


def _module(line: str) -> str:
    f = pam_fields(line)
    return f[2].rsplit("/", 1)[-1] if f is not None and f[0] in ("auth", "-auth") else ""


def _asks(line: str) -> bool:
    """A line of the shapes: the clamshell gate, pam_fprintd or pam_u2f (any control)."""
    return _names_gate(line) or _module(line) in ("pam_fprintd.so", "pam_u2f.so")


def _runs_first_unseen(line: str) -> bool:
    """A line above ours that may talk to the user, use the key, or jump over our line before our
    waiter runs: a talker module, the clamshell gate, or an included stack (`auth include|substack`,
    `@include`), which may run anything, a pam_u2f without `cue` included."""
    if line.split("#", 1)[0].strip().startswith("@include") or _names_gate(line):
        return True
    f = pam_fields(line)
    if f is None or f[0] not in ("auth", "-auth"):
        return False
    return f[1] in ("include", "substack") or _module(line) in TALKERS


def analyse(text: str) -> PamState:
    stack = stack_lines(text)
    bare = [line for line in stack if not is_waiter_line(line)]
    first = next((i for i, line in enumerate(bare) if _asks(line)), None)
    ours_at = next((i for i, line in enumerate(stack) if is_waiter_line(line)), None)
    # Above our line when it is there; else above where it would go (nothing there asks, by construction).
    above = stack[:ours_at] if ours_at is not None else bare[:first] if first is not None else bare
    u2f = [f for line in stack if is_u2f_line(line) and (f := pam_fields(line)) is not None]
    return PamState(
        u2f=len(u2f),
        cue=len(u2f) == 1 and "cue" in u2f[0][3],
        unix=any(is_unix_line(line) for line in stack),
        ours=sum(is_waiter_line(line) for line in stack),
        foreign=sum(MARK in line and not is_waiter_line(line) for line in stack),
        shape=waiter_shape(text),
        planned=shape_at(bare, first) if first is not None else None,
        fprintd=sum(_module(line) == "pam_fprintd.so" for line in stack),
        gate=sum(_names_gate(line) for line in stack),
        talker_first=any(_runs_first_unseen(line) for line in above))


def shape_problems(state: PamState, shape: Shape) -> list[str]:
    """What else in the file does not fit `shape`: another gate, pam_fprintd or pam_u2f line anywhere
    (it would ask the user outside what our line skips), or a pam_u2f without `cue`."""
    found: list[str] = []
    for name, want, have in zip(("clamshell gate", "pam_fprintd", "pam_u2f"), _COUNTS[shape],
                                (state.gate, state.fprintd, state.u2f), strict=True):
        if have != want:
            found.append(f"expected {'exactly one' if want else 'no'} {name} auth line, found {have}")
    if _COUNTS[shape][2] and state.u2f == 1 and not state.cue:
        found.append("the pam_u2f line has no `cue`: a hidden card would not be shown before the key blinks")
    return found


def describe(shape: Shape) -> str:
    n = len(SHAPES[shape])
    return (f"shape {shape}: our line is directly above {SHAPE_TEXT[shape]} and skips {n} "
            f"line{'s' if n > 1 else ''} to pam_unix")


def install_problems(state: PamState) -> list[str]:
    """Why our line cannot go in (an empty list: it can)."""
    found: list[str] = []
    if state.planned is None:
        found.append(f"the lines that ask the user are not a known shape (found {state.u2f} pam_u2f, "
                     f"{state.fprintd} pam_fprintd and {state.gate} clamshell gate lines; known: {KNOWN})")
    else:
        found += shape_problems(state, state.planned)
    if not state.unix:
        found.append("no pam_unix auth line")
    if state.foreign:
        found.append("a line naming auth-turn-pam that is not exactly ours")
    if state.ours > 1 or (state.ours == 1 and state.shape != state.planned and not state.foreign):
        where = SHAPE_TEXT[state.planned] if state.planned is not None else "the lines that ask the user"
        found.append(f"our line is there but not directly above {where} (pam_u2f or the fingerprint reader "
                     "set up again? run install.py uninstall --system, then install --system)")
    return found


def insert(text: str) -> str:
    """Our line, with the planned shape's N, directly above that shape's first line. Unchanged when it
    is already there, when a line of ours is anywhere, or with no known shape (install_problems
    refuses those first)."""
    state = analyse(text)
    if state.ours or state.planned is None:
        return text
    out: list[str] = []
    placed = False
    for line in text.splitlines(keepends=True):
        if not placed and _asks(line):
            out.append(waiter_line(len(SHAPES[state.planned])) + "\n")
            placed = True
        out.append(line)
    return "".join(out)


def remove(text: str) -> str:
    """Every line that is exactly ours (any N), removed; nothing else changes."""
    return "".join(line for line in text.splitlines(keepends=True) if not is_waiter_line(line))


def after_install_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if not (s.ours == 1 and s.shape is not None and s.shape == s.planned):
        found.append("our line is not directly above a known shape")
    return found


def after_remove_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if s.ours or s.foreign:
        found.append("a line of ours is still there")
    return found
