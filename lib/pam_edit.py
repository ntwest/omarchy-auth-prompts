"""/etc/pam.d/polkit-1 as text: what install.py --system checks, inserts and removes (pure).

Our line goes directly above the one pam_u2f line: `[success=1 default=ignore]` skips exactly the
next line. No package owns the file and Omarchy's setup/remove scripts edit it with sed, so the
edit is a single inserted line and uninstall removes exactly that line (a backup restore would
undo Omarchy's later edits).
"""

from __future__ import annotations

from dataclasses import dataclass

from pam_waiter import (
    MARK,
    WAITER_LINE,
    is_u2f_line,
    is_waiter_line,
    pam_fields,
    stack_lines,
    waiter_before_u2f,
)

# Modules that talk to the user (the card shows at once) before the key is reached: with one of
# them above our line a request never waits hidden (Omarchy's fingerprint setup puts pam_fprintd
# at the top of the file).
TALKERS = frozenset({"pam_fprintd.so"})


@dataclass(frozen=True)
class PamState:
    u2f: int            # active pam_u2f auth lines
    cue: bool           # the pam_u2f line has `cue` (pam_u2f speaks before the key blinks)
    unix: bool          # an active pam_unix auth line
    ours: int           # lines that are exactly ours
    foreign: int        # other active lines naming auth-turn-pam (an edited copy of ours)
    adjacent: bool      # pam_waiter.waiter_before_u2f: exactly one line of ours, directly above pam_u2f
    talker_first: bool = False   # a talker or an included stack runs before pam_u2f (and ours)


def _runs_first_unseen(line: str) -> bool:
    """A line above ours that may talk to the user or use the key before our waiter runs: a talker
    module, or an included stack (`auth include|substack`, `@include`), which may run anything,
    a pam_u2f without `cue` included."""
    if line.split("#", 1)[0].strip().startswith("@include"):
        return True
    f = pam_fields(line)
    if f is None or f[0] not in ("auth", "-auth"):
        return False
    return f[1] in ("include", "substack") or f[2].rsplit("/", 1)[-1] in TALKERS


def analyse(text: str) -> PamState:
    u2f = [f for line in text.splitlines() if is_u2f_line(line) and (f := pam_fields(line)) is not None]
    active = [line for line in text.splitlines() if pam_fields(line) is not None]
    before_key: list[str] = []
    for line in stack_lines(text):
        if is_u2f_line(line) or is_waiter_line(line):
            break
        before_key.append(line)
    return PamState(
        talker_first=any(_runs_first_unseen(line) for line in before_key),
        u2f=len(u2f),
        cue=len(u2f) == 1 and "cue" in u2f[0][3],
        unix=any((f := pam_fields(line)) is not None and f[0] == "auth" and f[2].endswith("pam_unix.so")
                 for line in active),
        ours=sum(is_waiter_line(line) for line in active),
        foreign=sum(MARK in line and not is_waiter_line(line) for line in active),
        adjacent=waiter_before_u2f(text))


def install_problems(state: PamState) -> list[str]:
    """Why our line cannot go in (an empty list: it can)."""
    found: list[str] = []
    if state.u2f != 1:
        found.append(f"expected exactly one pam_u2f auth line, found {state.u2f}")
    elif not state.cue:
        found.append("the pam_u2f line has no `cue`: a hidden card would not be shown before the key blinks")
    if not state.unix:
        found.append("no pam_unix auth line")
    if state.foreign:
        found.append("a line naming auth-turn-pam that is not exactly ours")
    if state.ours > 1 or (state.ours == 1 and not state.adjacent and not state.foreign):
        found.append("our line is there but not directly above pam_u2f (pam_u2f set up again? run "
                     "install.py uninstall --system, then install --system)")
    return found


def insert(text: str) -> str:
    """Our line directly above the pam_u2f line (unchanged when it is already there)."""
    if analyse(text).adjacent:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        if is_u2f_line(line):
            out.append(WAITER_LINE + "\n")
        out.append(line)
    return "".join(out)


def remove(text: str) -> str:
    """Every line that is exactly ours, removed; nothing else changes."""
    return "".join(line for line in text.splitlines(keepends=True) if not is_waiter_line(line))


def after_install_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if not (s.ours == 1 and s.adjacent):
        found.append("our line is not directly above pam_u2f")
    return found


def after_remove_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if s.ours or s.foreign:
        found.append("a line of ours is still there")
    return found
