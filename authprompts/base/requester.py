"""Who asked for an authentication: the first meaningful process up the tree, and its app."""

from __future__ import annotations

from authprompts.base import procs
from authprompts.base.textutil import clean

# Plumbing between the asker and us: never named as the asker.
WRAPPERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "ssh",
        "flock",
        "python3",
        "python",
        "env",
        "timeout",
        "auth-turn",
        "pkexec-queued",
        "setsid",
        "xargs",
    }
)
# Session roots: the process just below one is the app (terminal, editor, launcher).
ROOTS = frozenset(
    {"systemd", "init", "Hyprland", "hyprland", "uwsm", "sddm", "login", "sshd"}
)


def describe(pid: int) -> str:
    chain = procs.ancestors(pid)
    if not chain:
        return "unknown"
    who = next(
        (p for p in chain if p.comm not in WRAPPERS and p.comm not in ROOTS), chain[0]
    )
    app = None
    for i, p in enumerate(chain):
        if p.comm in ROOTS:
            app = chain[i - 1] if i > 0 else None
            break
    text = f"{who.comm} (pid {who.pid})"
    if app is not None and app.pid != who.pid:
        text += f" in {app.comm}"
    return clean(text)
