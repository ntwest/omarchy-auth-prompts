"""The one notifier: events.log lines, result notifications naming who asked, and the waiting
notifications' low-level send and dismiss (lib/notices.py words and times them).

Omarchy's notifications draw no buttons: a left click runs the `--exec` command, a right click
dismisses, non-critical toasts expire within 30 s, and a sender cannot close a toast; only the
shell's IPC (`omarchy-shell notifications dismiss <summary substring>`) takes one down."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import settings
from textutil import clean, markup_escape

if TYPE_CHECKING:
    from collections.abc import Sequence


APP_NAME = "omarchy-action"   # Omarchy shows this app's toasts in Do Not Disturb (NotificationLogic.js)


def _session_env() -> dict[str, str]:
    """The environment the Omarchy tools need, even from a scrubbed one (an agent's pkexec-queued):
    omarchy-shell refuses to run without OMARCHY_PATH, busctl --user needs XDG_RUNTIME_DIR."""
    env = dict(os.environ)
    env.setdefault("OMARCHY_PATH", "/usr/share/omarchy")
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return env


def notify_argv(notify: str, summary: str, body: str, urgency: str, *flags: str, sum_max: int, body_max: int,
          lines: bool = False) -> list[str]:
    """The notifier's command line. Omarchy draws the SUMMARY as plain text and the BODY as rich
    text (NotificationCard.qml), so the summary is only cleaned and the body is also escaped.
    `lines` keeps the body's line breaks (Omarchy's styledBody turns each newline into <br/>):
    only a newline splits; each line is cleaned on its own (a carriage return, U+2028 and the like
    become spaces; callers still clean untrusted fields), empty ones dropped, and the whole is cut at `body_max`."""
    if lines:
        text = "\n".join(part for part in (clean(p, body_max) for p in body.split("\n")) if part)
        text = text if len(text) <= body_max else text[: body_max - 1] + "…"
    else:
        text = clean(body, body_max)
    return [notify, "--app-name", APP_NAME, *flags, "-u", urgency, clean(summary, sum_max), markup_escape(text)]


def record(kind: str, action: str, requester: str, detail: str = "", *, action_max: int = 120) -> dict[str, str]:
    """One line in events.log (no notification)."""
    line = {"time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "kind": kind, "action": clean(action, min(1800, max(120, action_max))), "requester": clean(requester),
            "detail": clean(detail, 300)}
    try:
        d = settings.state_dir()
        d.mkdir(parents=True, exist_ok=True)
        with (d / "events.log").open("a") as fh:
            fh.write(json.dumps(line) + "\n")
    except OSError:
        pass
    return line


def body_text(action: str, requester: str, detail: str = "") -> str:
    """The notification body: "<action>, requested by <requester>." and the detail after it."""
    text = f"{action}, requested by {requester}." if requester else f"{action}."
    return f"{text} {detail}" if detail else text


def event(kind: str, summary: str, action: str, requester: str, detail: str = "",
          urgency: str = "normal", *, wait: bool = False, context_max: int = 120) -> None:
    """Log and notify. `wait` waits for the notifier (tests); normally it runs detached."""
    line = record(kind, action, requester, detail, action_max=context_max)
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return
    body = body_text(line["action"], line["requester"], line["detail"])
    try:
        proc = subprocess.Popen(notify_argv(notify, summary, body, urgency, sum_max=80, body_max=400 if context_max <= 120 else min(2400, context_max + 500)), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True, env=_session_env())
        if wait:
            proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def send(summary: str, body: str, *, urgency: str = "normal", click: Sequence[str] = (), body_max: int = 400, timeout: float = 5.0) -> int | None:
    """Post one notification; its id, or None if it could not be sent. Always as `omarchy-action`
    (that app name, not the urgency, is what Omarchy shows during Do Not Disturb); critical
    urgency only keeps it from expiring. No `-r`: ids start over with every shell, so a kept id
    could replace another program's toast. `click` is the command a left click runs (separate
    words, never a shell string)."""
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return None
    argv = notify_argv(notify, summary, body, urgency, "-p", sum_max=120, body_max=min(2400, max(400, body_max)), lines=True)
    if click:
        argv += ["--exec", *click]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=min(5.0, max(0.01, timeout)), check=False,
                              stdin=subprocess.DEVNULL, env=_session_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = done.stdout.strip()
    return int(out) if done.returncode == 0 and out.isdigit() else None


def dismiss(token: str, *, timeout: float = 5.0) -> bool:
    """Take down every toast whose summary contains `token` (the shell's IPC; a sender's
    CloseNotification leaves Omarchy's toast on screen). True when the shell answered (`ok`, or
    `none` when no such toast is up); False when it could not be asked (retry later)."""
    shell = settings.tool("omarchy-shell")
    if shell is None or not token or not Path(shell).exists():
        return True
    try:
        done = subprocess.run([shell, "notifications", "dismiss", token], capture_output=True, text=True,
                              timeout=min(5.0, max(0.01, timeout)), check=False, stdin=subprocess.DEVNULL, env=_session_env())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.strip() in ("ok", "none")
