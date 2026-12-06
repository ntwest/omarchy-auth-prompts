"""Waiting notification wording and token-scoped cleanup.

A toast appears after `notice_grace` seconds of waiting, is critical (it never expires; the app
name `omarchy-action` is what shows it in Do Not Disturb), carries the entry's fixed token in its
summary (so `omarchy-shell notifications dismiss <token>` finds it whatever the place in line says,
also after a shell restart), is replaced when the place or the blocker changes, and is dismissed at
the turn, at the end and at a cancel. A left click runs
`auth-turn cancel --seq N --start <pid_start>`, which cancels only while the entry still waits.
Live queue status is in the terminal or authentication card. Result events are logged.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import threading
import time
from typing import TYPE_CHECKING, Literal, override

from authprompts.base import events, procs, settings
from authprompts.base.textutil import clean

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from authprompts.turns.turns import AnyEntry, Verdict

REPLUG_AT = 3  # spec: the replug reminder at 3 tries left or fewer
WORD = {"polkit": "Authorization", "pkexec": "Authorization", "ssh": "SSH login"}


def new_token() -> str:
    return f"auth-{secrets.token_hex(2)}"


def ordinal(place: int) -> str:
    """1 -> "next in line", 2 -> "2nd in line", 11 -> "11th in line"."""
    if place <= 1:
        return "next in line"
    suffix = (
        "th"
        if 10 <= place % 100 <= 20
        else {1: "st", 2: "nd", 3: "rd"}.get(place % 10, "th")
    )
    return f"{place}{suffix} in line"


def span(seconds: float) -> str:
    """60 -> "60 s", 120 -> "2 min"."""
    return f"{round(seconds)} s" if seconds < 120 else f"{round(seconds / 60)} min"


def action(entry: AnyEntry) -> str:
    """What the request does, as the user knows it."""
    return (
        f"SSH login to {entry['label']}" if entry["kind"] == "ssh" else entry["label"]
    )


def describe(entry: AnyEntry) -> str:
    return (
        f"{action(entry)} ({entry['requester']})"
        if entry["requester"]
        else action(entry)
    )


def blocker(v: Verdict) -> str:
    """The long form, for the companion's blockedBy and the terminal line."""
    if v.busy is not None:
        return v.busy.long_name
    return describe(v.ahead) if v.ahead is not None else ""


def gate_line(label: str, v: Verdict) -> str:
    """The ssh terminal's line while the gate waits."""
    if v.busy is not None:
        return f"auth-turn: ssh {label} waits: security key in use by {v.busy.name}"
    return f"auth-turn: ssh {label} waits for {describe(v.ahead) if v.ahead is not None else 'its turn'}"


def pkexec_line(v: Verdict) -> str:
    """pkexec-queued's terminal line while it waits."""
    if v.busy is not None:
        return f"pkexec-queued: waiting: security key in use by {v.busy.name} (Ctrl-C to cancel)"
    what = v.ahead["label"] if v.ahead is not None else "its turn"
    return f"pkexec-queued: waiting for another authentication to finish: {what}"


def waiting_summary(
    entry: AnyEntry, place: int, *, ahead: AnyEntry | None = None
) -> str:
    head = f"{WORD[entry['kind']]} waiting · {ordinal(place)}"
    if ahead is not None and connection_pending(ahead):
        head += " · SSH connection pending"
    token = entry.get("token", "")
    return f"{head} · {token}" if token else head


def connection_pending(entry: AnyEntry) -> bool:
    """True only when this live SSH process has a TCP connect still in SYN_SENT.

    Check the start time before inspecting its file descriptors. A reused PID must never make a
    queued request claim that an unrelated program's connection is unavailable.
    """
    if entry["kind"] != "ssh" or not procs.alive(entry["pid"], entry["pid_start"]):
        return False
    connecting = procs.connecting(entry["pid"])
    return connecting and procs.alive(entry["pid"], entry["pid_start"])


def connection_summary(entry: AnyEntry) -> str:
    """The stable, dismissible summary for an active SSH connection status."""
    token = entry.get("token", "")
    return f"SSH connection pending · {token}" if token else "SSH connection pending"


def connection_body(entry: AnyEntry) -> str:
    """Explain that an SSH connection, rather than authentication, is currently blocking work."""
    return f"{clean(describe(entry), 240)} is waiting for SSH to respond. No authentication prompt is open."


def waiting_body(entry: AnyEntry, v: Verdict) -> str:
    """Short first line (Omarchy's toast shows only the start of a body), the action after it.
    Only the newline below may break a line: every interpolated value is flattened first."""
    if v.busy is not None:
        head = f"Security key in use by {clean(v.busy.name, 160)}. Click to cancel."
    elif v.ahead is not None:
        if connection_pending(v.ahead):
            head = (
                f"Waiting for {clean(describe(v.ahead), 240)}. SSH is not responding yet. "
                "No authentication prompt is open. Click to cancel."
            )
        else:
            head = f"Waiting for {clean(describe(v.ahead), 240)} to finish. Click to cancel."
    else:
        head = "Waiting for its turn. Click to cancel."
    return f"{head}\n{clean(action(entry), 240)}"


def limit_summary(entry: AnyEntry, v: Verdict, waited: float) -> str:
    word = WORD[entry["kind"]]
    if v.busy is not None:
        return (
            f"{word} cancelled: {v.busy.name} had your security key for {span(waited)}"
        )
    if v.ahead is not None:
        return f"{word} cancelled: {action(v.ahead)} kept its turn for {span(waited)}"
    return f"{word} cancelled after {span(waited)}"


def taken_summary(entry: AnyEntry, name: str) -> str:
    return f"{WORD[entry['kind']]} cancelled: {name} opened your security key — run it again when {name} is done"


def wrong_pin_summary(retries: int) -> str:
    return f"Wrong PIN for your security key: {retries} {'try' if retries == 1 else 'tries'} left"


def taken_line(name: str) -> str:
    """The ssh terminal's line when an outside program takes the key mid-request."""
    return f"auth-turn: cancelled: security key taken by {name}"


def gave_up_line(label: str, waited: float) -> str:
    """The ssh terminal's line when the gate's waiting limit ends."""
    return f"auth-turn: gave up after {span(waited)}; stopping ssh {label}"


def replug_detail(retries: int) -> str:
    """The wrong-PIN notice's detail: the replug reminder at REPLUG_AT tries left or fewer, else none."""
    return replug_reminder(retries) if retries <= REPLUG_AT else ""


def replug_reminder(retries: int) -> str:
    """Shown with a wrong-PIN notice once 3 or fewer tries are left."""
    return (
        f"Only {retries} {'try' if retries == 1 else 'tries'} left: after three wrong PINs in a row "
        "the key needs unplugging and replugging before the next try."
    )


def _markers() -> Path:
    return settings.runtime_dir() / "notices"


MARKER_MAX_AGE = (
    24 * 3600
)  # a marker older than this is dropped (its toast is long gone)
SWEEP_MAX = 20  # dismisses tried per sweep, so a shell that never confirms costs little


def sweep(
    alive: Callable[[int, int], bool] = procs.alive,
    now: Callable[[], float] = time.time,
) -> None:
    """Dismiss the toasts of waiters that died without taking theirs down (a companion SIGKILLed by
    a plugin reload, a killed gate): each posted token leaves a marker naming its process until
    its dismiss was confirmed. Critical toasts survive a shell restart, so this is their only way
    out besides a right click. Markers older than a day are dropped; at most SWEEP_MAX dismisses
    per sweep."""
    try:
        markers = sorted(_markers().iterdir())
    except OSError:
        return
    tried = 0
    for marker in markers:
        try:
            pid, start = (int(x) for x in marker.read_text().split())
            age = now() - marker.stat().st_mtime
        except OSError, ValueError:
            pid, start, age = 0, 0, 0.0
        if (pid and alive(pid, start)) or not marker.name.startswith("auth-"):
            continue
        if age > MARKER_MAX_AGE:
            marker.unlink(missing_ok=True)
            continue
        if tried >= SWEEP_MAX:
            continue
        tried += 1
        if events.dismiss(marker.name):
            marker.unlink(missing_ok=True)


class WaitingNotice:
    """One request's waiting toast: posted after the grace, replaced (dismissed by its token, then
    posted again) when its text changes, dismissed at the turn, the end or a cancel. A send that
    failed may still have posted (a timeout after the toast landed), so a dismiss follows any
    attempt. A dismiss is retried until the shell confirms it; until then a marker lets a later
    `sweep` finish it. `close(wait=False)` dismisses in the background, so a hung shell never
    holds up the caller; the next send (or `join`) waits for it first, so a late dismiss never
    takes down a newer toast with the same token."""

    def __init__(
        self,
        token: str,
        click: Sequence[str],
        *,
        grace: float | None = None,
        send: Callable[..., int | None] = events.send,
        dismiss: Callable[[str], bool] = events.dismiss,
        sleep: Callable[[float], None] = time.sleep,
        urgency: Literal["critical", "normal"] = "critical",
    ) -> None:
        self.token: str = token
        self.click: list[str] = list(click)
        self.grace: float = settings.seconds("notice_grace") if grace is None else grace
        self.send: Callable[..., int | None] = send
        self.dismiss: Callable[[str], bool] = dismiss
        self.sleep: Callable[[float], None] = sleep
        self.urgency: Literal["critical", "normal"] = urgency
        self.shown: tuple[str, str] | None = None
        self.attempted: bool = False  # a send was tried: a toast may be up
        self.failed: bool = False  # a send failed (logged once)
        self._pending: list[threading.Thread] = []

    def _mark(self) -> None:
        me = procs.stat(os.getpid())
        with contextlib.suppress(OSError):
            _markers().mkdir(mode=0o700, parents=True, exist_ok=True)
            (_markers() / self.token).write_text(
                f"{os.getpid()} {me.start if me else 0}"
            )

    def _take_down(self, attempts: int = 3) -> bool:
        for attempt in range(attempts):
            if self.dismiss(self.token):
                with contextlib.suppress(OSError):
                    (_markers() / self.token).unlink(missing_ok=True)
                return True
            if attempt < attempts - 1:
                self.sleep(0.2)
        return False

    def join(self, timeout: float = 16.0) -> None:
        """Wait for background dismisses (at the end of the process, before any new send)."""
        for t in self._pending:
            t.join(timeout)
        self._pending = [t for t in self._pending if t.is_alive()]

    def update(
        self, waited: float, summary: str, body: str, *, body_max: int = 400
    ) -> None:
        """Called on every poll while waiting; posts once the grace is over, then only on change."""
        if waited < self.grace or (summary, body) == self.shown:
            return
        self.join()
        if self.attempted:
            self._take_down(attempts=1)
        self.shown = (summary, body)
        self._mark()
        self.attempted = True
        limits = {} if body_max == 400 else {"body_max": body_max}
        if (
            self.send(summary, body, urgency=self.urgency, click=self.click, **limits)
            is None
        ):
            if not self.failed:
                events.record(
                    "notify-failed",
                    summary,
                    "",
                    "the waiting notification could not be sent",
                )
            self.failed = True

    def close(self, *, wait: bool = True) -> None:
        """At the turn, the end or a cancel: take the toast down if a send was ever tried."""
        if self.attempted:
            if wait:
                self._take_down()
            else:
                t = threading.Thread(target=self._take_down, daemon=True)
                t.start()
                self._pending.append(t)
        self.shown = None
        self.attempted = False


class ConnectionNotice(WaitingNotice):
    """One normal-urgency status toast for an active SSH TCP connection.

    The status says no authentication prompt exists, so it never offers cancellation. Its token
    lets the watchdog dismiss the toast when the connection progresses or exits. A delayed dismiss
    must finish before a later reconnect posts with the same token.
    """

    @override
    def __init__(
        self,
        token: str,
        *,
        grace: float | None = None,
        send: Callable[..., int | None] = events.send,
        dismiss: Callable[[str], bool] = events.dismiss,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            token,
            [],
            grace=grace,
            send=send,
            dismiss=dismiss,
            sleep=sleep,
            urgency="normal",
        )
