"""Hold an ssh's turn while it uses the key or asks a question; release it after; stop a stuck one.

ssh runs every security-key signature in a separate ssh-sk-helper child, and asks for a PIN with
no helper running: helper #1 (no PIN) fails, ssh asks, helper #2 signs. So a turn ends only when
a helper was seen, none runs, and no prompt is open, for `idle` seconds. A prompt is open when ssh
reads its terminal (wchan n_tty_read or wait_woken), or has a child that is neither ssh nor
ssh-sk-helper (the askpass) while blocked reading a pipe from it (anon_pipe_read; a ProxyCommand
child leaves ssh in poll, so it is not a prompt). Every ssh below it counts too: a ProxyJump's
inner `ssh -W` asks the jump host's PIN itself. A login that never uses the key is released
after `grace` seconds of no prompt. Timers stop while a prompt is open or ssh is still in a
blocking connect (a slow tailnet wake-up), except the absolute `cap`. A helper still running
`kill_cap` seconds of key time after the first one appeared is an untouched key or a stuck
server: the helpers and ssh are killed and the user is told.

C2, during the turn:
- the watchdog records itself in the entry's `owners`, so its own fido2-token read is ours;
- an outside program that holds the key's lock or has it open (keyuse, debounced: it must still
  be there at the next scan) while our ssh holds the turn stops the ssh and its helpers; the
  terminal says `auth-turn: cancelled: security key taken by <name>` and a notification names it.
  An inotify open on a FIDO node scans at once;
- once a prompt follows its first helper (the PIN), the entry gets `checking` at once, while the
  ssh still runs, so it outlives the ssh for every reader; when the turn ends (the ssh ended, or
  moved on), the watchdog reads the tries again (fido2-token -I); only for the same plug-in as the
  gate's reading, a drop is reported with the tries left (and the replug reminder when 3 or fewer
  tries are left). Then the turn is released.
"""

from __future__ import annotations

import contextlib
import os
import signal
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

import events
import keys
import keyuse
import notices
import procs
import settings
import wrong_pin
from keywatch import KeyWatch

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence
    from types import FrameType

    from turns import KeyBusy, TurnList

class Waiter(Protocol):
    """What run() sleeps on between polls: True from wait() means a FIDO node was opened or closed."""

    def ensure(self, paths: Iterable[str]) -> None: ...
    def wait(self, timeout: float) -> bool: ...
    def close(self) -> None: ...


type Action = Literal["wait", "release", "kill", "taken"]
# What signal.signal returns and accepts back.
type _Handler = Callable[[int, FrameType | None], object] | int | signal.Handlers | None
SK_HELPER = "ssh-sk-helper"
TTY_WCHANS = frozenset({"n_tty_read"})
# wait_woken is a terminal read, but also a blocking connect(): checked against SYN_SENT sockets.
WOKEN_WCHAN = "wait_woken"
PIPE_WCHANS = frozenset({"anon_pipe_read", "pipe_read"})
UNKNOWN_WCHANS = frozenset({"", "0"})


@dataclass(frozen=True)
class Timings:
    grace: float = 10.0
    idle: float = 2.0
    cap: float = 600.0
    kill_cap: float = 180.0
    poll: float = 0.1

    @classmethod
    def current(cls) -> Timings:
        return cls(grace=settings.seconds("grace"), idle=settings.seconds("idle"),
                   cap=settings.seconds("cap"), kill_cap=settings.seconds("kill_cap"),
                   poll=settings.seconds("poll"))


@dataclass(frozen=True)
class Observation:
    ssh_alive: bool
    helpers: tuple[int, ...]
    prompt_open: bool
    connecting: bool = False


@dataclass
class WatchState:
    started: float
    last_tick: float | None = None
    grace_used: float = 0.0
    idle_run: float = 0.0
    key_time: float = 0.0
    helper_seen: bool = False
    asked_after_helper: bool = False   # a prompt after the first helper: a PIN


def decide(state: WatchState, obs: Observation, now: float, t: Timings) -> Action:
    dt = max(0.0, now - (state.last_tick if state.last_tick is not None else state.started))
    state.last_tick = now
    if not obs.ssh_alive:
        return "release"
    if obs.helpers:
        if state.helper_seen:
            state.key_time += dt
        state.helper_seen = True
        state.idle_run = 0.0
        if state.key_time >= t.kill_cap:
            return "kill"
    elif obs.prompt_open or obs.connecting:
        state.idle_run = 0.0          # a question (or a slow connect) pauses every timer but the cap
        if obs.prompt_open and state.helper_seen:
            state.asked_after_helper = True
    elif state.helper_seen:
        state.key_time += dt
        state.idle_run += dt
        if state.idle_run >= t.idle:
            return "release"
    else:
        state.grace_used += dt
        if state.grace_used >= t.grace:
            return "release"
    if now - state.started >= t.cap:
        return "release"
    return "wait"


def _asks(table: procs.Table, ssh_pid: int) -> bool:
    """One ssh process is reading a terminal or blocked on a pipe from its askpass child."""
    w = procs.wchan(ssh_pid)
    if w in TTY_WCHANS:
        return True
    if w == WOKEN_WCHAN:
        return not procs.connecting(ssh_pid)
    asker = False
    for c in table.children.get(ssh_pid, []):
        p = table.live(c)
        if p is not None and p.comm not in ("ssh", SK_HELPER):
            asker = True
    # "0" means hidden, or running (state R): only a sleeping ssh with a hidden wchan is trusted.
    me = table.procs.get(ssh_pid)
    hidden = w in UNKNOWN_WCHANS and me is not None and me.state in ("S", "D")
    return asker and (w in PIPE_WCHANS or hidden)


def prompt_open(table: procs.Table, ssh_pid: int) -> bool:
    """The ssh, or any ssh below it (a ProxyJump's inner `ssh -W` asks the jump host's PIN), asks."""
    inner = sorted(pid for pid in table.descendants(ssh_pid)
                   if (p := table.live(pid)) is not None and p.comm == "ssh")
    return any(_asks(table, pid) for pid in [ssh_pid, *inner])


def observe(table: procs.Table, ssh_pid: int, ssh_start: int) -> Observation:
    p = table.live(ssh_pid)
    if p is None or p.start != ssh_start:
        return Observation(ssh_alive=False, helpers=(), prompt_open=False)
    helpers = tuple(sorted(pid for pid in table.descendants(ssh_pid)
                           if (q := table.live(pid)) is not None and q.comm == SK_HELPER))
    asks = prompt_open(table, ssh_pid)
    connecting = not helpers and not asks and procs.connecting(ssh_pid)
    return Observation(ssh_alive=True, helpers=helpers, prompt_open=asks, connecting=connecting)


def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -> None:
    targets = [(pid, p.start) for pid in pids if (p := table.procs.get(pid)) is not None]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid, start in targets:
            if procs.alive(pid, start):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, sig)
        sleep(1.0)


def tell(ssh_pid: int, text: str) -> None:
    """One line on the ssh's own stderr (its terminal), opened through /proc only for this write,
    so the detached watchdog never holds the terminal or a pipe open."""
    with contextlib.suppress(OSError, ValueError):
        fd = os.open(f"{procs.PROC}/{ssh_pid}/fd/2", os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_APPEND)
        try:
            os.write(fd, (text + "\n").encode(errors="replace"))
        finally:
            os.close(fd)


def wrong_pin_check(tl: TurnList, seq: int, label: str, requester: str) -> None:
    """Inside the turn: read the tries again after a PIN; report a drop for the same plug-in."""
    entry = tl.get(seq)
    if entry is None or entry["kind"] != "ssh" or "pin_retries" not in entry or "pin_plug" not in entry:
        return
    if not tl.update(seq, checking=True):
        return                                  # the entry is gone: no read outside the turn
    wrong_pin.reread(entry["pin_retries"], entry["pin_plug"], "ssh-wrong-pin", f"SSH login to {label}", requester)


def _key_taken(tl: TurnList, debounce: keyuse.Debounce) -> list[KeyBusy]:
    return keyuse.look(tl.entries(), os.getuid(), debounce=debounce).taken()


def _exit_on_signals() -> dict[signal.Signals, _Handler]:
    """SIGTERM and SIGHUP raise SystemExit, so run()'s finally removes the entry."""

    def leave(signum: int, frame: FrameType | None) -> None:
        raise SystemExit(128 + signum)

    previous: dict[signal.Signals, _Handler] = {}
    for sig in (signal.SIGTERM, signal.SIGHUP):
        with contextlib.suppress(ValueError):             # not the main thread: keep the default
            previous[sig] = signal.signal(sig, leave)
    return previous


def run(tl: TurnList, seq: int, ssh_pid: int, ssh_start: int, t: Timings,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        taken: Callable[[], list[KeyBusy]] | None = None,
        watch: Waiter | None = None) -> Action:
    """Watch until release or kill; the entry is removed however this ends (SIGTERM, SIGHUP too).

    `taken` (tests) stands in for the key scan: outside programs that took the key. `watch` is the
    waiter between polls (default: the inotify KeyWatch, which sleeps when it cannot watch)."""
    previous = _exit_on_signals()
    waiter = watch
    connection_notice: notices.ConnectionNotice | None = None
    connection_active = False
    try:
        waiter = waiter or KeyWatch()
        me = procs.stat(os.getpid())
        if me is not None:
            tl.update(seq, add_owner=(me.pid, me.start))
        entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
        label = entry["label"] if entry else "ssh"
        requester = entry["requester"] if entry else "unknown"
        connection_entry = entry if entry is not None and entry["kind"] == "ssh" and entry.get("token") else None
        token = connection_entry.get("token") if connection_entry is not None else None
        if connection_entry is not None and token is not None:
            def bounded_send(summary: str, body: str, *, urgency: str = "normal",
                             click: Sequence[str] = (), body_max: int = 400) -> int | None:
                return events.send(summary, body, urgency=urgency, click=click, body_max=body_max, timeout=0.1)

            def bounded_dismiss(token: str) -> bool:
                return events.dismiss(token, timeout=0.1)

            connection_notice = notices.ConnectionNotice(token, send=bounded_send,
                                                          dismiss=bounded_dismiss,
                                                          sleep=lambda interval: time.sleep(min(0.02, interval)))
        state = WatchState(started=clock())
        debounce = keyuse.Debounce()
        scan_taken = taken or (lambda: _key_taken(tl, debounce))
        key_every = settings.seconds("key_scan")
        last_scan = float("-inf")
        woke = False
        checking = False
        while True:
            table = procs.scan()
            obs = observe(table, ssh_pid, ssh_start)
            action = decide(state, obs, clock(), t)
            if connection_notice is not None and connection_entry is not None:
                if obs.connecting:
                    connection_notice.update(clock() - state.started, notices.connection_summary(connection_entry),
                                             notices.connection_body(connection_entry))
                    connection_active = True
                elif connection_active:
                    connection_notice.close(wait=False)
                    connection_active = False
            if state.asked_after_helper and not checking:
                # The PIN was asked: from now the entry outlives the ssh (with this watchdog in its
                # owners), so the check after it ends still holds the turn whoever reads the list.
                checking = tl.update(seq, checking=True)
            if action == "wait":
                now = clock()
                if woke or now - last_scan >= key_every:
                    last_scan = now
                    takers = scan_taken()
                    if takers:
                        name = takers[0].name
                        tell(ssh_pid, notices.taken_line(name))
                        _kill(table, [*obs.helpers, ssh_pid], sleep)
                        if entry is not None:
                            events.event("ssh-taken", notices.taken_summary(entry, name),
                                         f"SSH login to {label}", requester)
                        return "taken"
                waiter.ensure(keys.watch_paths())
                woke = waiter.wait(t.poll)
                continue
            if action == "kill":
                _kill(table, [*obs.helpers, ssh_pid], sleep)
                events.event("ssh-hard-cap", "SSH login stopped", f"SSH {label}", requester,
                             detail=f"The security key was in use for more than {int(t.kill_cap)} s.")
            elif state.asked_after_helper:
                # The ssh ended after the PIN, or the turn ends with it still alive (it moved on to
                # another key or a password): read the tries now, inside the turn.
                try:
                    wrong_pin_check(tl, seq, label, requester)
                except Exception as exc:
                    events.record("ssh-wrong-pin-error", f"SSH login to {label}", requester,
                                  f"wrong-PIN check failed: {type(exc).__name__}: {exc}")
            return action
    finally:
        if connection_notice is not None and connection_active:
            connection_notice.close(wait=False)
        if waiter is not None:
            with contextlib.suppress(Exception):
                waiter.close()
        with contextlib.suppress(Exception):
            tl.remove(seq)
        for sig, handler in previous.items():
            with contextlib.suppress(ValueError, TypeError):
                signal.signal(sig, handler)
