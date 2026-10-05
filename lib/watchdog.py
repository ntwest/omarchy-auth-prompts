"""Hold an ssh's turn while it uses the key or asks a question; release it after; stop a stuck one.

ssh runs every security-key signature in a separate ssh-sk-helper child, and asks for a PIN with
no helper running: helper #1 (no PIN) fails, ssh asks, helper #2 signs. So a turn ends only when
a helper was seen, none runs, and no prompt is open, for `idle` seconds. A prompt is open when ssh
reads its terminal (wchan n_tty_read or wait_woken), or has a child that is neither ssh nor
ssh-sk-helper (the askpass) while blocked reading a pipe from it (anon_pipe_read; a ProxyCommand
child leaves ssh in poll, so it is not a prompt). Every ssh below it counts too: a ProxyJump's
inner `ssh -W` asks the jump host's PIN itself. A login that never uses the key is released
after `grace` seconds of no prompt. Timers stop while a prompt is open, except the absolute `cap`.
A helper still running `kill_cap` seconds of key time after the first one appeared is an
untouched key or a stuck server: the helpers and ssh are killed and the user is told.
"""

from __future__ import annotations

import contextlib
import os
import signal
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

import events
import procs
import settings

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

    from turns import TurnList

type Action = Literal["wait", "release", "kill"]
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


@dataclass
class WatchState:
    started: float
    last_tick: float | None = None
    grace_used: float = 0.0
    idle_run: float = 0.0
    key_time: float = 0.0
    helper_seen: bool = False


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
    elif obs.prompt_open:
        state.idle_run = 0.0          # a question pauses every timer but the cap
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
    return Observation(ssh_alive=True, helpers=helpers, prompt_open=prompt_open(table, ssh_pid))


def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -> None:
    targets = [(pid, p.start) for pid in pids if (p := table.procs.get(pid)) is not None]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid, start in targets:
            if procs.alive(pid, start):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, sig)
        sleep(1.0)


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
        sleep: Callable[[float], None] = time.sleep) -> Action:
    """Watch until release or kill; the entry is removed however this ends (SIGTERM, SIGHUP too)."""
    previous = _exit_on_signals()
    try:
        entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
        label = entry["label"] if entry else "ssh"
        requester = entry["requester"] if entry else "unknown"
        state = WatchState(started=clock())
        while True:
            table = procs.scan()
            obs = observe(table, ssh_pid, ssh_start)
            action = decide(state, obs, clock(), t)
            if action == "wait":
                sleep(t.poll)
                continue
            if action == "kill":
                _kill(table, [*obs.helpers, ssh_pid], sleep)
                events.event("ssh-hard-cap", "SSH login stopped", f"SSH {label}", requester,
                             detail=f"The security key was in use for more than {int(t.kill_cap)} s.")
            return action
    finally:
        with contextlib.suppress(Exception):
            tl.remove(seq)
        for sig, handler in previous.items():
            with contextlib.suppress(ValueError, TypeError):
                signal.signal(sig, handler)
