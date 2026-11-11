"""A bounded, one-request PIN handoff. This is never a session secret cache."""
from __future__ import annotations

import math
import os
import threading
import time
from enum import Enum
from typing import TYPE_CHECKING

import procs

if TYPE_CHECKING:
    from seat_context import PromptContext

MAX_PIN = 1024


class PinState(Enum):
    EMPTY = 'empty'
    READY = 'ready'
    CLAIMED = 'claimed'
    CONSUMED = 'consumed'
    CANCELLED = 'cancelled'
    EXPIRED = 'expired'


def wipe(value: bytearray) -> None:
    value[:] = b'\0' * len(value)


class PinHandoff:
    def __init__(self, context: PromptContext, seq: int) -> None:
        if type(seq) is not int or seq <= 0 or not math.isfinite(context.deadline):
            raise ValueError('invalid PIN request')
        self._lock: threading.RLock = threading.RLock()
        self.context: PromptContext = context
        self.seq: int = seq
        self.state: PinState = PinState.EMPTY
        self.deadline: float = context.deadline
        self._pin: bytearray = bytearray()
        self._reader: tuple[int, int] | None = None

    def _authenticate(self, pid: int, start: int) -> None:
        child = procs.stat(pid)
        parent = procs.stat(self.context.agent_pid)
        if (child is None or parent is None or child.state == 'Z' or parent.state == 'Z'
                or child.start != start or child.ppid != parent.pid
                or parent.start != self.context.agent_start
                or procs.uid(pid) != os.getuid() or procs.uid(parent.pid) != os.getuid()
                or procs.environ_value(pid, 'SSH_SEAT_REQUEST') != self.context.request_id):
            raise ValueError('unauthorized PIN peer')

    def _live(self) -> bool:
        deadline = self.context.deadline if self.state is PinState.CONSUMED else self.deadline
        if time.monotonic() >= deadline:
            wipe(self._pin)
            self.state = PinState.EXPIRED
        return self.state not in (PinState.CANCELLED, PinState.EXPIRED)

    def offer(self, pin: bytearray, peer_pid: int, peer_start: int) -> None:
        with self._lock:
            try:
                self._authenticate(peer_pid, peer_start)
                if not self._live() or self.state is not PinState.EMPTY:
                    raise ValueError('PIN request cannot accept an offer')
                if not 0 < len(pin) <= MAX_PIN or 0 in pin:
                    self.cancel()
                    raise ValueError('invalid PIN frame')
                self._pin = bytearray(pin)
                self.deadline = min(self.context.deadline, time.monotonic() + 5.0)
                self.state = PinState.READY
            finally:
                wipe(pin)

    def claim(self, peer_pid: int, peer_start: int) -> bytearray:
        with self._lock:
            # A foreign reader cannot expire, cancel, or consume somebody else's bank.
            self._authenticate(peer_pid, peer_start)
            if not self._live() or self.state is not PinState.READY:
                raise ValueError('PIN request cannot be claimed')
            self._reader = (peer_pid, peer_start)
            self.state = PinState.CLAIMED
            return self._pin

    def delivered(self) -> None:
        with self._lock:
            if not self._live() or self.state is not PinState.CLAIMED or self._reader is None:
                raise ValueError('PIN delivery is no longer admitted')
            try:
                self._authenticate(*self._reader)
            except ValueError:
                self.cancel()
                raise
            wipe(self._pin)
            self.state = PinState.CONSUMED

    def cancel(self) -> None:
        with self._lock:
            wipe(self._pin)
            self.state = PinState.CANCELLED

    def admitted(self) -> bool:
        with self._lock:
            return self._live() and self.state is PinState.CONSUMED
