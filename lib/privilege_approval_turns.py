"""One shared authentication turn for a root-owned hardware approval.

The seat process owns this queue entry while the root service displays its PIN
or touch prompt.  It never marks the entry locked because no local Polkit flow
continues this approval.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from typing import Literal, Protocol, final

import procs
import turns

_MAX_LABEL_CHARACTERS = 120
_MAX_WAIT_SECONDS = 120.0


class _ProcessStat(Protocol):
    def __call__(self, pid: int) -> procs.Proc | None:
        """Return one current process identity."""
        ...


class _WaitForTurn(Protocol):
    def __call__(
        self, turn_list: turns.TurnList, seq: int, *, timeout: float
    ) -> turns.Outcome:
        """Wait for and activate one shared queue entry."""
        ...


@dataclass(frozen=True, slots=True)
class _OwnedTurn:
    seq: int
    pid: int
    start: int


@final
class PrivilegeApprovalTurns:
    """Own one active shared turn across the root admission and signing path."""

    def __init__(
        self,
        *,
        label: str,
        requester: str,
        target: str,
        seat: str,
        key_summary: str,
        wait_timeout_seconds: float = _MAX_WAIT_SECONDS,
        turn_list: turns.TurnList | None = None,
        process_stat: _ProcessStat | None = None,
        wait_for_turn: _WaitForTurn | None = None,
    ) -> None:
        self._label = self._approval_label(
            label=label,
            requester=requester,
            target=target,
            seat=seat,
            key_summary=key_summary,
        )
        self._requester = requester
        self._wait_timeout_seconds = self._validate_timeout(wait_timeout_seconds)
        self._turn_list = turns.TurnList() if turn_list is None else turn_list
        self._process_stat = procs.stat if process_stat is None else process_stat
        self._wait_for_turn = turns.wait_turn if wait_for_turn is None else wait_for_turn
        self._owned: _OwnedTurn | None = None

    def acquire(self, *, kind: Literal["pkexec"]) -> None:
        """Wait for one active pkexec turn without starting a Polkit flow."""
        if kind != "pkexec":
            raise ValueError("root approval requires a pkexec authentication turn")
        if self._owned is not None:
            raise RuntimeError("root approval authentication turn is already acquired")
        pid = os.getpid()
        process = self._process_stat(pid)
        if process is None:
            raise RuntimeError("root approval process identity is unavailable")
        entry = self._turn_list.register(
            "pkexec",
            pid,
            self._label,
            self._requester,
            expected_start=process.start,
        )
        owned = _OwnedTurn(seq=entry["seq"], pid=pid, start=process.start)
        try:
            outcome = self._wait_for_turn(
                self._turn_list, owned.seq, timeout=self._wait_timeout_seconds
            )
            if outcome != "turn":
                raise RuntimeError(
                    "root approval authentication turn did not become active: "
                    f"{outcome}"
                )
            if not self._is_owned_active(self._turn_list.get(owned.seq), owned):
                raise RuntimeError(
                    "root approval authentication turn lost ownership or active state"
                )
        except BaseException as error:
            self._remove_after_failed_acquire(owned, error)
            raise
        self._owned = owned

    def release(self) -> None:
        """Remove this adapter's active entry; repeated release is harmless."""
        owned = self._owned
        if owned is None:
            return
        self._owned = None
        entry = self._turn_list.get(owned.seq)
        if entry is None:
            return
        if not self._is_owned_active(entry, owned):
            raise RuntimeError("root approval authentication turn ownership changed")
        self._turn_list.remove(owned.seq)

    @staticmethod
    def _approval_label(
        *, label: str, requester: str, target: str, seat: str, key_summary: str
    ) -> str:
        if not all(value.strip() for value in (label, requester, target, seat, key_summary)):
            raise ValueError("root approval queue summary must be nonempty")
        summary = (
            f"{label}: {requester} -> {target}; seat {seat}; key {key_summary}"
        )
        if len(summary) > _MAX_LABEL_CHARACTERS:
            raise ValueError("root approval queue label exceeds 120 characters")
        return summary

    @staticmethod
    def _validate_timeout(timeout_seconds: float) -> float:
        if (
            isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
            or timeout_seconds > _MAX_WAIT_SECONDS
        ):
            raise ValueError("root approval wait timeout must be finite and in (0, 120]")
        return timeout_seconds

    @staticmethod
    def _is_owned_active(
        entry: turns.AnyEntry | None, owned: _OwnedTurn
    ) -> bool:
        return (
            entry is not None
            and entry["kind"] == "pkexec"
            and entry["state"] == "active"
            and entry["pid"] == owned.pid
            and entry["pid_start"] == owned.start
        )

    def _remove_after_failed_acquire(
        self, owned: _OwnedTurn, primary_error: BaseException
    ) -> None:
        try:
            entry = self._turn_list.get(owned.seq)
            if entry is not None and self._is_our_entry(entry, owned):
                self._turn_list.remove(owned.seq)
        except Exception as cleanup_error:
            primary_error.add_note(
                "root approval authentication-turn cleanup also failed: "
                f"{cleanup_error}"
            )

    @staticmethod
    def _is_our_entry(entry: turns.AnyEntry, owned: _OwnedTurn) -> bool:
        return (
            entry["kind"] == "pkexec"
            and entry["pid"] == owned.pid
            and entry["pid_start"] == owned.start
        )
