"""Shared queue ownership for root-owned hardware approval."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pytest
import turns
from privilege_approval_turns import PrivilegeApprovalTurns

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _turns(
    queue: turns.TurnList,
    *,
    wait: Callable[[turns.TurnList, int, float], turns.Outcome],
    timeout_seconds: float = 10.0,
    label: str = "Remote hardware approval",
) -> PrivilegeApprovalTurns:
    def wait_for_turn(
        turn_list: turns.TurnList, seq: int, *, timeout: float
    ) -> turns.Outcome:
        return wait(turn_list, seq, timeout)

    return PrivilegeApprovalTurns(
        label=label,
        requester="enrolled requester",
        target="enrolled target",
        seat="enrolled seat",
        key_summary="enrolled key",
        wait_timeout_seconds=timeout_seconds,
        turn_list=queue,
        wait_for_turn=wait_for_turn,
    )


def test_acquire_registers_one_active_pkexec_turn_and_release_removes_it(
    tmp_path: Path,
) -> None:
    queue = turns.TurnList(tmp_path / "turns")
    calls: list[tuple[int, float]] = []

    def wait(turn_list: turns.TurnList, seq: int, timeout: float) -> turns.Outcome:
        calls.append((seq, timeout))
        assert turn_list.update(seq, state="active")
        return "turn"

    approval_turn = _turns(queue, wait=wait)
    approval_turn.acquire(kind="pkexec")

    entry = queue.get(1)
    process = turns.procs.stat(os.getpid())
    assert entry is not None
    assert process is not None
    assert (entry["kind"], entry["state"], entry["pid"], entry["pid_start"]) == (
        "pkexec",
        "active",
        os.getpid(),
        process.start,
    )
    assert entry["label"] == (
        "Remote hardware approval: enrolled requester -> enrolled target; "
        "seat enrolled seat; key enrolled key"
    )
    assert calls == [(1, 10.0)]

    approval_turn.release()

    assert queue.get(1) is None


def test_default_turn_list_uses_the_shared_test_runtime() -> None:
    def wait(turn_list: turns.TurnList, seq: int, _: float) -> turns.Outcome:
        assert turn_list.update(seq, state="active")
        return "turn"

    def wait_for_turn(
        turn_list: turns.TurnList, seq: int, *, timeout: float
    ) -> turns.Outcome:
        return wait(turn_list, seq, timeout)

    approval_turn = PrivilegeApprovalTurns(
        label="Remote hardware approval",
        requester="enrolled requester",
        target="enrolled target",
        seat="enrolled seat",
        key_summary="enrolled key",
        wait_for_turn=wait_for_turn,
    )
    approval_turn.acquire(kind="pkexec")

    assert turns.TurnList().get(1) is not None

    approval_turn.release()
    assert turns.TurnList().get(1) is None


def test_wait_failure_removes_its_own_turn_and_refuses_without_retry(tmp_path: Path) -> None:
    queue = turns.TurnList(tmp_path / "turns")
    calls = 0

    def wait(_: turns.TurnList, __: int, ___: float) -> turns.Outcome:
        nonlocal calls
        calls += 1
        return "timeout"

    approval_turn = _turns(queue, wait=wait)

    with pytest.raises(RuntimeError, match="did not become active: timeout"):
        approval_turn.acquire(kind="pkexec")

    assert calls == 1
    assert queue.entries() == []


def test_unavailable_process_identity_refuses_before_registration(tmp_path: Path) -> None:
    queue = turns.TurnList(tmp_path / "turns")

    def wait(_: turns.TurnList, __: int, ___: float) -> turns.Outcome:
        raise AssertionError("wait must not run without a process identity")

    def missing_process(pid: int) -> turns.procs.Proc | None:
        assert pid == os.getpid()
        return None

    def wait_for_turn(
        turn_list: turns.TurnList, seq: int, *, timeout: float
    ) -> turns.Outcome:
        return wait(turn_list, seq, timeout)

    approval_turn = PrivilegeApprovalTurns(
        label="Remote hardware approval",
        requester="enrolled requester",
        target="enrolled target",
        seat="enrolled seat",
        key_summary="enrolled key",
        turn_list=queue,
        process_stat=missing_process,
        wait_for_turn=wait_for_turn,
    )

    with pytest.raises(RuntimeError, match="process identity"):
        approval_turn.acquire(kind="pkexec")

    assert queue.entries() == []


def test_acquire_refuses_a_wait_result_that_did_not_leave_our_turn_active(
    tmp_path: Path,
) -> None:
    queue = turns.TurnList(tmp_path / "turns")

    def wait(_: turns.TurnList, __: int, ___: float) -> turns.Outcome:
        return "turn"

    approval_turn = _turns(queue, wait=wait)

    with pytest.raises(RuntimeError, match="ownership or active state"):
        approval_turn.acquire(kind="pkexec")

    assert queue.entries() == []


def test_release_is_idempotent_and_never_removes_another_turn(tmp_path: Path) -> None:
    queue = turns.TurnList(tmp_path / "turns")

    def wait(turn_list: turns.TurnList, seq: int, _: float) -> turns.Outcome:
        assert turn_list.update(seq, state="active")
        return "turn"

    approval_turn = _turns(queue, wait=wait)
    approval_turn.acquire(kind="pkexec")
    queue.remove(1)
    other = queue.register("ssh", os.getpid(), "another request", "other requester")

    approval_turn.release()
    approval_turn.release()

    assert queue.get(other["seq"]) == other


def test_double_acquire_and_invalid_configuration_refuse_before_another_turn(
    tmp_path: Path,
) -> None:
    queue = turns.TurnList(tmp_path / "turns")

    def wait(turn_list: turns.TurnList, seq: int, _: float) -> turns.Outcome:
        assert turn_list.update(seq, state="active")
        return "turn"

    approval_turn = _turns(queue, wait=wait)
    approval_turn.acquire(kind="pkexec")

    with pytest.raises(RuntimeError, match="already acquired"):
        approval_turn.acquire(kind="pkexec")

    assert [entry["seq"] for entry in queue.entries()] == [1]
    approval_turn.release()

    for timeout_seconds in (0.0, 120.1, float("inf")):
        with pytest.raises(ValueError, match="wait timeout"):
            _turns(queue, wait=wait, timeout_seconds=timeout_seconds)
    with pytest.raises(ValueError, match="label"):
        _turns(queue, wait=wait, label="x" * 121)
