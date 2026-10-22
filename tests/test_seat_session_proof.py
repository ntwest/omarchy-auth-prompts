"""Disposable proof that a captured requester binding supports isolated jobs."""

from __future__ import annotations

import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

import pytest
import seat_session_lab
from seat_session_lab import create_session_lab

if TYPE_CHECKING:
    from pathlib import Path


def test_two_job_agents_share_one_authenticated_master(tmp_path: Path) -> None:
    with create_session_lab(tmp_path) as lab:
        lab.configure_budget("first", 1)
        lab.configure_budget("second", 1)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(lab.login, "first")
            second = pool.submit(lab.login, "second")
            first_result = first.result()
            second_result = second.result()

        assert first_result.returncode == 0, first_result.stderr
        assert second_result.returncode == 0, second_result.stderr
        assert lab.outer_authentications == 1
        assert lab.provider_calls("first") == 1
        assert lab.provider_calls("second") == 1
        first_messages = lab.messages("first")
        second_messages = lab.messages("second")
        first_request = _assert_stable_context(lab, first_messages)
        second_request = _assert_stable_context(lab, second_messages)
        assert first_request != second_request
        assert first_messages[0]["job"] != second_messages[0]["job"]
        assert lab.remaining_budget("first") == 0
        assert lab.remaining_budget("second") == 0
        assert lab.concurrent_jobs

        lab.configure_budget("spent", 1)
        lab.configure_budget("reserved", 1)
        assert lab.login("spent").returncode == 0
        assert lab.remaining_budget("reserved") == 1
        assert lab.login("reserved").returncode == 0


def _assert_stable_context(
    lab: seat_session_lab.SessionLab, messages: list[dict[str, seat_session_lab.Json]]
) -> str:
    active = messages
    assert active
    requests: set[str] = set()
    jobs: set[str] = set()
    for message in active:
        request = message["request"]
        job = message["job"]
        assert isinstance(request, str)
        assert isinstance(job, str)
        requests.add(request)
        jobs.add(job)
    contexts = {str(message["context"]) for message in active}
    assert len(requests) == 1
    assert len(jobs) == 1
    assert len(contexts) == 1
    context = active[0]["context"]
    assert context == lab.expected_context
    request = active[0]["request"]
    assert isinstance(request, str)
    return request


@pytest.mark.parametrize(
    "path",
    ["missing", "altered", "wrong-destination", "root", "extra-hop"],
)
def test_session_relay_denies_invalid_paths(tmp_path: Path, path: str) -> None:
    with create_session_lab(tmp_path) as lab:
        assert lab.probe("positive")[:1] == b"\x0e"
        before_calls = lab.provider_calls("invalid")
        before_messages = lab.messages("invalid")

        assert lab.probe("invalid", path=path) == b"\x05"
        assert lab.provider_calls("invalid") == before_calls
        assert lab.messages("invalid") == before_messages


def test_closed_job_socket_cannot_sign_again(tmp_path: Path) -> None:
    with create_session_lab(tmp_path) as lab:
        assert lab.login("closed").returncode == 0
        lab.configure_budget("live", 2)
        assert lab.login("live").returncode == 0
        lab.close_job("closed")

        assert lab.probe("closed") == b"\x05"
        assert lab.login("live").returncode == 0
        assert lab.provider_calls("live") == 2
        assert lab.remaining_budget("live") == 0


def test_job_setup_failures_stop_owned_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with create_session_lab(tmp_path) as lab:

        def readiness_failure(
            path: Path, process: subprocess.Popen[bytes], log: Path
        ) -> None:
            raise RuntimeError("injected readiness failure")

        monkeypatch.setattr(seat_session_lab, "_wait_for_socket", readiness_failure)
        with pytest.raises(RuntimeError, match="readiness"):
            lab.login("readiness")
        assert lab.job_resources_stopped("readiness")

        monkeypatch.undo()

        lab.inject_relay_failure("relay")
        with pytest.raises(RuntimeError, match="relay"):
            lab.login("relay")
        assert lab.job_resources_stopped("relay")


def test_cancel_timeout_still_stops_job_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with create_session_lab(tmp_path) as lab:
        assert lab.login("timeout").returncode == 0
        original_run = seat_session_lab.run

        def timeout_cancel(
            args: list[str], env: dict[str, str]
        ) -> subprocess.CompletedProcess[str]:
            if "cancel" in args:
                raise subprocess.TimeoutExpired(args, 15)
            return original_run(args, env)

        monkeypatch.setattr(seat_session_lab, "run", timeout_cancel)
        lab.close_job("timeout")
        assert lab.job_resources_stopped("timeout")
