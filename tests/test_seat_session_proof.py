"""Disposable proof that a captured requester binding supports isolated jobs."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

import pytest
from seat_session_lab import create_session_lab

if TYPE_CHECKING:
    from pathlib import Path


def test_two_job_agents_share_one_authenticated_master(tmp_path: Path) -> None:
    with create_session_lab(tmp_path) as lab:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(lab.login, "first")
            second = pool.submit(lab.login, "second")
            first_result = first.result()
            second_result = second.result()

        assert first_result.returncode == 0, first_result.stderr
        assert second_result.returncode == 0, second_result.stderr
        assert lab.outer_authentications == 1
        assert lab.provider_calls("first") == 2
        assert lab.provider_calls("second") == 2
        assert lab.messages("first") != lab.messages("second")
        assert lab.concurrent_jobs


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
        assert lab.login("live").returncode == 0
        lab.close_job("closed")

        assert lab.probe("closed") == b"\x05"
        assert lab.login("live").returncode == 0
        assert lab.provider_calls("live") == 4
