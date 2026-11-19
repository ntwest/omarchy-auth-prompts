"""Operator controls for a reusable, separately authenticated SSH connection."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import privilege_connection_cli as cli
import pytest

import install


@dataclass
class _Runtime:
    result: cli.ConnectionView
    requests: list[cli.ConnectionRequest] = field(default_factory=list)
    failure: ValueError | None = None

    def perform(self, request: cli.ConnectionRequest) -> cli.ConnectionView:
        self.requests.append(request)
        if self.failure is not None:
            raise self.failure
        return self.result


def _view(*, state: cli.ConnectionState = "connected") -> cli.ConnectionView:
    return cli.ConnectionView(
        state=state,
        target="Laptop",
        user="ntw",
        key="0407",
        remaining_seconds=3600 if state == "connected" else 0,
        master_pid=123 if state == "connected" else None,
        master_start=456 if state == "connected" else None,
        reason=None,
    )


def test_connect_defaults_to_one_hour_and_keeps_the_explicit_key() -> None:
    request = cli.parse_connection_request(
        ("connect", "--on", "laptop", "--key", "0407")
    )

    assert request.operation == "connect"
    assert request.on == "laptop"
    touch = cli.parse_connection_request(
        ("connect", "--on", "laptop", "--key", "other-key")
    )

    assert request.key_label == "0407"
    assert request.lifetime_seconds == 3600
    assert touch.key_label == "other-key"


@pytest.mark.parametrize("machine", ["basement", "asus"])
def test_connection_controls_accept_all_enrolled_requesters(machine: str) -> None:
    request = cli.parse_connection_request(
        ("connect", "--on", machine, "--key", "0407")
    )

    assert request.on == machine


@pytest.mark.parametrize(
    ("duration", "seconds"), [("90s", 90), ("30m", 1800), ("24h", 86400)]
)
def test_connect_accepts_bounded_seconds_minutes_and_hours(
    duration: str, seconds: int
) -> None:
    request = cli.parse_connection_request(
        ("connect", "--on", "laptop", "--key", "0407", "--ttl", duration)
    )

    assert request.lifetime_seconds == seconds


@pytest.mark.parametrize("duration", ["0s", "-1h", "25h", "86401s", "1.5h", "forever"])
def test_connect_rejects_invalid_lifetimes_before_runtime(duration: str) -> None:
    with pytest.raises(cli.ConnectionCLIError):
        cli.parse_connection_request(
            ("connect", "--on", "laptop", "--key", "0407", "--ttl", duration)
        )


@pytest.mark.parametrize(
    "arguments",
    [
        ("connect", "--on", "laptop"),
        ("connect", "--key", "0407"),
        ("connect", "--on", "arbitrary-host", "--key", "0407"),
        ("connect", "--on", "laptop", "--key", "other key"),
        ("connect", "--on", "laptop", "--key", "0407", "--user", "root"),
        ("status", "--on", "laptop", "--key", "0407", "--ttl", "1h"),
        ("disconnect", "--on", "laptop", "--key", "0407", "--ttl", "1h"),
    ],
)
def test_controls_refuse_implicit_credentials_and_unrelated_options(
    arguments: tuple[str, ...],
) -> None:
    with pytest.raises(cli.ConnectionCLIError):
        cli.parse_connection_request(arguments)


def test_connected_output_names_the_user_key_and_lifetime_without_a_job_id(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime = _Runtime(_view())

    assert (
        cli.main(("connect", "--on", "laptop", "--key", "0407"), runtime=runtime) == 0
    )

    output = capsys.readouterr()
    assert "Laptop" in output.out
    assert "ntw" in output.out
    assert "0407" in output.out
    assert "60" in output.out or "1h" in output.out
    assert "Job" not in output.out
    assert "123" not in output.out
    assert output.err == ""
    assert [request.operation for request in runtime.requests] == ["connect"]


def test_status_json_exposes_the_checked_master_without_connecting(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime = _Runtime(_view())

    assert (
        cli.main(
            ("status", "--on", "laptop", "--key", "0407", "--json"), runtime=runtime
        )
        == 0
    )

    result = json.loads(capsys.readouterr().out)
    assert result == {
        "state": "connected",
        "target": "Laptop",
        "user": "ntw",
        "key": "0407",
        "remaining_seconds": 3600,
        "master_pid": 123,
        "master_start": 456,
        "reason": None,
    }
    assert [request.operation for request in runtime.requests] == ["status"]


def test_disconnected_status_is_machine_readable_and_does_not_connect(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime = _Runtime(_view(state="disconnected"))

    assert (
        cli.main(
            ("status", "--on", "laptop", "--key", "0407", "--json"), runtime=runtime
        )
        == 1
    )

    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "disconnected"
    assert result["master_pid"] is None
    assert [request.operation for request in runtime.requests] == ["status"]


def test_disconnect_is_explicit_and_idempotent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime = _Runtime(_view(state="disconnected"))

    assert (
        cli.main(("disconnect", "--on", "laptop", "--key", "0407"), runtime=runtime)
        == 0
    )

    assert "Disconnected" in capsys.readouterr().out
    assert [request.operation for request in runtime.requests] == ["disconnect"]


def test_runtime_failure_never_prints_a_connected_claim(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime = _Runtime(_view(), failure=ValueError("connection identity changed"))

    assert (
        cli.main(("connect", "--on", "laptop", "--key", "0407"), runtime=runtime) == 1
    )

    output = capsys.readouterr()
    assert output.out == ""
    assert "connection identity changed" in output.err


def test_release_packages_a_versioned_connection_launcher() -> None:
    assert install.LAUNCHERS.get("privilege-connection") == "bin/privilege-connection"
    release = install.build(
        "connection-test", home=Path(os.environ["HOME"]), out=lambda _line: None
    )
    assert (release / "lib/privilege_connection.py").is_file()
    assert (release / "lib/privilege_borrowed_ssh.py").is_file()
    program = release / "bin/privilege-connection"
    result = subprocess.run(
        ("/usr/bin/python3", "-I", str(program), "--version"),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == "connection-test"


def test_disconnect_reports_unavailable_as_failure() -> None:
    runtime = _Runtime(_view(state="unavailable"))

    assert (
        cli.main(("disconnect", "--on", "laptop", "--key", "0407"), runtime=runtime)
        == 1
    )
