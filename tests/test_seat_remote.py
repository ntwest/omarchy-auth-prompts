from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path

import pytest
from seat_policy import make_policy
from test_seat_policy import roster

REPO = Path(__file__).resolve().parent.parent


def test_bootstrap_rejects_mismatched_helper_before_command(tmp_path: Path) -> None:
    from seat_profiles import RemoteProfile
    from seat_remote import bootstrap_request

    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    request = bootstrap_request(RemoteProfile.for_job(job), ["touch", str(tmp_path / "ran")], "a" * 32, setup=False, expected_capability="wrong")
    done = subprocess.run([str(REPO / "bin/ssh-seat-remote"), "--seat-bootstrap"], input=request, capture_output=True, env=dict(os.environ), timeout=3, check=False)
    assert done.returncode != 0
    assert done.stdout == b""
    assert not (tmp_path / "ran").exists()


def test_bootstrap_ready_precedes_command_and_eof_cancels(tmp_path: Path) -> None:
    from seat_profiles import RemoteProfile
    from seat_remote import bootstrap_request, readiness

    job = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(tmp_path / "forwarded"))
    listener.listen()
    process = subprocess.Popen([str(REPO / "bin/ssh-seat-remote"), "--seat-bootstrap"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "SSH_AUTH_SOCK": str(tmp_path / "forwarded")})
    assert process.stdin is not None
    assert process.stdout is not None
    try:
        process.stdin.write(bootstrap_request(RemoteProfile.for_job(job), ["touch", str(tmp_path / "ran")], "a" * 32, setup=False))
        process.stdin.flush()
        expected = readiness("a" * 32)
        assert process.stdout.read(len(expected)) == expected
        assert not (tmp_path / "ran").exists()
        process.stdin.close()
        assert process.wait(timeout=3) != 0
        assert not (tmp_path / "ran").exists()
    finally:
        listener.close()
        if process.poll() is None:
            process.kill()
            process.wait()


def test_transport_requires_ready_session_before_start(tmp_path: Path) -> None:
    from seat_remote import SeatTransport
    policy = make_policy(roster(tmp_path), "laptop", ["ntw@main"], label="copy")
    with pytest.raises(RuntimeError, match="ready reusable session"):
        SeatTransport().start(policy, ["true"], tmp_path / "agent", tmp_path,
                              dict(os.environ), lambda: False)
