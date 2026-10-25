"""The fixed remote broker helper is an isolated root artifact."""

from __future__ import annotations

import hashlib
import subprocess
import zipfile
from pathlib import Path


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def test_inactive_candidate_contains_isolated_broker_relay(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    result = subprocess.run(
        [
            "make",
            "--no-print-directory",
            "build-privilege-root-relay",
            f"PRIVILEGE_ROOT_CANDIDATE={candidate}",
        ],
        cwd=_repo(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr

    artifact = candidate / "root/privilege-broker-relay"
    assert artifact.stat().st_mode & 0o111
    contents = artifact.read_bytes()
    assert contents.startswith(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(artifact) as bundle:
        assert sorted(bundle.namelist()) == [
            "__main__.py",
            "privilege_broker_relay.py",
            "privilege_local_channel.py",
        ]
        assert bundle.read("__main__.py") == (
            b"from privilege_broker_relay import main\nraise SystemExit(main())\n"
        )
        assert (
            bundle.read("privilege_broker_relay.py")
            == (_repo() / "lib/privilege_broker_relay.py").read_bytes()
        )
    no_request = subprocess.run([artifact], input=b"", capture_output=True, check=False)
    assert no_request.returncode == 69
    assert no_request.stdout == b""
    assert b"SSH input ended inside a broker frame" in no_request.stderr

    second = tmp_path / "second"
    rerun = subprocess.run(
        [
            "make",
            "--no-print-directory",
            "build-privilege-root-relay",
            f"PRIVILEGE_ROOT_CANDIDATE={second}",
        ],
        cwd=_repo(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert rerun.returncode == 0, rerun.stderr
    assert (
        hashlib.sha256(contents).digest()
        == hashlib.sha256(
            (second / "root/privilege-broker-relay").read_bytes()
        ).digest()
    )
