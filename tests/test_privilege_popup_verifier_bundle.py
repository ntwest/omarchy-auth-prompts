"""The root popup verifier is an isolated, deterministic candidate artifact."""

from __future__ import annotations

import hashlib
import subprocess
import zipfile
from pathlib import Path


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def test_root_candidate_contains_isolated_popup_verifier(tmp_path: Path) -> None:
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

    artifact = candidate / "root" / "privilege-popup-verify"
    assert artifact.stat().st_mode & 0o111
    contents = artifact.read_bytes()
    assert contents.startswith(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(artifact) as bundle:
        assert sorted(bundle.namelist()) == [
            "__main__.py",
            "privilege_popup_admission_wire.py",
            "privilege_popup_card_wire.py",
            "privilege_popup_context_socket.py",
            "privilege_popup_verifier.py",
            "privilege_popup_verifier_entry.py",
            "privilege_protocol.py",
        ]
        assert bundle.read("__main__.py") == (
            b"from privilege_popup_verifier_entry import main\nraise SystemExit(main())\n"
        )
        assert (
            bundle.read("privilege_popup_verifier_entry.py")
            == (_repo() / "lib" / "privilege_popup_verifier_entry.py").read_bytes()
        )

    unavailable = subprocess.run(
        [artifact], input=b"", capture_output=True, check=False
    )
    assert unavailable.returncode == 1
    assert unavailable.stdout == b""
    assert unavailable.stderr == b""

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
            (second / "root" / "privilege-popup-verify").read_bytes()
        ).digest()
    )
