"""The root popup-reply artifact is deterministic and fails closed."""

from __future__ import annotations

import hashlib
import subprocess
import zipfile
from pathlib import Path


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def _build(candidate: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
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


def test_root_candidate_contains_isolated_popup_reply(tmp_path: Path) -> None:
    first = _build(tmp_path / "first")
    assert first.returncode == 0, first.stderr
    artifact = tmp_path / "first" / "root" / "privilege-popup-reply"
    contents = artifact.read_bytes()
    assert artifact.stat().st_mode & 0o111
    assert contents.startswith(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(artifact) as bundle:
        assert sorted(bundle.namelist()) == [
            "__main__.py",
            "privilege_popup_reply_entry.py",
        ]
        assert bundle.read("__main__.py") == (
            b"from privilege_popup_reply_entry import main\nraise SystemExit(main())\n"
        )
        assert (
            bundle.read("privilege_popup_reply_entry.py")
            == (_repo() / "lib" / "privilege_popup_reply_entry.py").read_bytes()
        )

    unavailable = subprocess.run(
        [artifact], input=b"", capture_output=True, check=False
    )
    assert unavailable.returncode == 1
    assert unavailable.stdout == b""
    assert unavailable.stderr == b""

    second = _build(tmp_path / "second")
    assert second.returncode == 0, second.stderr
    assert (
        hashlib.sha256(contents).digest()
        == hashlib.sha256(
            (tmp_path / "second" / "root" / "privilege-popup-reply").read_bytes()
        ).digest()
    )
