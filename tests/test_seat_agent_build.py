"""Private source builder, with no installation or hardware access."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BUILDER = REPO / "ssh/seat-agent/build.sh"
SOURCE = REPO / ".seat-agent-build/upstream/openssh-10.6p1"
OUTPUT = REPO / ".seat-agent-build/agent"


def build(source: Path, output: Path) -> subprocess.CompletedProcess[str]:
    assert BUILDER.exists(), "private builder is not implemented"
    return subprocess.run(["/bin/bash", str(BUILDER), "--mode", "proof", "--source", str(source), "--output", str(output)],
                          capture_output=True, text=True, timeout=240,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(output.parent / "unused-home")}, check=False)


def test_rejects_source_digest_mismatch(tmp_path: Path) -> None:
    source = tmp_path / "bad-source"
    source.mkdir()
    (source / "configure").write_text("exit 99\n")
    result = build(source, OUTPUT)
    assert result.returncode != 0
    assert "source digest mismatch" in result.stderr


def test_rejects_output_outside_worktree(tmp_path: Path) -> None:
    result = build(tmp_path, tmp_path / "outside")
    assert result.returncode != 0
    assert "output must be inside" in result.stderr
    assert not (tmp_path / "outside").exists()


def test_build_does_not_install() -> None:
    if os.environ.get("OMARCHY_SEAT_AGENT_LAB") != "1":
        pytest.skip("private OpenSSH compile runs with make test-seat-agent")
    result = build(SOURCE, OUTPUT)
    assert result.returncode == 0, result.stderr[-5000:]
    assert (OUTPUT / "omarchy-seat-agent").is_file()
    assert not (OUTPUT.parent / "unused-home").exists()
