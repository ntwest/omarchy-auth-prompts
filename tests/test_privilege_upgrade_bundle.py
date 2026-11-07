"""The root coordinator bundles only its fixed isolated import closure."""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path


def test_upgrade_bundle_is_deterministic_and_isolated(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    source = tmp_path / "sources"
    source.mkdir()
    (source / "upgrade.py").write_text(
        "def main():\n    print('isolated')\n    return 0\n"
    )
    for name in ("upgrade_records", "upgrade_journal", "upgrade_plan"):
        (source / f"{name}.py").write_text("from __future__ import annotations\n")
    artifacts: list[bytes] = []
    for name in ("first", "second"):
        target = tmp_path / name
        result = subprocess.run(
            [
                "/usr/bin/python3",
                "-I",
                str(repo / "privilege/packaging/build-upgrade.py"),
                str(target),
                "--source-root",
                str(source),
            ],
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        artifacts.append(target.read_bytes())
        executed = subprocess.run(
            [str(target)], cwd=tmp_path, capture_output=True, check=False
        )
        assert executed.returncode == 0, executed.stderr
        assert executed.stdout == b"isolated\n"
        with zipfile.ZipFile(target) as bundle:
            assert set(bundle.namelist()) == {
                "__main__.py",
                "privilege/__init__.py",
                "privilege/packaging/__init__.py",
                "privilege/packaging/upgrade.py",
                "privilege/packaging/upgrade_journal.py",
                "privilege/packaging/upgrade_records.py",
                "privilege/packaging/upgrade_plan.py",
            }
    assert artifacts[0] == artifacts[1]


def test_upgrade_bundle_rejects_unreviewed_import(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    for name in ("upgrade", "upgrade_records", "upgrade_journal", "upgrade_plan"):
        (tmp_path / f"{name}.py").write_text("import user_controlled_module\n")
    result = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(repo / "privilege/packaging/build-upgrade.py"),
            str(tmp_path / "artifact"),
            "--source-root",
            str(tmp_path),
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert not (tmp_path / "artifact").exists()


def test_real_coordinator_bundle_rejects_path_injection(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    target = tmp_path / "coordinator"
    result = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(repo / "privilege/packaging/build-upgrade.py"),
            str(target),
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    malicious = tmp_path / "privilege"
    malicious.mkdir()
    (malicious / "__init__.py").write_text("raise RuntimeError('user code imported')\n")
    result = subprocess.run(
        [str(target), "resume", "../../tmp", "bad", "main"],
        cwd=tmp_path,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert b"user code imported" not in result.stderr
    assert b"usage:" in result.stderr or b"invalid" in result.stderr
