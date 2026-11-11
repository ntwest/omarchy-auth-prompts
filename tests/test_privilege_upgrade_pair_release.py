"""Verify full production release staging without activating host services."""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import pytest

if TYPE_CHECKING:
    from contextlib import AbstractContextManager
    from types import ModuleType
    from typing import TypeGuard

RELEASE = Path("/home/ntw/.local/share/omarchy-auth-prompts/releases/fb2b2dd")
HELPER = Path(__file__).resolve().parents[1] / "privilege/lab/upgrade-pair-release.py"


class VerifiedInstaller(Protocol):
    def verify_release_hashes(self, release: Path) -> None: ...


class Copier(Protocol):
    ReleaseError: type[Exception]
    MANIFEST_SHA256: str

    def verified_installer(
        self, release: Path
    ) -> AbstractContextManager[VerifiedInstaller]: ...

    def stream_user_logs(
        self, directory: Path, offsets: dict[str, int]
    ) -> list[str]: ...

    def manifest_records(
        self, encoded: bytes, expected: str = ...
    ) -> dict[str, str]: ...
    def copy_prebuilt_release(self, source: Path, destination: Path) -> None: ...


def _copier(module: ModuleType) -> TypeGuard[Copier]:
    return callable(getattr(module, "copy_prebuilt_release", None))


@pytest.fixture
def helper() -> Copier:
    spec = importlib.util.spec_from_file_location("pair_release_test", HELPER)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _copier(module)
    return module


@pytest.fixture
def real_release() -> Path:
    if not (RELEASE / "RELEASE.json").is_file():
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") == "1":
            pytest.fail("mandatory lab pinned full user release is absent")
        pytest.skip("optional private full production user release is absent")
    return RELEASE


def test_stages_every_real_declared_member(
    helper: Copier, real_release: Path, tmp_path: Path
) -> None:
    target = tmp_path / "release"
    helper.copy_prebuilt_release(real_release, target)
    manifest = (target / "RELEASE.json").read_bytes()
    records = helper.manifest_records(manifest)
    assert len(records) > 100
    assert hashlib.sha256(manifest).hexdigest() == helper.MANIFEST_SHA256
    for name, digest in records.items():
        assert hashlib.sha256((target / name).read_bytes()).hexdigest() == digest
    assert (target / "VERSION").read_bytes() == b"fb2b2dd\n"
    assert (target / "ssh/seat-agent/production/run-seat-agent").stat().st_mode & 0o111


def test_refuses_changed_member_and_symlink(
    helper: Copier, real_release: Path, tmp_path: Path
) -> None:
    stage = tmp_path / "stage"
    helper.copy_prebuilt_release(real_release, stage)
    (stage / "VERSION").write_bytes(b"wrong-version\n")
    with pytest.raises(helper.ReleaseError, match="digest"):
        helper.copy_prebuilt_release(stage, tmp_path / "changed")
    (stage / "VERSION").unlink()
    (stage / "VERSION").symlink_to(real_release / "VERSION")
    with pytest.raises(OSError):
        helper.copy_prebuilt_release(stage, tmp_path / "symlink")


def test_refuses_unpinned_or_incomplete_manifest(helper: Copier) -> None:
    with pytest.raises(helper.ReleaseError, match="pin differs"):
        helper.manifest_records(json.dumps({"VERSION": "a" * 64}).encode())


def test_actual_logs_are_streamed_once_as_data(helper: Copier, tmp_path: Path) -> None:
    if os.getuid() != 1000:
        pytest.skip("guest caller log ownership test requires ordinary UID1000")
    logs = tmp_path / "logs"
    attempt = logs / "open.actual"
    attempt.mkdir(parents=True, mode=0o700)
    output = attempt / "stdout"
    output.write_bytes(b"actual caller output\nOMARCHY_UPGRADE_PAIR guest_exit=0\n")
    output.chmod(0o600)
    offsets: dict[str, int] = {}
    records = helper.stream_user_logs(logs, offsets)
    assert len(records) == 1
    record = json.loads(records[0])
    assert record["accepted"] is False
    assert record["offset"] == 0
    assert "OMARCHY_UPGRADE_PAIR" not in records[0]
    assert helper.stream_user_logs(logs, offsets) == []
    output.write_bytes(b"truncated")
    with pytest.raises(helper.ReleaseError, match="truncated"):
        helper.stream_user_logs(logs, offsets)


def test_refuses_unbounded_user_logs(helper: Copier, tmp_path: Path) -> None:
    if os.getuid() != 1000:
        pytest.skip("guest caller log ownership test requires ordinary UID1000")
    logs = tmp_path / "logs"
    attempt = logs / "run.actual"
    attempt.mkdir(parents=True, mode=0o700)
    output = attempt / "stderr"
    output.write_bytes(b"x" * 65537)
    output.chmod(0o600)
    with pytest.raises(helper.ReleaseError, match="bounded private"):
        helper.stream_user_logs(logs, {})


def test_real_installer_import_verifies_complete_staged_release(
    helper: Copier, real_release: Path, tmp_path: Path
) -> None:
    target = tmp_path / "release"
    helper.copy_prebuilt_release(real_release, target)
    with helper.verified_installer(target) as installer:
        installer.verify_release_hashes(target)
    (target / "lib/privilege_cli_runtime.py").write_bytes(
        b"raise RuntimeError('must not import')\n"
    )
    with (
        pytest.raises(helper.ReleaseError, match="member bytes differ"),
        helper.verified_installer(target),
    ):
        pytest.fail("changed code must not execute")


def test_replacing_installer_and_sibling_after_verification_never_executes_changed_bytes(
    helper: Copier, real_release: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "release"
    helper.copy_prebuilt_release(real_release, target)
    sentinel = tmp_path / "unvetted-code-executed"
    original = importlib.util.module_from_spec

    def replaced(spec: importlib.machinery.ModuleSpec) -> ModuleType:
        if spec.name == "pair_prebuilt_installer":
            hostile = (
                "from pathlib import Path\nPath(" + repr(str(sentinel)) + ").touch()\n"
            )
            (target / "install.py").write_text(hostile)
            (target / "lib/settings.py").write_text(hostile)
        return original(spec)

    monkeypatch.setattr(importlib.util, "module_from_spec", replaced)
    with (
        pytest.raises(Exception, match="release digest mismatch"),
        helper.verified_installer(target),
    ):
        pytest.fail("changed release must refuse before activation")
    assert not sentinel.exists()


def test_normal_production_cli_preserves_copied_full_release_manifest(
    helper: Copier, real_release: Path, tmp_path: Path
) -> None:
    target = tmp_path / "release"
    home = tmp_path / "cli-isolated-home"
    home.mkdir(mode=0o700)
    helper.copy_prebuilt_release(real_release, target)
    manifest = (target / "RELEASE.json").read_bytes()
    records = helper.manifest_records(manifest)
    for name in (*records, "RELEASE.json"):
        assert (target / name).stat().st_mtime_ns == (
            real_release / name
        ).stat().st_mtime_ns
    # This is the real side-effect-free production CLI version path, using the
    # normal -I interpreter without -B. No activation, enrollment, SSH or auth.
    result = subprocess.run(
        ("/usr/bin/python3", "-I", str(target / "bin/privilege-seat"), "--version"),
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=10,
    )
    assert result.stdout == b"fb2b2dd\n"
    actual = {
        str(path.relative_to(target)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in target.rglob("*")
        if path.is_file() and path.name != "RELEASE.json"
    }
    assert actual == records
    assert (target / "RELEASE.json").read_bytes() == manifest
