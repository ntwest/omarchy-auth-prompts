"""Contracts for the root-owned direct queued output-fixture witness.

These tests exercise only an isolated temporary fixture tree. They do not
assert a guest proof or access the production fixture paths.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
from base64 import b64encode
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

_REPOSITORY = Path(__file__).resolve().parents[1]
_FIXTURE_MODULE_PATH = _REPOSITORY / "privilege/lab/direct-queued-output-fixture.py"
_PRESENT_CONTENTS = b"direct queued output proof\n"


def _load_fixture_module() -> ModuleType:
    """Load the real root-witness module under an isolated import name."""
    specification = importlib.util.spec_from_file_location(
        "direct_queued_output_fixture_test", _FIXTURE_MODULE_PATH
    )
    if specification is None or specification.loader is None:
        pytest.fail("direct queued output fixture witness has not been implemented")
    module = importlib.util.module_from_spec(specification)
    sys.modules[module.__name__] = module
    try:
        specification.loader.exec_module(module)
    finally:
        sys.modules.pop(module.__name__, None)
    return module


def _configure_root_fixture(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[Path, Path]:
    """Create the known fixture under a temporary root-equivalent directory."""
    fixture_directory = tmp_path / "output-proof"
    fixture_directory.mkdir(mode=0o700)
    present = fixture_directory / "present"
    present.write_bytes(_PRESENT_CONTENTS)
    present.chmod(0o600)
    snapshot = tmp_path / "fixture-snapshot"
    monkeypatch.setattr(module, "_FIXTURE_DIRECTORY", fixture_directory)
    monkeypatch.setattr(module, "_SNAPSHOT_PATH", snapshot)
    monkeypatch.setattr(module, "_EXPECTED_UID", os.getuid())
    monkeypatch.setattr(module, "_EXPECTED_GID", os.getgid())
    monkeypatch.setattr(module, "_require_root", lambda: None)
    return fixture_directory, snapshot


def test_fixture_snapshot_round_trips_and_rechecks_the_same_unchanged_fixture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Changing fixture identity or bytes must break a pre-profile witness."""
    module = _load_fixture_module()
    fixture_directory, snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )

    captured = module.capture_current()
    module.write_snapshot(captured)
    restored = module.read_snapshot()
    current = module.capture_current()

    module.require_unchanged(restored, current)

    assert snapshot_path.stat().st_mode & 0o777 == 0o600
    assert (
        restored.snapshot.present.sha256
        == hashlib.sha256(_PRESENT_CONTENTS).hexdigest()
    )
    assert restored.snapshot.directory.inode == fixture_directory.stat().st_ino
    assert module.snapshot_report(restored)["raw_base64"] == b64encode(
        restored.raw_bytes
    ).decode("ascii")


def test_fixture_snapshot_refuses_a_changed_present_file_after_capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A same-path fixture rewrite cannot satisfy the final root re-observation."""
    module = _load_fixture_module()
    fixture_directory, _snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    initial = module.capture_current()
    present = fixture_directory / "present"
    present.write_bytes(_PRESENT_CONTENTS)
    os.utime(present, None)

    with pytest.raises(module.OutputFixtureError, match="changed"):
        module.require_unchanged(initial, module.capture_current())


def test_fixture_snapshot_rejects_noncanonical_tampered_root_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A trailing byte in the root snapshot must not parse as trusted metadata."""
    module = _load_fixture_module()
    _fixture_directory, snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    module.write_snapshot(module.capture_current())
    snapshot_path.write_bytes(snapshot_path.read_bytes() + b"\n")

    with pytest.raises(module.OutputFixtureError, match="canonical"):
        module.read_snapshot()


def test_fixture_snapshot_refuses_metadata_that_is_not_root_mode_0600(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A root snapshot must stay a single-link mode-0600 regular file before parsing."""
    module = _load_fixture_module()
    _fixture_directory, snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    module.write_snapshot(module.capture_current())
    snapshot_path.chmod(0o644)

    with pytest.raises(module.OutputFixtureError, match="metadata"):
        module.read_snapshot()


def test_fixture_snapshot_refuses_metadata_with_an_unexpected_root_owner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The root-written snapshot owner is checked before its JSON reaches a parser."""
    module = _load_fixture_module()
    _fixture_directory, _snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    module.write_snapshot(module.capture_current())
    monkeypatch.setattr(module, "_EXPECTED_UID", os.getuid() + 1)

    with pytest.raises(module.OutputFixtureError, match="metadata"):
        module.read_snapshot()


def test_fixture_snapshot_refuses_an_observation_with_bytes_from_another_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A forged raw SHA cannot detach report bytes from the typed fixture snapshot."""
    module = _load_fixture_module()
    _fixture_directory, _snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    observed = module.capture_current()
    altered_bytes = observed.raw_bytes + b" "
    inconsistent = replace(
        observed,
        raw_bytes=altered_bytes,
        raw_sha256=hashlib.sha256(altered_bytes).hexdigest(),
    )

    with pytest.raises(module.OutputFixtureError, match="bytes"):
        module.snapshot_report(inconsistent)

    with pytest.raises(module.OutputFixtureError, match="bytes"):
        module.require_unchanged(inconsistent, observed)


def test_fixture_snapshot_refuses_a_final_capture_that_predates_pre_profile_capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The final fixture re-observation cannot become a fabricated pre-profile fact."""
    module = _load_fixture_module()
    _fixture_directory, _snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    initial = module.capture_current()
    current = module.capture_current()

    with pytest.raises(module.OutputFixtureError, match="capture time"):
        module.require_unchanged(current, initial)


def test_fixture_snapshot_refuses_a_dangling_absent_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The required absent path must be ENOENT, never a no-follow symlink."""
    module = _load_fixture_module()
    fixture_directory, _snapshot_path = _configure_root_fixture(
        module, monkeypatch, tmp_path
    )
    (fixture_directory / "absent").symlink_to("missing-target")

    with pytest.raises(module.OutputFixtureError, match="absent"):
        module.capture_current()
