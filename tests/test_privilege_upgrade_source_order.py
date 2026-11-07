"""Contract coverage for the disposable source-order refusal report."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "privilege/lab/upgrade-source-order.py"


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("upgrade_source_order", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _report() -> dict[str, object]:
    return {
        "version": 1,
        "case": "full-upgrade",
        "scenario": "source-order",
        "accepted": False,
        "source_manifest_sha256": "a" * 64,
        "seed_manifest_sha256": "b" * 64,
        "candidate_sha256": "c" * 64,
        "compatibility_profile_sha256": "d" * 64,
        "preview_source_tree_sha256": "e" * 64,
        "captured_source_tree_sha256": "f" * 64,
        "published_source_tree_sha256": "e" * 64,
        "preparer_refused": True,
        "profile_epoch_before": "1",
        "profile_epoch_after": "1",
        "preserved_state_sha256_before": "0" * 64,
        "preserved_state_sha256_after": "0" * 64,
    }


def _producer_seed_manifest() -> bytes:
    files = (
        ("approval-profile-sha256", b"a" * 64 + b"\n"),
        ("current-candidate-sha256", b"b" * 64 + b"\n"),
        ("upgrade-fixture.py", b"#!/usr/bin/python3\n" + b"x" * 256),
    )
    return b"".join(
        hashlib.sha256(contents).hexdigest().encode("ascii")
        + b"  ./"
        + name.encode("ascii")
        + b"\n"
        for name, contents in files
    )


@pytest.mark.parametrize(
    "marker",
    [b"omarchy-privilege-lab-v1", b"omarchy-privilege-lab-v1\n"],
)
def test_guest_marker_accepts_the_actual_producer_bytes(marker: bytes) -> None:
    module = _module()

    assert module._is_guest_marker(marker)


@pytest.mark.parametrize(
    "marker",
    [
        b"omarchy-privilege-lab-v1\n\n",
        b"omarchy-privilege-lab-v1\r\n",
        b"omarchy-privilege-lab-v1 ",
        b"omarchy-privilege-lab-v2",
    ],
)
def test_guest_marker_refuses_noncanonical_whitespace_or_version(marker: bytes) -> None:
    module = _module()

    assert not module._is_guest_marker(marker)


def test_seed_hashes_the_complete_upgrade_run_manifest(tmp_path: Path) -> None:
    module = _module()
    seed = tmp_path / "seed"
    seed.mkdir(mode=0o700)
    manifest = _producer_seed_manifest()
    assert len(manifest) > 128
    (seed / "direct-queued-seed.sha256").write_bytes(manifest)
    (seed / "source-manifest-sha256").write_bytes(b"c" * 64 + b"\n")
    (seed / "approval-profile-sha256").write_bytes(b"d" * 64 + b"\n")

    assert module._seed_sha256(seed) == hashlib.sha256(manifest).hexdigest()
    assert module._seed_pin(seed, "source-manifest-sha256") == "c" * 64
    assert module._seed_pin(seed, "approval-profile-sha256") == "d" * 64


def test_missing_legacy_recovery_policy_is_already_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    policy = tmp_path / "org.omarchy.privilege.recovery.policy"
    verified_directories: list[Path] = []

    def require_root_directory(path: Path) -> None:
        verified_directories.append(path)

    monkeypatch.setattr(module, "_RECOVERY_POLICY", policy)
    monkeypatch.setattr(module, "_require_root_directory", require_root_directory)

    module._remove_matching_recovery_policy(b"candidate policy\n")

    assert verified_directories == [tmp_path]
    assert not policy.exists()


def test_existing_mismatched_legacy_recovery_policy_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    policy = tmp_path / "org.omarchy.privilege.recovery.policy"
    policy.write_bytes(b"other policy\n")

    def ignore_root_directory(_path: Path) -> None:
        return None

    monkeypatch.setattr(module, "_RECOVERY_POLICY", policy)
    monkeypatch.setattr(module, "_require_root_directory", ignore_root_directory)

    with pytest.raises(module.SourceOrderError, match="does not match"):
        module._remove_matching_recovery_policy(b"candidate policy\n")

    assert policy.read_bytes() == b"other policy\n"


def test_guest_identity_reads_only_canonical_dmi_files() -> None:
    """A no-follow guest guard must not inspect the `/sys/class` DMI symlinks."""
    module = _module()
    observed: list[Path] = []
    expected = {
        Path("/sys/devices/virtual/dmi/id/product_name"): b"PrivilegeLab\n",
        Path(
            "/sys/devices/virtual/dmi/id/product_serial"
        ): b"omarchy-privilege-lab-v1\n",
    }

    def read(path: Path, maximum: int) -> bytes:
        assert maximum == 128
        observed.append(path)
        return expected[path]

    module._require_guest_identity(read)

    assert observed == list(expected)


def test_guest_identity_labels_a_bad_canonical_dmi_value() -> None:
    """A rejected DMI value identifies only the fixed guard stage."""
    module = _module()

    def read(_path: Path, _maximum: int) -> bytes:
        return b"not-the-disposable-guest\n"

    with pytest.raises(module.SourceOrderError, match="stage=dmi-product-name"):
        module._require_guest_identity(read)


def test_dmi_reader_bounds_actual_bytes_not_pseudofile_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A short DMI value remains valid when sysfs reports a 4096-byte size."""
    module = _module()
    dmi_value = tmp_path / "product_name"
    dmi_value.write_bytes(b"PrivilegeLab\n")
    original_fstat = module.os.fstat

    def pseudofile_fstat(descriptor: int) -> os.stat_result:
        details = original_fstat(descriptor)
        values = list(details)
        values[6] = 4096
        return os.stat_result(values)

    monkeypatch.setattr(module.os, "fstat", pseudofile_fstat)

    assert (
        module._read_dmi_regular(dmi_value, required_uid=os.getuid())
        == b"PrivilegeLab\n"
    )


def test_source_order_report_requires_real_preparer_refusal_and_preserved_state(
    tmp_path: Path,
) -> None:
    """A changed source or successful preparer must not validate as a refusal case."""
    module = _module()
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_report()), encoding="ascii")

    assert (
        module.main(
            [
                "validate-report",
                str(report),
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "d" * 64,
            ]
        )
        == 0
    )

    changed_preparer = _report() | {"preparer_refused": False}
    report.write_text(json.dumps(changed_preparer), encoding="ascii")
    assert (
        module.main(
            [
                "validate-report",
                str(report),
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "d" * 64,
            ]
        )
        == 1
    )

    duplicate = json.dumps(_report()).replace(
        '"preparer_refused": true',
        '"preparer_refused": false, "preparer_refused": true',
    )
    report.write_text(duplicate, encoding="ascii")
    assert (
        module.main(
            [
                "validate-report",
                str(report),
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "d" * 64,
            ]
        )
        == 1
    )

    changed_state = _report() | {"profile_epoch_after": "2"}
    report.write_text(json.dumps(changed_state), encoding="ascii")
    assert (
        module.main(
            [
                "validate-report",
                str(report),
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "d" * 64,
            ]
        )
        == 1
    )
