"""Contract checks for the disposable scope and outcome guest proof."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from privilege_lab import LabReport, PrivilegeVM, ValidationError


class FixtureTransport:
    """Return a saved report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "scope"
        return self.report


REPO = Path(__file__).resolve().parent.parent
PROVENANCE = REPO / "privilege/lab/provenance.sh"


def test_scope_seed_manifest_rejects_binary_mutation(tmp_path: Path) -> None:
    """A staged native binary cannot change after the seed manifest is fixed."""
    (tmp_path / ".nobackup").touch()
    for name in ("guest-run.sh", "scope-suite", "outcomes-test"):
        (tmp_path / name).write_text(name)
    manifest = tmp_path / "scope-seed.sha256"
    command = (
        'source "$1"; lab_record_seed scope "$2" "$3"; '
        'printf changed >>"$2/scope-suite"; lab_verify_seed scope "$2" "$3"'
    )
    result = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(tmp_path), str(manifest)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0


def test_authority_and_scope_source_closures_are_distinct() -> None:
    """Authority seals A and B; scope seals only B and their common lab code."""
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; printf "scope:%s\\n" "${scope_input_paths[@]}"; '
            'printf "authority:%s\\n" "${authority_input_paths[@]}"',
            "bash", str(PROVENANCE),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    scope_paths = {line.removeprefix("scope:") for line in result.stdout.splitlines() if line.startswith("scope:")}
    authority_paths = {line.removeprefix("authority:") for line in result.stdout.splitlines() if line.startswith("authority:")}
    assert scope_paths < authority_paths
    assert "privilege/native/launcher.cpp" in authority_paths - scope_paths
    assert ".privilege-build/native/privilege_scope_suite" in scope_paths
    assert ".privilege-build/native/privilege_authority_suite" in authority_paths - scope_paths


def test_scope_source_manifest_binds_only_its_declared_files(tmp_path: Path) -> None:
    """An authority edit does not alter scope proof; a scope edit does."""
    (tmp_path / ".nobackup").touch()
    command = (
        'source "$1"; '
        'for path in "${scope_input_paths[@]}"; do '
        'mkdir -p "$2/${path%/*}"; printf original >"$2/$path"; done; '
        'lab_record_inputs scope "$2" "$3"; '
        'mkdir -p "$2/privilege/native"; printf changed >"$2/privilege/native/launcher.cpp"; '
        'lab_verify_inputs scope "$2" "$3" || exit 10; '
        'printf changed >>"$2/privilege/native/scope.cpp"; '
        'lab_verify_inputs scope "$2" "$3"'
    )
    result = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(tmp_path), str(tmp_path / "inputs.sha256")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert result.returncode != 10


def test_serial_marker_requires_complete_line_tail(tmp_path: Path) -> None:
    """Journal prefixes and CR are allowed; a longer forged suffix is not."""
    (tmp_path / ".nobackup").touch()
    serial = tmp_path / "scope.log"
    serial.write_bytes(
        b"[ 6.7] guest[100]: OMARCHY_PRIVILEGE_LAB copied_descriptor_does_not_enroll_sibling passed\r\n"
        b"[ 6.8] guest[100]: OMARCHY_PRIVILEGE_LAB copied_descriptor_does_not_enroll_sibling passed_fake\r\n"
    )
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; marker_count "$2" "copied_descriptor_does_not_enroll_sibling passed"',
            "bash", str(PROVENANCE), str(serial),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout == "1\n"


def test_scope_report_rejects_incomplete_marker_set(tmp_path: Path) -> None:
    """A subset of kernel and durable outcome claims cannot pass."""
    report = tmp_path / "scope.json"
    report.write_text(json.dumps({"version": 1, "passed": True, "checks": {}, "events": [], "evidence": {}}))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(FixtureTransport(report)).run_suite("scope")


@pytest.fixture(scope="module")
def scope() -> LabReport:
    """Run native scope assertions only with explicit guest opt-in."""
    if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        pytest.skip("native privilege lab requires OMARCHY_PRIVILEGE_LAB=1")
    return PrivilegeVM().run_suite("scope")


@pytest.mark.privilege_lab
def test_native_scope_and_outcome_proof(scope: LabReport) -> None:
    """Require kernel scope and durable result assertions in the guest."""
    assert scope.passed
    assert scope.checks["copied_descriptor_does_not_enroll_sibling"]
    assert scope.checks["committed_result_never_becomes_not_started"]
