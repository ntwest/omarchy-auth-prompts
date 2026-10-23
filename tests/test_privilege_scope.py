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
    assert "tests/native/privilege/authority_marker_test.cpp" in authority_paths - scope_paths
    assert ".privilege-build/native/privilege_scope_suite" in scope_paths
    assert ".privilege-build/native/privilege_authority_suite" in authority_paths - scope_paths


def test_one_request_source_and_seed_closure_includes_real_crypto_artifacts() -> None:
    """The small checkpoint seals its verifier, signer, provider, and both guest wrappers."""
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; printf "source:%s\\n" "${authority_one_input_paths[@]}"; '
            'printf "seed:%s\\n" "${authority_one_seed_paths[@]}"',
            "bash", str(PROVENANCE),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    source = {line.removeprefix("source:") for line in result.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in result.stdout.splitlines() if line.startswith("seed:")}
    assert {
        ".privilege-build/crypto/review18-production/privilege-verify",
        ".privilege-build/crypto/review17-proof/privilege-sign",
        ".privilege-build/crypto/review17-proof/source/regress/misc/sk-dummy/sk-dummy.so",
        "privilege/lab/authority-one-sign",
        "privilege/lab/authority-one-askpass",
    } <= source
    assert {"production-verifier", "proof-signer", "sk-dummy.so", "authority-one-sign", "authority-one-askpass"} <= seed


def test_one_request_rejects_stale_task4_production_artifact() -> None:
    """A self-consistent old build must not enter the one-request seed."""
    command = 'source "$1"; lab_verify_task4_production "$2" "$3"'
    stale = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "production"],
        check=False,
        capture_output=True,
        text=True,
    )
    reviewed = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review18-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert stale.returncode != 0
    assert reviewed.returncode == 0, reviewed.stderr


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


@pytest.mark.parametrize(
    ("suite", "changed_seed"),
    [
        ("scope", "scope-suite"),
        ("scope", "guest-run.sh"),
        ("authority", "authority-suite"),
        ("authority", "policy-transition"),
        ("authority-one", "production-verifier"),
        ("authority-one", "proof-signer"),
        ("authority-one", "sk-dummy.so"),
        ("authority-one", "authority-one-sign"),
        ("authority-one", "authority-one-askpass"),
        ("policy", "policy-suite"),
        ("policy", "pending-auth-agent"),
        ("scope", ""),
        ("authority", ""),
        ("authority-one", ""),
        ("policy", ""),
    ],
)
def test_frozen_source_hash_matches_and_refuses_substituted_seed(
    tmp_path: Path, suite: str, changed_seed: str
) -> None:
    """Matching copies pass; a self-consistent altered seed cannot hide a substitution."""
    source_root = tmp_path / "source"
    seed_root = tmp_path / "seed"
    source_root.mkdir()
    seed_root.mkdir()
    (source_root / ".nobackup").touch()
    (seed_root / ".nobackup").touch()
    command = (
        'source "$1"; suite=$2; repo=$3; seed=$4; manifest=$5; changed=$6; '
        'case $suite in '
        'scope) pairs=("privilege/lab/guest-run.sh|guest-run.sh" '
        '".privilege-build/native/privilege_scope_suite|scope-suite" '
        '".privilege-build/native/privilege_outcomes_test|outcomes-test") ;; '
        'authority) pairs=("privilege/lab/guest-run.sh|guest-run.sh" '
        '".privilege-build/native/privilege_scope_suite|scope-suite" '
        '".privilege-build/native/privilege_outcomes_test|outcomes-test" '
        '".privilege-build/native/privilege_authority_suite|authority-suite" '
        '".privilege-build/native/privilege_policy_suite|policy-suite" '
        '"privilege/lab/policy-transition|policy-transition") ;; '
        'authority-one) pairs=("${authority_one_stage_pairs[@]}") ;; '
        'policy) pairs=("privilege/lab/guest-run.sh|guest-run.sh" '
        '".privilege-build/native/privilege_policy_suite|policy-suite" '
        '".privilege-build/native/privilege_pending_auth_agent|pending-auth-agent" '
        '"privilege/lab/policy-transition|policy-transition") ;; esac; '
        'for pair in "${pairs[@]}"; do '
        'original=${pair%%|*}; staged=${pair#*|}; '
        'mkdir -p "$repo/${original%/*}"; printf "%s" "$original" >"$repo/$original"; '
        'printf "%s" "$original" >"$seed/$staged"; '
        'done; '
        'for pair in "${pairs[@]}"; do original=${pair%%|*}; '
        '(cd "$repo" && sha256sum "$original") >>"$manifest"; done; '
        'if [[ -n $changed ]]; then printf substituted >"$seed/$changed"; fi; '
        'if [[ $suite == policy ]]; then '
        'policy_record_seed "$seed" "$seed/seed.sha256"; '
        'policy_verify_seed "$seed" "$seed/seed.sha256"; '
        'else lab_record_seed "$suite" "$seed" "$seed/seed.sha256"; '
        'lab_verify_seed "$suite" "$seed" "$seed/seed.sha256"; fi; '
        'declare -F lab_verify_staged >/dev/null || exit 42; '
        'if [[ -n $changed ]]; then '
        'if lab_verify_staged "$suite" "$manifest" "$seed"; then exit 43; fi; '
        'else lab_verify_staged "$suite" "$manifest" "$seed"; fi'
    )
    result = subprocess.run(
        [
            "bash", "-euc", command, "bash", str(PROVENANCE), suite,
            str(source_root), str(seed_root), str(tmp_path / "inputs.sha256"), changed_seed,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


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
