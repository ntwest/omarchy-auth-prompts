"""Contract checks for the disposable scope and outcome guest proof."""

from __future__ import annotations

import json
import os
import re
import shutil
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


class AttacksTransport:
    """Return a saved attacks report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "scope-attacks"
        return self.report


class InteractiveScopeTransport:
    """Return a saved interactive-scope report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "interactive-scope"
        return self.report


REPO = Path(__file__).resolve().parent.parent
PROVENANCE = REPO / "privilege/lab/provenance.sh"


def test_crypto_recipe_digest_uses_stable_relative_names(tmp_path: Path) -> None:
    """Moving unchanged recipe inputs cannot change the reviewed source digest."""
    recipe = REPO / "privilege/crypto/recipe.sh"
    inputs = (
        "build.sh",
        "recipe.sh",
        "upstream.lock",
        "approval-helper.patch",
        "approval-helper.c",
    )
    roots = (tmp_path / "first", tmp_path / "second")
    for root in roots:
        root.mkdir()
        for name in inputs:
            shutil.copy2(REPO / "privilege/crypto" / name, root / name)

    def digest(root: Path, mode: str = "production") -> str:
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; privilege_crypto_recipe_digest "$2" "$3"',
             "bash", str(recipe), str(root), mode],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    assert digest(roots[0]) == digest(roots[1])
    assert digest(roots[0]) != digest(roots[0], "proof")
    with (roots[1] / "approval-helper.c").open("a", encoding="utf-8") as output:
        output.write("\n/* changed */\n")
    assert digest(roots[0]) != digest(roots[1])


def test_helper_checksums_verify_only_their_own_directory(tmp_path: Path) -> None:
    """A copied checksum file must reject a changed local verifier."""
    source = REPO / ".privilege-build/crypto/review24-production"
    if not source.is_dir():
        pytest.skip("reviewed production helper is unavailable")
    destination = tmp_path / "copied-build"
    destination.mkdir()
    for name in (
        "privilege-sign",
        "privilege-verify",
        "privilege-broker-sign",
        "manifest.json",
        "artifacts.sha256",
    ):
        shutil.copy2(source / name, destination / name)

    def checksum_valid() -> bool:
        result = subprocess.run(
            ["sha256sum", "--check", "--status", "artifacts.sha256"],
            cwd=destination,
            check=False,
        )
        return result.returncode == 0

    assert checksum_valid()
    with (destination / "privilege-verify").open("ab") as output:
        output.write(b"tampered")
    assert not checksum_valid()


def test_scope_seed_manifest_rejects_binary_mutation(tmp_path: Path) -> None:
    """A staged native binary cannot change after the seed manifest is fixed."""
    (tmp_path / ".nobackup").touch()
    for name in (
        "guest-run.sh",
        "scope-suite",
        "outcomes-test",
        "requester-submissions-test",
        "requester-status-proof-test",
    ):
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


def test_guest_seed_counts_cover_requester_submission_binary(tmp_path: Path) -> None:
    """Guest staging counts each sealed artifact and rejects a changed requester binary."""
    (tmp_path / ".nobackup").touch()
    guest = (REPO / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    command = (
        'source "$1"; source "$2"; '
        'for suite in scope authority authority-one; do '
        'case $suite in '
        'scope) paths=("${scope_seed_paths[@]}"); want=5 ;; '
        'authority) paths=("${authority_seed_paths[@]}"); want=19 ;; '
        'authority-one) paths=("${authority_one_seed_paths[@]}"); want=19 ;; '
        'esac; '
        'seed="$3/$suite"; mkdir "$seed"; '
        'for path in "${paths[@]}"; do printf "%s" "$path" >"$seed/$path"; done; '
        'manifest="$seed/seed.sha256"; lab_record_seed "$suite" "$seed" "$manifest"; '
        'test "$(wc -l <"$manifest")" -eq "$want"; '
        'test "$(native_seed_entry_count "$suite")" -eq "$want"; '
        'lab_verify_seed "$suite" "$seed" "$manifest"; '
        'done; '
        'printf changed >>"$3/scope/requester-submissions-test"; '
        'if lab_verify_seed scope "$3/scope" "$3/scope/seed.sha256"; then exit 43; fi'
    )
    result = subprocess.run(
        [
            "bash", "-euc", command, "bash", str(PROVENANCE), str(functions),
            str(tmp_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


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


def test_crypto_closure_seals_shared_seat_role_vectors() -> None:
    if not (REPO / ".seat-agent-build/upstream/openssh-10.6p1").is_dir():
        pytest.skip("authenticated OpenSSH crypto source is not staged")
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; lab_init_crypto_paths || exit; '
            'printf "source:%s\\n" "${crypto_input_paths[@]}"; '
            'printf "seed:%s\\n" "${crypto_seed_paths[@]}"; '
            'printf "pair:%s\\n" "${crypto_stage_pairs[@]}"',
            "bash", str(PROVENANCE),
        ],
        check=True, capture_output=True, text=True,
    )
    records = set(result.stdout.splitlines())
    assert "source:privilege/protocol-v2.json" in records
    assert "seed:repository/privilege/protocol-v2.json" in records
    assert "pair:privilege/protocol-v2.json|repository/privilege/protocol-v2.json" in records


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
        "privilege/crypto/recipe.sh",
        ".privilege-build/crypto/review24-production/privilege-verify",
        ".privilege-build/crypto/review24-proof/privilege-sign",
        ".privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so",
        "privilege/lab/authority-one-sign",
        "privilege/lab/authority-one-askpass",
    } <= source
    assert {"production-verifier", "proof-signer", "sk-dummy.so", "authority-one-sign", "authority-one-askpass"} <= seed


def test_full_authority_seals_its_fake_sk_artifacts() -> None:
    """A clean full-authority boot must stage the same reviewed proof inputs."""
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; printf "source:%s\\n" "${authority_input_paths[@]}"; '
            'printf "seed:%s\\n" "${authority_seed_paths[@]}"; '
            'printf "pair:%s\\n" "${authority_stage_pairs[@]}"',
            "bash", str(PROVENANCE),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    source = {line.removeprefix("source:") for line in result.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in result.stdout.splitlines() if line.startswith("seed:")}
    pairs = {line.removeprefix("pair:") for line in result.stdout.splitlines() if line.startswith("pair:")}
    assert ".privilege-build/crypto/review24-production/privilege-verify" in source
    assert ".privilege-build/crypto/review24-proof/privilege-sign" in source
    assert "privilege/crypto/recipe.sh" in source
    assert {"production-verifier", "proof-signer", "ssh-keygen", "sk-dummy.so"} <= seed
    assert ".privilege-build/crypto/review24-production/privilege-verify|production-verifier" in pairs


def test_lifecycle_stage_pairs_match_source_and_seed_closure() -> None:
    """Every staged lifecycle artifact must be sealed and expected by the guest."""
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; printf "source:%s\\n" "${lifecycle_input_paths[@]}"; '
            'printf "seed:%s\\n" "${lifecycle_seed_paths[@]}"; '
            'printf "pair:%s\\n" "${lifecycle_stage_pairs[@]}"',
            "bash", str(PROVENANCE),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    source = {line.removeprefix("source:") for line in result.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in result.stdout.splitlines() if line.startswith("seed:")}
    pairs = {line.removeprefix("pair:") for line in result.stdout.splitlines() if line.startswith("pair:")}
    original_and_staged = {tuple(pair.split("|", 1)) for pair in pairs}
    assert {original for original, _ in original_and_staged} <= source
    assert {staged for _, staged in original_and_staged} == seed


def test_scope_and_outcome_fd3_relays_require_exact_native_records(tmp_path: Path) -> None:
    """The two binaries need separate complete marker sets before guest relay."""
    (tmp_path / ".nobackup").touch()
    guest = (REPO / "privilege/lab/guest-run.sh").read_text()
    runner = (REPO / "privilege/lab/run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    outcomes = re.search(r"    native_checks=\(\n(?P<checks>.*?)\n    \)", runner, re.DOTALL)
    scope = re.search(r"    elif \[\[ \$suite == scope \]\]; then\n        native_checks\+=\(\n(?P<checks>.*?)\n        \)", runner, re.DOTALL)
    assert outcomes is not None
    assert scope is not None
    scope_native_checks = [
        *scope.group("checks").split(),
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "stale_pidfd_cannot_impersonate_scope",
    ]
    scope_native_checks.remove("requester_submission_ledger")
    scope_native_checks.remove("requester_status_proof")
    for suite, names in (
        ("outcomes", outcomes.group("checks").split()),
        ("requester-submissions", ["requester_submission_ledger"]),
        ("requester-status-proof", ["requester_status_proof"]),
        ("scope", scope_native_checks),
    ):
        marker_file = tmp_path / f"{suite}-markers"
        original = "".join(f"OMARCHY_PRIVILEGE_LAB {name} passed\n" for name in names)
        marker_file.write_text(original)
        command = f'source "$1"; lab_relay_native_assertions {suite} "$2"'
        accepted = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert accepted.returncode == 0, accepted.stderr
        assert accepted.stdout.startswith(
            "\nOMARCHY_PRIVILEGE_LAB native_console_sync\n"
            "OMARCHY_PRIVILEGE_LAB native_assertion_relay_begin\n"
        )
        visible = names[:10] if suite == "scope" else names
        assert accepted.stdout.splitlines()[3:] == [
            f"OMARCHY_PRIVILEGE_LAB native_assertion {name} passed" for name in visible
        ]
        marker_file.write_text(original.replace(f"OMARCHY_PRIVILEGE_LAB {names[0]} passed\n", ""))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""
        if suite == "scope":
            marker_file.write_text(original.replace(f"OMARCHY_PRIVILEGE_LAB {names[-1]} passed\n", ""))
            missing_attack = subprocess.run(
                ["bash", "-c", command, "bash", str(functions), str(marker_file)],
                capture_output=True, check=False, text=True,
            )
            assert missing_attack.returncode != 0
            assert missing_attack.stdout == ""


def test_scope_serial_rejects_forged_child_stdout(tmp_path: Path) -> None:
    """A child diagnostic cannot supply a scope or outcome assertion."""
    (tmp_path / ".nobackup").touch()
    serial = tmp_path / "scope.log"
    serial.write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        "[ 1.1] omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion restart_record_refuses_until_closure passed\n"
        "[ 1.2] omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion committed_result_never_becomes_not_started passed\n",
        encoding="utf-8",
    )
    for check in (
        "restart_record_refuses_until_closure",
        "committed_result_never_becomes_not_started",
    ):
        result = subprocess.run(
            ["bash", "-c", f'source "$1"; native_assertion_count "$2" "{check} passed"',
             "bash", str(PROVENANCE), str(serial)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout == "0\n"


def test_one_request_rejects_stale_task4_production_artifact() -> None:
    """A self-consistent old build must not enter the one-request seed."""
    reviewed = REPO / ".privilege-build/crypto/review24-production"
    if not reviewed.is_dir():
        pytest.skip("reviewed production helper is unavailable")
    command = 'source "$1"; lab_verify_task4_production "$2" "$3"'
    stale = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "production"],
        check=False,
        capture_output=True,
        text=True,
    )
    previously_reviewed = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review18-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    former = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review20-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    prior = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review21-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    previous = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review22-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    previous_source = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review23-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    reviewed = subprocess.run(
        ["bash", "-c", command, "bash", str(PROVENANCE), str(REPO), "review24-production"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert stale.returncode != 0
    assert previously_reviewed.returncode != 0
    assert former.returncode != 0
    assert prior.returncode != 0
    assert previous.returncode != 0
    assert previous_source.returncode != 0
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
        ("authority-callbacks", "callback-suite"),
        ("authority-admission", "admission-public-blob"),
        ("authority-admission", ""),
        ("authority-lifecycle", "production-verifier"),
        ("authority-lifecycle", "proof-signer"),
        ("authority-lifecycle", ""),
        ("authority-timing", "authority-suite"),
        ("authority-timing", "production-verifier"),
        ("authority-timing", ""),
        ("authority-seat-loss", "authority-suite"),
        ("authority-seat-loss", "production-verifier"),
        ("authority-seat-loss", ""),
        ("authority-multiple", "authority-suite"),
        ("authority-multiple", "production-verifier"),
        ("authority-multiple", ""),
        ("authority-seat-death", "authority-suite"),
        ("authority-seat-death", "production-verifier"),
        ("authority-seat-death", ""),
        ("authority-reverse", "authority-suite"),
        ("authority-reverse", "production-verifier"),
        ("authority-reverse", ""),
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
        '".privilege-build/native/privilege_outcomes_test|outcomes-test" '
        '".privilege-build/native/privilege_requester_submissions_test|requester-submissions-test" '
        '".privilege-build/native/privilege_requester_status_proof_test|requester-status-proof-test") ;; '
        'authority) pairs=("${authority_stage_pairs[@]}") ;; '
        'authority-one) pairs=("${authority_one_stage_pairs[@]}") ;; '
        'authority-callbacks) pairs=("${callback_stage_pairs[@]}") ;; '
        'authority-admission) pairs=("${admission_stage_pairs[@]}") ;; '
        'authority-lifecycle) pairs=("${lifecycle_stage_pairs[@]}") ;; '
        'authority-timing) pairs=("${timing_stage_pairs[@]}") ;; '
        'authority-seat-loss) pairs=("${seat_loss_stage_pairs[@]}") ;; '
        'authority-multiple) pairs=("${multiple_stage_pairs[@]}") ;; '
        'authority-seat-death) pairs=("${seat_death_stage_pairs[@]}") ;; '
        'authority-reverse) pairs=("${reverse_stage_pairs[@]}") ;; '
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


def test_interactive_scope_report_rejects_missing_or_duplicate_queued_por_expiry_marker(
    tmp_path: Path,
) -> None:
    """The queued POR borrowed-scope expiry refusal remains a mandatory, unique guest claim."""
    report = tmp_path / "interactive-scope.json"
    report.write_text(
        json.dumps({"version": 1, "passed": True, "checks": {}, "events": [], "evidence": {}})
    )
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(InteractiveScopeTransport(report)).run_suite("interactive-scope")

    report.write_text(
        """{
            "version": 1,
            "passed": true,
            "checks": {
                "queued_por_borrowed_scope_expired_owner_refused": true,
                "queued_por_borrowed_scope_expired_owner_refused": true
            },
            "events": [],
            "evidence": {}
        }"""
    )
    with pytest.raises(ValidationError, match="malformed"):
        PrivilegeVM(InteractiveScopeTransport(report)).run_suite("interactive-scope")


def test_scope_attacks_report_requires_exact_three_checks(tmp_path: Path) -> None:
    """The separate attack proof has exactly three checks and its own bound seed."""
    report = tmp_path / "scope-attacks.json"
    checks = {
        "ptrace_attempt_refused": True,
        "memory_write_attempt_refused": True,
        "stale_pidfd_cannot_impersonate_scope": True,
    }
    evidence = {
        "image_sha256": "0" * 64,
        "guest_source_sha256": "1" * 64,
        "qemu_sha256": "2" * 64,
        "qemu_package_sha256": "3" * 64,
        "polkit_package_sha256": "4" * 64,
        "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
        "polkit_package_signature_status": "verified",
        "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
        "scope_attacks_source_manifest_sha256": "5" * 64,
        "scope_attacks_seed_manifest_sha256": "6" * 64,
        "scope_attacks_seed_iso_sha256": "7" * 64,
    }
    contents = {
        "version": 1,
        "passed": True,
        "checks": checks,
        "events": [{"phase": "scope-attacks", "request_id": "scope-attacks-v1", "outcome": "passed"}],
        "evidence": evidence,
    }
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(AttacksTransport(report)).run_suite("scope-attacks").passed
    del checks["stale_pidfd_cannot_impersonate_scope"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(AttacksTransport(report)).run_suite("scope-attacks")


def test_scope_attacks_fd3_requires_full_native_run_but_relays_three(tmp_path: Path) -> None:
    """Old scope assertions must pass, while the attack report exposes only its three checks."""
    (tmp_path / ".nobackup").touch()
    guest = (REPO / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    old_checks = [
        "restart_record_refuses_until_closure",
        "child_and_grandchild_remain_remote",
        "closed_descriptors_remain_remote",
        "copied_descriptor_does_not_enroll_sibling",
        "uid_and_environment_forgery_refused",
        "unauthorized_cgroup_migration_refused",
        "missing_or_wrong_mode_refuses",
        "reparented_descendant_remains_remote",
        "explicit_closure_restores_local",
        "broker_unavailable_never_falls_back",
    ]
    attacks = [
        "ptrace_attempt_refused",
        "memory_write_attempt_refused",
        "stale_pidfd_cannot_impersonate_scope",
    ]
    marker_file = tmp_path / "scope-attacks-markers"
    lines = [f"OMARCHY_PRIVILEGE_LAB {name} passed\n" for name in [*old_checks, *attacks]]
    marker_file.write_text("".join(lines))
    command = 'source "$1"; lab_relay_native_assertions scope-attacks "$2"'
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert accepted.stdout.splitlines() == [
        "",
        "OMARCHY_PRIVILEGE_LAB native_console_sync",
        "OMARCHY_PRIVILEGE_LAB native_assertion_relay_begin",
        *(f"OMARCHY_PRIVILEGE_LAB native_assertion {name} passed" for name in attacks),
    ]
    for damaged in (lines[1:], [*lines, lines[0]]):
        marker_file.write_text("".join(damaged))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_scope_attacks_seed_binds_scope_binary_without_outcomes(tmp_path: Path) -> None:
    """A substituted scope binary is refused even with a fresh seed checksum list."""
    source_root = tmp_path / "source"
    seed_root = tmp_path / "seed"
    source_root.mkdir()
    seed_root.mkdir()
    (source_root / ".nobackup").touch()
    (seed_root / ".nobackup").touch()
    command = (
        'source "$1"; repo=$2; seed=$3; manifest=$4; '
        'for pair in "${scope_attacks_stage_pairs[@]}"; do '
        'original=${pair%%|*}; staged=${pair#*|}; '
        'mkdir -p "$repo/${original%/*}"; printf "%s" "$original" >"$repo/$original"; '
        'printf "%s" "$original" >"$seed/$staged"; '
        '(cd "$repo" && sha256sum "$original") >>"$manifest"; done; '
        'test "${#scope_attacks_stage_pairs[@]}" -eq 2; '
        'lab_record_seed scope-attacks "$seed" "$seed/seed.sha256"; '
        'lab_verify_staged scope-attacks "$manifest" "$seed"; '
        'printf substituted >"$seed/scope-suite"; '
        'lab_record_seed scope-attacks "$seed" "$seed/seed.sha256"; '
        'if lab_verify_staged scope-attacks "$manifest" "$seed"; then exit 43; fi'
    )
    result = subprocess.run(
        ["bash", "-euc", command, "bash", str(PROVENANCE),
         str(source_root), str(seed_root), str(tmp_path / "inputs.sha256")],
        capture_output=True, check=False, text=True,
    )
    assert result.returncode == 0, result.stderr


def run_frozen_guard_harness(
    tmp_path: Path, suite: str, *, mutate_during_boot: bool
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the runner's extracted boot guards with observable shell boundaries."""
    (tmp_path / ".nobackup").touch()
    runner = (REPO / "privilege/lab/run.sh").read_text(encoding="utf-8")
    start = runner.index("verify_proof_inputs() {")
    end = runner.index("\nguest_disk_dir=", start)
    guard_functions = runner[start:end]
    source_root = tmp_path / "source"
    seed_root = tmp_path / "seed"
    source_root.mkdir()
    seed_root.mkdir()
    input_manifest = tmp_path / "inputs.sha256"
    seed_iso = tmp_path / "seed.iso"
    trace = tmp_path / "trace"
    mutation = tmp_path / "staged-mutation"
    input_manifest.write_text("input\n", encoding="utf-8")
    seed_iso.write_text("seed\n", encoding="utf-8")
    (seed_root / f"{suite}-seed.sha256").write_text("seed manifest\n", encoding="utf-8")
    driver = "\n".join(
        (
            "set -u",
            guard_functions,
            'suite="$1"',
            'repo="$2"',
            'seed_dir="$3"',
            'input_manifest="$4"',
            'seed="$5"',
            'trace="$6"',
            'mutation_path="$7"',
            'mutate_during_boot="$8"',
            'guest_root_disk="$seed_dir/root.qcow2"',
            'guest_data_disk="$seed_dir/data.qcow2"',
            "accel=()",
            'input_hash=$(/usr/bin/sha256sum "$input_manifest" | awk \'{print $1}\')',
            'seed_iso_hash=$(/usr/bin/sha256sum "$seed" | awk \'{print $1}\')',
            "lab_verify_inputs() {",
            '    printf "inputs:%s\\n" "$1" >>"$trace"',
            '    test "$1" = "$suite" && test "$2" = "$repo" && test "$3" = "$input_manifest"',
            "}",
            "lab_verify_seed() {",
            '    printf "seed:%s\\n" "$1" >>"$trace"',
            '    test "$1" = "$suite" && test "$2" = "$seed_dir" && test "$3" = "$seed_dir/$suite-seed.sha256"',
            "}",
            "lab_verify_staged() {",
            '    printf "staged:%s\\n" "$1" >>"$trace"',
            '    test "$1" = "$suite" && test "$2" = "$input_manifest" && test "$3" = "$seed_dir" && test ! -e "$mutation_path"',
            "}",
            "sha256sum() {",
            '    printf "hash:%s\\n" "$1" >>"$trace"',
            '    command sha256sum "$@"',
            "}",
            "timeout() {",
            '    printf "boot\\n" >>"$trace"',
            '    if [[ $mutate_during_boot == 1 ]]; then printf changed >"$mutation_path"; fi',
            "}",
            'boot_proof "$seed_dir/serial.log"',
            'printf "proof-completed\\n"',
        )
    )
    result = subprocess.run(
        [
            "bash",
            "-euc",
            driver,
            "bash",
            suite,
            str(source_root),
            str(seed_root),
            str(input_manifest),
            str(seed_iso),
            str(trace),
            str(mutation),
            "1" if mutate_during_boot else "0",
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    trace_lines = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
    return result, trace_lines


@pytest.mark.parametrize("suite", ["interactive-scope", "recovery-scope"])
def test_interactive_and_recovery_frozen_proof_guards_run_before_and_after_boot(
    tmp_path: Path, suite: str
) -> None:
    """Both S2 suites must validate every frozen boundary on each side of boot."""
    result, trace = run_frozen_guard_harness(tmp_path, suite, mutate_during_boot=False)

    assert result.returncode == 0, result.stderr
    assert result.stdout == "proof-completed\n"
    expected_guard_trace = [
        f"inputs:{suite}",
        f"seed:{suite}",
        f"hash:{tmp_path / 'inputs.sha256'}",
        f"staged:{suite}",
        f"hash:{tmp_path / 'seed.iso'}",
    ]
    assert trace == [*expected_guard_trace, "boot", *expected_guard_trace]


@pytest.mark.parametrize("suite", ["interactive-scope", "recovery-scope"])
def test_interactive_and_recovery_frozen_proof_reject_staged_mutation_after_boot(
    tmp_path: Path, suite: str
) -> None:
    """A post-boot staged mutation must suppress proof completion and exit 70."""
    result, trace = run_frozen_guard_harness(tmp_path, suite, mutate_during_boot=True)

    assert result.returncode == 70
    assert result.stdout == ""
    assert result.stderr == f"{suite} frozen proof input changed during guest boot\n"
    assert trace == [
        f"inputs:{suite}",
        f"seed:{suite}",
        f"hash:{tmp_path / 'inputs.sha256'}",
        f"staged:{suite}",
        f"hash:{tmp_path / 'seed.iso'}",
        "boot",
        f"inputs:{suite}",
        f"seed:{suite}",
        f"hash:{tmp_path / 'inputs.sha256'}",
        f"staged:{suite}",
    ]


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
