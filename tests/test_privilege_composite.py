"""Fail-closed host checks for a future integrated privilege proof."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock
from pathlib import Path

import privilege_lab as lab
import pytest
from privilege_lab import (
    AUTHORITY_REQUIRED_CHECKS,
    COMPOSITE_SUITE_CHECKS,
    COMPOSITE_SUITES,
    CompositeProof,
    ProofSuiteInputs,
    SuiteSnapshot,
    ValidationError,
    authority_coverage,
    validate_artifact_lock,
    validate_composite_proof,
    validate_suite_snapshot,
)


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _manifest(path: Path, root: Path, names: tuple[str, ...]) -> None:
    path.write_text("".join(f"{_hash(root / name)}  {name}\n" for name in names))


def _write_iso(seed: Path, iso: Path) -> None:
    paths = [f"{path.name}={path}" for path in seed.iterdir()]
    result = subprocess.run(
        ["xorriso", "-as", "mkisofs", "-quiet", "-graft-points", "-volid", "cidata",
         "-joliet", "-rock", "-output", str(iso), *paths],
        capture_output=True, check=False, text=True,
    )
    assert result.returncode == 0, result.stderr


def _proof_fixture(tmp_path: Path) -> tuple[Path, ProofSuiteInputs, Path, Path, Path]:
    if shutil.which("xorriso") is None:
        pytest.skip("xorriso is needed to exercise the real ISO boundary")
    repo = tmp_path / "repo"
    seed = tmp_path / "seed"
    reports = repo / ".privilege-build/reports"
    serial = repo / ".privilege-build/serial"
    for directory in (repo / "privilege/lab", repo / ".privilege-build/native", seed, reports, serial):
        directory.mkdir(parents=True, exist_ok=True)
    source_paths = (
        "privilege/lab/guest-run.sh",
        ".privilege-build/native/privilege_authority_suite",
        "privilege/lab/reviewed-artifacts.lock.json",
    )
    seed_paths = ("guest-run.sh", "authority-suite")
    pairs = tuple(zip(source_paths[:2], seed_paths, strict=True))
    spec = ProofSuiteInputs(
        suite="authority-reverse", source_paths=source_paths,
        seed_paths=seed_paths, stage_pairs=pairs,
    )
    for name, contents in zip(source_paths[:2], (b"guest-v1", b"native-v1"), strict=True):
        (repo / name).write_bytes(contents)
    (repo / source_paths[2]).write_text(json.dumps({
        "version": 1,
        "artifacts": {source_paths[1]: _hash(repo / source_paths[1])},
    }))
    for source, staged in pairs:
        (seed / staged).write_bytes((repo / source).read_bytes())
    (seed / "meta-data").write_text(
        "instance-id: omarchy-privilege-lab-$suite-v1\n"
        "local-hostname: omarchy-privilege-lab\n"
    )
    (seed / "user-data").write_text("#cloud-config\n{}\n")
    (seed / "omarchy-privilege-lab-authority-reverse").touch()
    source_manifest = reports / "authority-reverse-inputs.sha256"
    seed_manifest = reports / "authority-reverse-seed.sha256"
    _manifest(source_manifest, repo, source_paths)
    _manifest(seed_manifest, seed, seed_paths)
    (seed / "authority-reverse-source.sha256").write_bytes(source_manifest.read_bytes())
    (seed / "authority-reverse-seed.sha256").write_bytes(seed_manifest.read_bytes())
    iso = repo / ".privilege-build/seed/authority-reverse.iso"
    iso.parent.mkdir(parents=True)
    _write_iso(seed, iso)
    report = {
        "version": 1,
        "passed": True,
        "checks": {"simultaneous_reverse_routes_no_deadlock": True},
        "events": [{"phase": "authority-reverse", "request_id": "authority-reverse-v1", "outcome": "passed"}],
        "evidence": {
            "image_sha256": "0" * 64,
            "guest_source_sha256": _hash(repo / "privilege/lab/guest-run.sh"),
            "qemu_sha256": "1" * 64,
            "qemu_package_sha256": "2" * 64,
            "polkit_package_sha256": "3" * 64,
            "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
            "polkit_package_signature_status": "verified",
            "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
            "authority_reverse_source_manifest_sha256": _hash(source_manifest),
            "authority_reverse_seed_manifest_sha256": _hash(seed_manifest),
            "authority_reverse_seed_iso_sha256": _hash(iso),
            "authority_reverse_public_key_sha256": "4" * 64,
        },
    }
    report_path = reports / "authority-reverse.json"
    report_path.write_text(json.dumps(report))
    (serial / "authority-reverse.log").write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\r\n"
        f"[ 1.1] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB authority_reverse_source_manifest_sha256={_hash(source_manifest)}\r\n"
        f"[ 1.2] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB authority_reverse_seed_manifest_sha256={_hash(seed_manifest)}\r\n"
        "[ 1.3] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB authority_reverse_seed_installed_verified\r\n"
        "[ 1.4] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB native_assertion_relay_begin\r\n"
        "[ 1.5] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB native_assertion simultaneous_reverse_routes_no_deadlock passed\r\n"
        "[ 1.6] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB authority-reverse passed\r\n"
        "[ 1.7] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB authority_reverse_seed_installed_reverified\r\n"
    )
    return repo, spec, report_path, source_manifest, seed


def test_complete_snapshot_requires_report_manifest_iso_and_guest_attestation(tmp_path: Path) -> None:
    repo, spec, _, _, _ = _proof_fixture(tmp_path)
    result = validate_suite_snapshot(repo, spec)
    assert result.suite == "authority-reverse"
    assert result.checks == ("simultaneous_reverse_routes_no_deadlock",)


def test_composite_snapshot_rejects_missing_and_stale_report(tmp_path: Path) -> None:
    repo, spec, report_path, _, _ = _proof_fixture(tmp_path)
    saved = report_path.read_bytes()
    report_path.unlink()
    with pytest.raises(ValidationError, match="report is missing"):
        validate_suite_snapshot(repo, spec)
    report_path.write_bytes(saved)
    report = json.loads(saved)
    report["evidence"]["authority_reverse_source_manifest_sha256"] = "a" * 64
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="source manifest"):
        validate_suite_snapshot(repo, spec)


def test_composite_snapshot_rejects_current_source_drift(tmp_path: Path) -> None:
    """A report from earlier source bytes cannot certify the present checkout."""
    repo, spec, _, _, _ = _proof_fixture(tmp_path)
    (repo / "privilege/lab/guest-run.sh").write_bytes(b"guest-v2")
    with pytest.raises(ValidationError, match="current source differs"):
        validate_suite_snapshot(repo, spec)


def test_composite_helper_pins_match_the_reviewed_lock() -> None:
    repository = Path(__file__).resolve().parent.parent
    lock = json.loads((repository / "privilege/lab/reviewed-artifacts.lock.json").read_text())
    artifacts: dict[str, str] = lock["artifacts"]
    lab.validate_proof_helper_pins(artifacts)
    for path in (
        ".privilege-build/crypto/review24-production/privilege-verify",
        ".privilege-build/crypto/review24-production/privilege-broker-sign",
        ".privilege-build/crypto/review24-proof/privilege-sign",
    ):
        changed = {**artifacts, path: "0" * 64}
        with pytest.raises(ValidationError, match="proof helper differs"):
            lab.validate_proof_helper_pins(changed)


def test_reviewed_lock_rejects_self_consistent_ignored_binary_substitution(tmp_path: Path) -> None:
    """Regenerating all local proof files cannot rebase a reviewed binary digest."""
    repo, spec, report_path, source_manifest, seed = _proof_fixture(tmp_path)
    (repo / ".privilege-build/native/privilege_authority_suite").write_bytes(b"substituted-native")
    (seed / "authority-suite").write_bytes(b"substituted-native")
    _manifest(source_manifest, repo, spec.source_paths)
    seed_manifest = repo / ".privilege-build/reports/authority-reverse-seed.sha256"
    _manifest(seed_manifest, seed, spec.seed_paths)
    (seed / "authority-reverse-source.sha256").write_bytes(source_manifest.read_bytes())
    (seed / "authority-reverse-seed.sha256").write_bytes(seed_manifest.read_bytes())
    iso = repo / ".privilege-build/seed/authority-reverse.iso"
    iso.unlink()
    _write_iso(seed, iso)
    report = json.loads(report_path.read_text())
    report["evidence"]["authority_reverse_source_manifest_sha256"] = _hash(source_manifest)
    report["evidence"]["authority_reverse_seed_manifest_sha256"] = _hash(seed_manifest)
    report["evidence"]["authority_reverse_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    serial = repo / ".privilege-build/serial/authority-reverse.log"
    original = serial.read_text()
    serial.write_text(original.replace(
        original.split("authority_reverse_source_manifest_sha256=", 1)[1][:64],
        _hash(source_manifest),
    ).replace(
        original.split("authority_reverse_seed_manifest_sha256=", 1)[1][:64],
        _hash(seed_manifest),
    ))
    with pytest.raises(ValidationError, match="reviewed artifact"):
        validate_suite_snapshot(repo, spec)


def test_reviewed_lock_requires_complete_exact_artifact_set(tmp_path: Path) -> None:
    """The tracked lock cannot silently omit a binary or add unchecked files."""
    repo, spec, _, _, _ = _proof_fixture(tmp_path)
    assert len(validate_artifact_lock(repo, (spec,))) == 1
    path = repo / "privilege/lab/reviewed-artifacts.lock.json"
    document = json.loads(path.read_text())
    document["artifacts"][".privilege-build/native/unrelated"] = "0" * 64
    path.write_text(json.dumps(document))
    with pytest.raises(ValidationError, match="missing or extra"):
        validate_artifact_lock(repo, (spec,))
    document["artifacts"] = {}
    path.write_text(json.dumps(document))
    with pytest.raises(ValidationError, match=r"invalid entries|missing or extra"):
        validate_artifact_lock(repo, (spec,))


def test_composite_snapshot_rejects_self_consistent_seed_substitution(tmp_path: Path) -> None:
    repo, spec, report_path, _, seed = _proof_fixture(tmp_path)
    (seed / "authority-suite").write_bytes(b"substituted-native")
    seed_manifest = repo / ".privilege-build/reports/authority-reverse-seed.sha256"
    _manifest(seed_manifest, seed, spec.seed_paths)
    report = json.loads(report_path.read_text())
    report["evidence"]["authority_reverse_seed_manifest_sha256"] = _hash(seed_manifest)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="staged source"):
        validate_suite_snapshot(repo, spec)


def test_composite_snapshot_rejects_iso_substitution_with_updated_report_hash(tmp_path: Path) -> None:
    """An ISO with changed bytes cannot borrow the original seed manifest."""
    repo, spec, report_path, _, seed = _proof_fixture(tmp_path)
    (seed / "authority-suite").write_bytes(b"substituted-inside-iso")
    iso = repo / ".privilege-build/seed/authority-reverse.iso"
    iso.unlink()
    _write_iso(seed, iso)
    report = json.loads(report_path.read_text())
    report["evidence"]["authority_reverse_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="seed ISO differs"):
        validate_suite_snapshot(repo, spec)


def test_authority_snapshot_rejects_unlisted_executable_inside_iso(tmp_path: Path) -> None:
    repo, spec, report_path, _, seed = _proof_fixture(tmp_path)
    extra = seed / "unlisted-helper"
    extra.write_bytes(b"#!/bin/sh\nexit 0\n")
    extra.chmod(0o755)
    iso = repo / ".privilege-build/seed/authority-reverse.iso"
    iso.unlink()
    _write_iso(seed, iso)
    report = json.loads(report_path.read_text())
    report["evidence"]["authority_reverse_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="unmanifested ISO path"):
        validate_suite_snapshot(repo, spec)


def test_authority_snapshot_rejects_modified_cloud_init_inside_iso(tmp_path: Path) -> None:
    repo, spec, report_path, _, seed = _proof_fixture(tmp_path)
    (seed / "user-data").write_text("#cloud-config\nwrite_files: []\n")
    iso = repo / ".privilege-build/seed/authority-reverse.iso"
    iso.unlink()
    _write_iso(seed, iso)
    report = json.loads(report_path.read_text())
    report["evidence"]["authority_reverse_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="seed ISO metadata differs"):
        validate_suite_snapshot(repo, spec)


def test_composite_snapshot_rejects_child_serial_marker(tmp_path: Path) -> None:
    """A child journal line cannot supply the missing guest relay observation."""
    repo, spec, _, _, _ = _proof_fixture(tmp_path)
    serial = repo / ".privilege-build/serial/authority-reverse.log"
    serial.write_text(serial.read_text().replace(
        "omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB native_assertion simultaneous_reverse_routes_no_deadlock",
        "omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB native_assertion simultaneous_reverse_routes_no_deadlock",
    ))
    with pytest.raises(ValidationError, match="guest installed or native attestation"):
        validate_suite_snapshot(repo, spec)


def test_composite_snapshot_rejects_control_prefixed_serial_marker(tmp_path: Path) -> None:
    """A terminal sequence before an otherwise exact journal line cannot count."""
    repo, spec, _, _, _ = _proof_fixture(tmp_path)
    serial = repo / ".privilege-build/serial/authority-reverse.log"
    serial.write_text(serial.read_text().replace(
        "[ 1.5] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB native_assertion",
        "\x1b[!p[ 1.5] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB native_assertion",
    ))
    with pytest.raises(ValidationError, match="guest installed or native attestation"):
        validate_suite_snapshot(repo, spec)


def test_composite_snapshot_rejects_duplicate_check_key(tmp_path: Path) -> None:
    repo, spec, report_path, _, _ = _proof_fixture(tmp_path)
    content = report_path.read_text()
    content = content.replace(
        '"simultaneous_reverse_routes_no_deadlock": true',
        '"simultaneous_reverse_routes_no_deadlock": true, "simultaneous_reverse_routes_no_deadlock": true',
    )
    report_path.write_text(content)
    with pytest.raises(ValidationError, match="malformed"):
        validate_suite_snapshot(repo, spec)


def test_lifecycle_saved_serial_requires_three_phase_relay_starts(tmp_path: Path) -> None:
    """Replay the main-PID proof records from the saved suite-8 lifecycle VM."""
    source = "c441c08ed88d22a43a02117c06886faf2229c2fdf735006b8aa88419c7f262ad"
    seed = "1a762a59cee435095ba6d040befb9c59cde5bcbf2bf620690dc7effe7ab9a538"
    checks = (
        "agent_death_has_no_fallback",
        "native_denial_preserved",
        "implicit_authorization_requires_approval",
    )
    records = [
        "proof_seed begin",
        "authority_lifecycle_seed_installed_verified",
        f"authority_lifecycle_source_manifest_sha256={source}",
        f"authority_lifecycle_seed_manifest_sha256={seed}",
        "native_assertion_relay_begin",
        f"native_assertion {checks[0]} passed",
        "authority_lifecycle_death_phase_passed",
        "native_assertion_relay_begin",
        f"native_assertion {checks[1]} passed",
        "authority_lifecycle_deny_phase_passed",
        "native_assertion_relay_begin",
        f"native_assertion {checks[2]} passed",
        "authority_lifecycle_implicit_phase_passed",
        "authority-lifecycle passed",
        "authority_lifecycle_seed_installed_reverified",
    ]
    serial = tmp_path / "authority-lifecycle.log"
    verify = lab.verify_guest_records

    def write_records(entries: list[str]) -> None:
        serial.write_text("".join(
            f"[    {index}.230181] omarchy-privilege-lab-guest[368]: "
            f"OMARCHY_PRIVILEGE_LAB {record}\n"
            for index, record in enumerate(entries, start=6)
        ))

    write_records(records)
    verify(serial, "authority-lifecycle", checks, source, seed)
    for altered in (
        records[:6] + records[7:],
        records[:10] + records[11:],
        [*records[:12], "native_assertion_relay_begin", *records[12:]],
    ):
        write_records(altered)
        with pytest.raises(ValidationError, match="guest installed or native attestation"):
            verify(serial, "authority-lifecycle", checks, source, seed)


def test_policy_reboot_accepts_reused_guest_pid_with_two_complete_boots(tmp_path: Path) -> None:
    """A fresh guest boot may assign its main proof process the same numeric PID."""
    source = "a" * 64
    seed = "b" * 64
    records = [
        "proof_seed begin",
        f"policy_source_manifest_sha256={source}",
        f"policy_seed_manifest_sha256={seed}",
        "policy_seed_installed_verified",
        "proof_seed begin",
        f"policy_source_manifest_sha256={source}",
        f"policy_seed_manifest_sha256={seed}",
        "policy_seed_installed_verified",
        "active_instance_reload_verified passed",
        "policy passed",
    ]
    serial = tmp_path / "policy.log"
    serial.write_text("".join(
        f"[{index}.0] omarchy-privilege-lab-guest[370]: OMARCHY_PRIVILEGE_LAB {record}\n"
        for index, record in enumerate(records, start=1)
    ))

    lab.verify_guest_records(serial, "policy", (), source, seed)
    for altered in (
        [*records[:4], "policy passed", *records[4:]],
        [*records, "policy passed"],
    ):
        serial.write_text("".join(
            f"[{index}.0] omarchy-privilege-lab-guest[370]: OMARCHY_PRIVILEGE_LAB {record}\n"
            for index, record in enumerate(altered, start=1)
        ))
        with pytest.raises(ValidationError, match="guest boot attestation"):
            lab.verify_guest_records(serial, "policy", (), source, seed)
    serial.write_text("".join(
        f"[{index}.0] omarchy-privilege-lab-guest[370]: OMARCHY_PRIVILEGE_LAB {record}\n"
        for index, record in enumerate(records) if record != "active_instance_reload_verified passed"
    ))
    with pytest.raises(ValidationError, match="guest installed or native attestation"):
        lab.verify_guest_records(serial, "policy", (), source, seed)


def test_timing_saved_serial_requires_clean_begin_after_console_sync(tmp_path: Path) -> None:
    """A terminal prefix may attach to non-proof sync, never to relay begin."""
    source = "0264fa9f28e4f1a6c3c9991273425e5a34a2b3e9e31339b103a32547ea35740b"
    seed = "1a762a59cee435095ba6d040befb9c59cde5bcbf2bf620690dc7effe7ab9a538"
    checks = ("cancel_before_commit_is_not_started", "expiry_before_commit_refuses")
    prefix = "[   13.521802] omarchy-privilege-lab-guest[367]: OMARCHY_PRIVILEGE_LAB "
    controls = "\x1b[!p\x1b]104\x1b\\\x1b[0m\x1b[?7h\x1b[1G\x1b[0J"
    records = [
        "proof_seed begin",
        "authority_timing_seed_installed_verified",
        f"authority_timing_source_manifest_sha256={source}",
        f"authority_timing_seed_manifest_sha256={seed}",
        "native_console_sync",
        "native_assertion_relay_begin",
        *(f"native_assertion {check} passed" for check in checks),
        "authority-timing passed",
        "authority_timing_seed_installed_reverified",
    ]
    serial = tmp_path / "authority-timing.log"
    lines = [f"{prefix}{record}\n" for record in records]
    lines[4] = controls + lines[4]
    serial.write_text("".join(lines))
    lab.verify_guest_records(serial, "authority-timing", checks, source, seed)
    lines[4] = f"{prefix}native_console_sync\n"
    lines[5] = controls + lines[5]
    serial.write_text("".join(lines))
    with pytest.raises(ValidationError, match="guest installed or native attestation"):
        lab.verify_guest_records(serial, "authority-timing", checks, source, seed)


def test_composite_requires_every_named_suite_report(tmp_path: Path) -> None:
    """A partial historical set cannot turn into a green aggregate."""
    with pytest.raises(ValidationError, match="required guest report is missing: policy"):
        validate_composite_proof(tmp_path, "a" * 40)


def test_composite_report_explicitly_maps_pid_reuse_and_limits() -> None:
    """The aggregate maps the stronger pidfd observation without claiming transport proof."""
    snapshots = tuple(
        SuiteSnapshot(suite, tuple(sorted(COMPOSITE_SUITE_CHECKS[suite])), "0" * 64, "1" * 64, "2" * 64, "3" * 64)
        for suite in COMPOSITE_SUITES
    )
    coverage = authority_coverage(snapshots)
    assert set(coverage) == set(AUTHORITY_REQUIRED_CHECKS)
    pid_reuse = coverage["pid_reuse_refused"]
    assert pid_reuse.suite == "scope-attacks"
    assert pid_reuse.observed_check == "stale_pidfd_cannot_impersonate_scope"
    assert "numeric PID reuse" in pid_reuse.interpretation
    committed = coverage["committed_result_never_becomes_not_started"]
    assert committed.suite == "authority-one"
    assert committed.observed_check == "committed_result_never_becomes_not_started"
    common = {
        "image_sha256": "4" * 64,
        "guest_source_sha256": "5" * 64,
        "qemu_sha256": "6" * 64,
        "qemu_package_sha256": "7" * 64,
        "polkit_package_sha256": "8" * 64,
        "polkit_package_signer": "A" * 40,
    }
    output = json.loads(CompositeProof("a" * 40, snapshots, coverage, common).to_json())
    assert output["version"] == 1
    assert output["kind"] == "composite-small-suites"
    assert output["source_revision"] == "a" * 40
    assert len(output["suites"]) == 13
    assert any("cross-host transport is untested" in limit for limit in output["limits"])
    assert any("not an integrated full-authority guest run" in limit for limit in output["limits"])
    with pytest.raises(ValidationError, match="incomplete"):
        CompositeProof("a" * 40, snapshots[1:], coverage, common).to_json()


def test_composite_coverage_rejects_an_unexpected_second_commitment_source() -> None:
    """The generic scope outcome record cannot hide a second authority commitment claim."""
    snapshots = tuple(
        SuiteSnapshot(
            suite,
            tuple(sorted(
                (*COMPOSITE_SUITE_CHECKS[suite], "committed_result_never_becomes_not_started")
                if suite == "authority-callbacks" else COMPOSITE_SUITE_CHECKS[suite]
            )),
            "0" * 64,
            "1" * 64,
            "2" * 64,
            "3" * 64,
        )
        for suite in COMPOSITE_SUITES
    )
    with pytest.raises(ValidationError, match="unexpected evidence suite"):
        authority_coverage(snapshots)


def _crypto_fixture(tmp_path: Path) -> tuple[Path, ProofSuiteInputs, Path, Path]:
    repo, _, _, _, _ = _proof_fixture(tmp_path)
    seed = tmp_path / "crypto-seed"
    seed.mkdir()
    (seed / "guest-run.sh").write_bytes((repo / "privilege/lab/guest-run.sh").read_bytes())
    (seed / "meta-data").write_text(
        "instance-id: omarchy-privilege-lab-$suite-v1\n"
        "local-hostname: omarchy-privilege-lab\n"
    )
    (seed / "user-data").write_text("#cloud-config\n{}\n")
    (seed / "omarchy-privilege-lab-crypto").touch()
    reports = repo / ".privilege-build/reports"
    crypto_source = repo / "privilege/crypto/crypto_suite.sh"
    crypto_source.parent.mkdir(parents=True)
    crypto_source.write_bytes(b"crypto-suite-v1")
    source_paths = (
        "privilege/lab/guest-run.sh", "privilege/crypto/crypto_suite.sh",
        "privilege/lab/reviewed-artifacts.lock.json",
    )
    seed_paths = ("guest-run.sh", "repository/privilege/crypto/crypto_suite.sh")
    pairs = tuple(zip(source_paths[:2], seed_paths, strict=True))
    staged = seed / seed_paths[1]
    staged.parent.mkdir(parents=True)
    staged.write_bytes(crypto_source.read_bytes())
    spec = ProofSuiteInputs("crypto", source_paths, seed_paths, pairs)
    source_manifest = reports / "crypto-inputs.sha256"
    seed_manifest = reports / "crypto-seed.sha256"
    _manifest(source_manifest, repo, source_paths)
    _manifest(seed_manifest, seed, seed_paths)
    (seed / "crypto-source.sha256").write_bytes(source_manifest.read_bytes())
    (seed / "crypto-seed.sha256").write_bytes(seed_manifest.read_bytes())
    iso = repo / ".privilege-build/seed/crypto.iso"
    _write_iso(seed, iso)
    report_path = reports / "crypto.json"
    checks = COMPOSITE_SUITE_CHECKS["crypto"]
    report = {
        "version": 1,
        "passed": True,
        "checks": dict.fromkeys(checks, True),
        "events": [{"phase": "crypto", "request_id": "crypto-v1", "outcome": "passed"}],
        "evidence": {
            "image_sha256": "0" * 64,
            "guest_source_sha256": _hash(repo / "privilege/lab/guest-run.sh"),
            "qemu_sha256": "1" * 64,
            "qemu_package_sha256": "2" * 64,
            "polkit_package_sha256": "3" * 64,
            "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
            "polkit_package_signature_status": "verified",
            "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
            "crypto_source_manifest_sha256": _hash(source_manifest),
            "crypto_seed_manifest_sha256": _hash(seed_manifest),
            "crypto_seed_iso_sha256": _hash(iso),
        },
    }
    report_path.write_text(json.dumps(report))
    pid = "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB "
    lines = [
        "proof_seed begin",
        f"crypto_source_manifest_sha256={_hash(source_manifest)}",
        f"crypto_seed_manifest_sha256={_hash(seed_manifest)}",
        "crypto_seed_installed_verified",
        "crypto_assertion_relay_begin",
        *(f"crypto_assertion {name} passed" for name in sorted(checks)),
        "crypto passed",
        "crypto_seed_installed_reverified",
    ]
    (repo / ".privilege-build/serial/crypto.log").write_text("".join(pid + item + "\r\n" for item in lines))
    return repo, spec, report_path, seed


def test_crypto_snapshot_requires_every_provenance_boundary(tmp_path: Path) -> None:
    repo, spec, _, _ = _crypto_fixture(tmp_path)
    snapshot = validate_suite_snapshot(repo, spec)
    assert snapshot.suite == "crypto"
    assert set(snapshot.checks) == set(COMPOSITE_SUITE_CHECKS["crypto"])


def test_crypto_snapshot_refuses_substituted_source_seed_and_iso(tmp_path: Path) -> None:
    repo, spec, report_path, seed = _crypto_fixture(tmp_path)
    source = repo / "privilege/crypto/crypto_suite.sh"
    source.write_bytes(b"changed-source")
    with pytest.raises(ValidationError, match="current source differs"):
        validate_suite_snapshot(repo, spec)
    source.write_bytes(b"crypto-suite-v1")
    staged = seed / "repository/privilege/crypto/crypto_suite.sh"
    staged.write_bytes(b"changed-seed")
    seed_manifest = repo / ".privilege-build/reports/crypto-seed.sha256"
    _manifest(seed_manifest, seed, spec.seed_paths)
    report = json.loads(report_path.read_text())
    report["evidence"]["crypto_seed_manifest_sha256"] = _hash(seed_manifest)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="staged source"):
        validate_suite_snapshot(repo, spec)
    staged.write_bytes(b"crypto-suite-v1")
    _manifest(seed_manifest, seed, spec.seed_paths)
    report["evidence"]["crypto_seed_manifest_sha256"] = _hash(seed_manifest)
    iso = repo / ".privilege-build/seed/crypto.iso"
    iso.unlink()
    staged.write_bytes(b"changed-inside-iso")
    _write_iso(seed, iso)
    report["evidence"]["crypto_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="seed ISO differs"):
        validate_suite_snapshot(repo, spec)


def test_crypto_snapshot_rejects_missing_source_manifest(tmp_path: Path) -> None:
    repo, spec, _, _ = _crypto_fixture(tmp_path)
    (repo / ".privilege-build/reports/crypto-inputs.sha256").unlink()
    with pytest.raises(ValidationError, match="source manifest"):
        validate_suite_snapshot(repo, spec)


def test_crypto_snapshot_rejects_unlisted_sitecustomize_inside_iso(tmp_path: Path) -> None:
    repo, spec, report_path, seed = _crypto_fixture(tmp_path)
    (seed / "repository/lib").mkdir(parents=True)
    (seed / "repository/lib/sitecustomize.py").write_text("raise RuntimeError('forged')\n")
    iso = repo / ".privilege-build/seed/crypto.iso"
    iso.unlink()
    _write_iso(seed, iso)
    report = json.loads(report_path.read_text())
    report["evidence"]["crypto_seed_iso_sha256"] = _hash(iso)
    report_path.write_text(json.dumps(report))
    with pytest.raises(ValidationError, match="unmanifested ISO path"):
        validate_suite_snapshot(repo, spec)


def test_crypto_installed_binary_recheck_refuses_substitution(tmp_path: Path) -> None:
    """A guest-built helper changed after its manifest was written cannot pass."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    root = tmp_path / "installed"
    for mode in ("proof", "production"):
        output = root / ".privilege-build/crypto" / f"guest-{mode}"
        output.mkdir(parents=True)
        names = ("privilege-sign", "privilege-verify", "privilege-broker-sign", "manifest.json")
        for name in names:
            (output / name).write_bytes(f"{mode}-{name}".encode())
        (output / "artifacts.sha256").write_text(
            "".join(f"{_hash(output / name)}  {name}\n" for name in names)
        )
    command = 'source "$1"; crypto_verify_built_artifacts "$2"'
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(root)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    (root / ".privilege-build/crypto/guest-production/privilege-verify").write_bytes(b"substituted")
    rejected = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(root)],
        capture_output=True, check=False, text=True,
    )
    assert rejected.returncode != 0
    production = root / ".privilege-build/crypto/guest-production"
    (production / "privilege-verify").write_bytes(b"production-privilege-verify")
    duplicate = f"{_hash(production / 'privilege-sign')}  privilege-sign\n"
    (production / "artifacts.sha256").write_text(duplicate * 4)
    rejected_duplicate = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(root)],
        capture_output=True, check=False, text=True,
    )
    assert rejected_duplicate.returncode != 0


def test_crypto_guest_rejects_unlisted_seed_and_installed_python(tmp_path: Path) -> None:
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    seed = tmp_path / "seed"
    (seed / "repository/lib").mkdir(parents=True)
    (seed / "guest-run.sh").write_bytes(b"guest-v1")
    (seed / "repository/lib/privilege_protocol.py").write_bytes(b"protocol-v1")
    (seed / "meta-data").write_text("instance-id: crypto-fixture\n")
    (seed / "user-data").write_text("#cloud-config\n{}\n")
    (seed / "omarchy-privilege-lab-crypto").touch()
    (seed / "crypto-source.sha256").write_text("source-manifest-v1\n")
    _manifest(seed / "crypto-seed.sha256", seed,
              ("guest-run.sh", "repository/lib/privilege_protocol.py"))
    seed_command = ["bash", "-c", 'source "$1"; crypto_verify_seed_inventory "$2"',
                    "bash", str(functions), str(seed)]
    accepted_seed = subprocess.run(seed_command, capture_output=True, check=False, text=True)
    assert accepted_seed.returncode == 0, accepted_seed.stderr
    (seed / "repository/lib/sitecustomize.py").write_bytes(b"raise RuntimeError('forged')\n")
    rejected_seed = subprocess.run(seed_command, capture_output=True, check=False, text=True)
    assert rejected_seed.returncode != 0
    (seed / "repository/lib/sitecustomize.py").unlink()
    (seed / "repository/lib/sitecustomize.py").symlink_to("privilege_protocol.py")
    rejected_seed_link = subprocess.run(seed_command, capture_output=True, check=False, text=True)
    assert rejected_seed_link.returncode != 0

    installed = tmp_path / "installed"
    (installed / "lib").mkdir(parents=True)
    (installed / "lib/privilege_protocol.py").write_bytes(b"protocol-v1")
    inventory_command = [
        "bash", "-c", 'source "$1"; crypto_verify_installed_inventory "$2" "$3" before',
        "bash", str(functions), str(installed), str(seed / "crypto-seed.sha256"),
    ]
    accepted_installed = subprocess.run(
        inventory_command, capture_output=True, check=False, text=True,
    )
    assert accepted_installed.returncode == 0, accepted_installed.stderr
    (installed / "lib/sitecustomize.py").write_bytes(b"raise RuntimeError('forged')\n")
    rejected_installed = subprocess.run(
        inventory_command, capture_output=True, check=False, text=True,
    )
    assert rejected_installed.returncode != 0
    after_command = [*inventory_command]
    after_command[2] = 'source "$1"; crypto_verify_installed_inventory "$2" "$3" after'
    rejected_after = subprocess.run(
        after_command, capture_output=True, check=False, text=True,
    )
    assert rejected_after.returncode != 0
    (installed / "lib/sitecustomize.py").unlink()
    (installed / "lib/sitecustomize.py").symlink_to("privilege_protocol.py")
    rejected_installed_link = subprocess.run(
        after_command, capture_output=True, check=False, text=True,
    )
    assert rejected_installed_link.returncode != 0
    (installed / "lib/sitecustomize.py").unlink()
    generated = installed / ".privilege-build/crypto/guest-proof"
    generated.mkdir(parents=True)
    (generated / "privilege-verify").write_bytes(b"generated")
    (installed / "production-frame").write_bytes(b"frame")
    accepted_after = subprocess.run(after_command, capture_output=True, check=False, text=True)
    assert accepted_after.returncode == 0, accepted_after.stderr


def test_crypto_stage_mapping_binds_every_current_source_copy(tmp_path: Path) -> None:
    """The full pinned OpenSSH and Task 4 source copies must match the frozen manifest."""
    repository = Path(__file__).resolve().parent.parent
    source_root = repository / ".seat-agent-build/upstream/openssh-10.6p1"
    if not source_root.is_dir():
        pytest.skip("authenticated OpenSSH crypto source is not staged")
    (tmp_path / ".nobackup").touch()
    script = (
        'source "$1"; lab_init_crypto_paths; '
        'lab_record_inputs crypto "$2" "$3/source.sha256"; '
        'for pair in "${crypto_stage_pairs[@]}"; do '
        'original=${pair%%|*}; staged=${pair#*|}; '
        'mkdir -p -- "$3/seed/${staged%/*}"; '
        'cp -- "$2/$original" "$3/seed/$staged"; '
        'done; '
        'lab_verify_staged crypto "$3/source.sha256" "$3/seed"; '
        'lab_record_seed crypto "$3/seed" "$3/seed.sha256"; '
        'lab_verify_seed crypto "$3/seed" "$3/seed.sha256"; '
        'printf "%s\n" "${#crypto_stage_pairs[@]}"'
    )
    command = [
        "bash", "-c", script, "bash", str(repository / "privilege/lab/provenance.sh"),
        str(repository), str(tmp_path),
    ]
    accepted = subprocess.run(command, capture_output=True, check=False, text=True, timeout=30)
    assert accepted.returncode == 0, accepted.stderr
    assert int(accepted.stdout.strip()) > 800
    staged = tmp_path / "seed/repository/privilege/crypto/crypto_suite.sh"
    staged.write_bytes(b"substituted")
    rejected = subprocess.run(
        ["bash", "-c", 'source "$1"; lab_init_crypto_paths; '
         'lab_verify_staged crypto "$3/source.sha256" "$3/seed"',
         "bash", str(repository / "privilege/lab/provenance.sh"), str(repository), str(tmp_path)],
        capture_output=True, check=False, text=True, timeout=30,
    )
    assert rejected.returncode != 0


def test_crypto_relay_accepts_exact_eleven_markers_including_sic_and_src(tmp_path: Path) -> None:
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    output = tmp_path / "crypto-output"
    checks = sorted(COMPOSITE_SUITE_CHECKS["crypto"])
    lines = [f"OMARCHY_PRIVILEGE_LAB {check} passed" for check in checks]
    output.write_text("\n".join(lines) + "\n")
    command = ["bash", "-c", 'source "$1"; crypto_relay_assertions "$2"',
               "bash", str(functions), str(output)]
    accepted = subprocess.run(command, capture_output=True, check=False, text=True)
    assert accepted.returncode == 0, accepted.stderr
    assert accepted.stdout.startswith(
        "\nOMARCHY_PRIVILEGE_LAB crypto_console_sync\n"
        "OMARCHY_PRIVILEGE_LAB crypto_assertion_relay_begin\n"
    )
    assert accepted.stdout.splitlines()[2:] == [
        "OMARCHY_PRIVILEGE_LAB crypto_assertion_relay_begin",
        *(f"OMARCHY_PRIVILEGE_LAB crypto_assertion {check} passed" for check in [
            "only_up_and_uv_together_accepted", "invalid_shortened_utf8_before_pin",
            "enrolled_sk_application_verified", "modified_bound_invocation_refused",
            "broker_role_and_purpose_separated", "seat_inbox_controller_software_key_vectors",
            "seat_output_role_software_key_vectors",
            "proof_provider_manifest_accepted", "production_builtin_provider_is_internal",
            "production_manifest_rejects_proof_provider", "verifier_never_opens_authenticator",
        ]),
    ]
    output.write_text("\n".join([*lines, lines[0]]) + "\n")
    duplicate = subprocess.run(command, capture_output=True, check=False, text=True)
    assert duplicate.returncode != 0
    output.write_text("\n".join([*lines, "OMARCHY_PRIVILEGE_LAB forged passed"]) + "\n")
    extra = subprocess.run(command, capture_output=True, check=False, text=True)
    assert extra.returncode != 0


def test_crypto_snapshot_rejects_login_prefix_then_accepts_clean_relay(tmp_path: Path) -> None:
    repo, spec, _, _ = _crypto_fixture(tmp_path)
    serial = repo / ".privilege-build/serial/crypto.log"
    clean = serial.read_text()
    serial.write_text(clean.replace(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB crypto_assertion_relay_begin",
        "omarchy-privilege-lab login: [ 1.0] omarchy-privilege-lab-guest[200]: "
        "OMARCHY_PRIVILEGE_LAB crypto_assertion_relay_begin",
    ))
    with pytest.raises(ValidationError, match="guest installed or native attestation"):
        validate_suite_snapshot(repo, spec)
    clean_begin = (
        "[ 1.0] omarchy-privilege-lab-guest[200]: "
        "OMARCHY_PRIVILEGE_LAB crypto_assertion_relay_begin"
    )
    serial.write_text(clean.replace(
        clean_begin,
        "omarchy-privilege-lab login: [ 1.0] omarchy-privilege-lab-guest[200]: "
        "OMARCHY_PRIVILEGE_LAB crypto_console_sync\r\n" + clean_begin,
    ))
    assert validate_suite_snapshot(repo, spec).suite == "crypto"


def _proof_run_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    repository = tmp_path / "proof-repo"
    reports = repository / ".privilege-build/reports"
    reports.mkdir(parents=True)
    (reports / ".nobackup").touch()
    source = repository / "proof-source"
    source.write_bytes(b"reviewed-source")
    inputs = tuple(ProofSuiteInputs(suite, ("proof-source",), (), ()) for suite in COMPOSITE_SUITES)
    frozen = lab.FrozenProofRun(
        "a" * 40, inputs, {"proof-source": _hash(source)}, {"reviewed": "0" * 64},
    )
    snapshots = tuple(
        SuiteSnapshot(
            suite, tuple(sorted(COMPOSITE_SUITE_CHECKS[suite])),
            "0" * 64, "1" * 64, "2" * 64, "3" * 64,
        )
        for suite in COMPOSITE_SUITES
    )
    composite = CompositeProof(
        "a" * 40, snapshots, authority_coverage(snapshots),
        dict.fromkeys((
            "image_sha256", "guest_source_sha256", "qemu_sha256",
            "qemu_package_sha256", "polkit_package_sha256", "polkit_package_signer",
        ), "0" * 64),
    )

    def verify_suite(repo: Path, suite_inputs: ProofSuiteInputs) -> SuiteSnapshot:
        report = json.loads((repo / ".privilege-build/reports" / f"{suite_inputs.suite}.json").read_text())
        if report != {"passed": True, "seed": "reviewed"}:
            raise ValidationError("substituted suite report")
        return snapshots[COMPOSITE_SUITES.index(suite_inputs.suite)]

    def finish(repo: Path, revision: str) -> CompositeProof:
        if revision != frozen.revision:
            raise ValidationError("skipped suite")
        for suite in COMPOSITE_SUITES:
            report = repo / ".privilege-build/reports" / f"{suite}.json"
            iso = repo / ".privilege-build/seed" / f"{suite}.iso"
            if not report.is_file() or not iso.is_file():
                raise ValidationError("skipped suite")
            if json.loads(report.read_text()) != {"passed": True, "seed": "reviewed"}:
                raise ValidationError("substituted suite report")
            if iso.read_bytes() != b"reviewed-iso":
                raise ValidationError("substituted suite ISO")
        return composite

    def capture(_repo: Path) -> lab.FrozenProofRun:
        return frozen

    def frozen_revision(_repo: Path, revision: str) -> str:
        return revision

    def head_revision(_repo: Path) -> str:
        return frozen.revision

    def provenance(_repo: Path, suite: str) -> ProofSuiteInputs:
        return inputs[COMPOSITE_SUITES.index(suite)]

    def artifact_lock(_repo: Path, _inputs: tuple[ProofSuiteInputs, ...]) -> dict[str, str]:
        return frozen.locked_artifacts

    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    monkeypatch.setattr(lab, "_capture_frozen_proof", capture)
    monkeypatch.setattr(lab, "_frozen_revision", frozen_revision)
    monkeypatch.setattr(lab, "_head_revision", head_revision)
    monkeypatch.setattr(lab, "_current_provenance_inputs", provenance)
    monkeypatch.setattr(lab, "validate_artifact_lock", artifact_lock)
    monkeypatch.setattr(lab, "validate_suite_snapshot", verify_suite)
    monkeypatch.setattr(lab, "validate_composite_proof", finish)
    return repository, source


class _ProofTransport:
    def __init__(self, repository: Path, source: Path, *, behavior: str = "pass", at: str = "") -> None:
        self.repository: Path = repository
        self.source: Path = source
        self.behavior: str = behavior
        self.at: str = at
        self.calls: list[str] = []

    def run_suite(self, name: str) -> Path:
        self.calls.append(name)
        report = self.repository / ".privilege-build/reports" / f"{name}.json"
        if name == self.at and self.behavior == "failed":
            raise lab.LabExecutionError("guest suite failed")
        if name == self.at and self.behavior == "omitted":
            return report
        payload = {"passed": name != self.at or self.behavior != "failed-report", "seed": "reviewed"}
        if name == self.at and self.behavior == "substituted":
            payload["seed"] = "substituted"
        report.write_text(json.dumps(payload))
        iso = self.repository / ".privilege-build/seed" / f"{name}.iso"
        iso.parent.mkdir(parents=True, exist_ok=True)
        iso.write_bytes(b"reviewed-iso")
        if name == self.at and self.behavior == "drift":
            self.source.write_bytes(b"changed-during-proof")
        return report


def test_proof_runner_emits_aggregate_only_after_all_suites(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    transport = _ProofTransport(repository, source)
    aggregate = lab.run_sequential_proof(repository, transport)
    assert transport.calls == list(COMPOSITE_SUITES)
    assert aggregate == repository / ".privilege-build/reports/proof.json"
    assert json.loads(aggregate.read_text())["kind"] == "composite-small-suites"


@pytest.mark.parametrize(
    ("behavior", "at", "message"),
    [
        ("omitted", "scope", "missing fresh suite report"),
        ("failed", "crypto", "guest suite failed"),
        ("failed-report", "authority-one", "substituted suite report"),
        ("substituted", "authority-one", "substituted suite report"),
        ("drift", "policy", "source changed during proof"),
    ],
)
def test_proof_runner_stops_on_partial_or_changed_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str, at: str, message: str,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    aggregate = repository / ".privilege-build/reports/proof.json"
    aggregate.write_text("stale aggregate")
    transport = _ProofTransport(repository, source, behavior=behavior, at=at)
    with pytest.raises((lab.LabExecutionError, ValidationError), match=message):
        lab.run_sequential_proof(repository, transport)
    assert not aggregate.exists()
    assert transport.calls == list(COMPOSITE_SUITES[: COMPOSITE_SUITES.index(at) + 1])


def test_proof_runner_refuses_stale_report_left_by_skipped_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    stale = repository / ".privilege-build/reports/policy.json"
    stale.write_text('{"passed":true,"seed":"reviewed"}')
    transport = _ProofTransport(repository, source, behavior="omitted", at="policy")
    with pytest.raises(lab.LabExecutionError, match="missing fresh suite report"):
        lab.run_sequential_proof(repository, transport)
    assert transport.calls == ["policy"]
    assert not stale.exists()
    assert not (repository / ".privilege-build/reports/proof.json").exists()


def test_proof_runner_checks_reviewed_lock_before_first_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    transport = _ProofTransport(repository, source)

    def refuse_lock(_repo: Path) -> lab.FrozenProofRun:
        raise ValidationError("reviewed artifact lock differs")

    monkeypatch.setattr(lab, "_capture_frozen_proof", refuse_lock)
    with pytest.raises(ValidationError, match="reviewed artifact lock"):
        lab.run_sequential_proof(repository, transport)
    assert transport.calls == []
    assert not (repository / ".privilege-build/reports/proof.json").exists()


@pytest.mark.parametrize("target", ["report", "iso", "proof"])
def test_proof_runner_revalidates_outputs_after_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    transport = _ProofTransport(repository, source)

    def substitute_after_publish(repo: Path, composite: CompositeProof) -> Path:
        output = repo / ".privilege-build/reports/proof.json"
        output.write_text(composite.to_json())
        if target == "report":
            (repo / ".privilege-build/reports/policy.json").write_text('{"passed":true,"seed":"forged"}')
        elif target == "iso":
            (repo / ".privilege-build/seed/policy.iso").write_bytes(b"forged-iso")
        else:
            output.write_text('{"passed":true}')
        return output

    monkeypatch.setattr(lab, "_publish_composite", substitute_after_publish)
    with pytest.raises(ValidationError, match=r"substituted|published proof"):
        lab.run_sequential_proof(repository, transport)
    assert transport.calls == list(COMPOSITE_SUITES)
    assert not (repository / ".privilege-build/reports/proof.json").exists()


def test_proof_runner_rejects_aggregate_changed_during_final_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    finish = lab.validate_composite_proof
    calls = 0

    def substitute_during_validation(repo: Path, revision: str) -> CompositeProof:
        nonlocal calls
        calls += 1
        composite = finish(repo, revision)
        if calls == 2:
            (repo / ".privilege-build/reports/proof.json").write_text('{"passed":true}')
        return composite

    monkeypatch.setattr(lab, "validate_composite_proof", substitute_during_validation)
    with pytest.raises(ValidationError, match="published proof changed during validation"):
        lab.run_sequential_proof(repository, _ProofTransport(repository, source))
    assert calls == 2
    assert not (repository / ".privilege-build/reports/proof.json").exists()


@pytest.mark.parametrize("target", ["report", "iso", "proof"])
def test_published_proof_reader_rejects_changed_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    output = lab.run_sequential_proof(repository, _ProofTransport(repository, source))
    assert lab.validate_published_proof(repository).source_revision == "a" * 40
    if target == "report":
        (repository / ".privilege-build/reports/policy.json").write_text(
            '{"passed":true,"seed":"forged"}',
        )
    elif target == "iso":
        (repository / ".privilege-build/seed/policy.iso").write_bytes(b"forged-iso")
    else:
        output.write_text('{"passed":true}')
    with pytest.raises(ValidationError, match=r"substituted|published proof"):
        lab.validate_published_proof(repository)


def test_proof_output_lock_blocks_reader_and_second_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, source = _proof_run_fixture(tmp_path, monkeypatch)
    transport = _ProofTransport(repository, source)
    lab.run_sequential_proof(repository, transport)
    lock = repository / ".privilege-build/reports/proof-run.lock"
    with lock.open("r+b") as held:
        flock(held.fileno(), LOCK_EX | LOCK_NB)
        try:
            with pytest.raises(lab.LabExecutionError, match="proof output lock is busy"):
                lab.validate_published_proof(repository)
            second = _ProofTransport(repository, source)
            with pytest.raises(lab.LabExecutionError, match="proof output lock is busy"):
                lab.run_sequential_proof(repository, second)
            assert second.calls == []
        finally:
            flock(held.fileno(), LOCK_UN)


def test_proof_shell_entry_requires_explicit_opt_in() -> None:
    repository = Path(__file__).resolve().parent.parent
    environment = dict(os.environ)
    environment.pop("OMARCHY_PRIVILEGE_LAB", None)
    environment["SUITE"] = "proof"
    result = subprocess.run(
        ["bash", str(repository / "privilege/lab/run.sh")],
        cwd=repository, env=environment, capture_output=True, check=False, text=True,
    )
    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
