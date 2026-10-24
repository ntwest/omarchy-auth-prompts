"""Fail-closed host checks for a future integrated privilege proof."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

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
            "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst",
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
            "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst",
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
            "".join(f"{_hash(output / name)}  {output / name}\n" for name in names)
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
    duplicate = f"{_hash(production / 'privilege-sign')}  {production / 'privilege-sign'}\n"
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


def test_crypto_relay_accepts_exact_eight_markers_including_utf8(tmp_path: Path) -> None:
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
            "broker_role_and_purpose_separated", "proof_provider_manifest_accepted",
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
