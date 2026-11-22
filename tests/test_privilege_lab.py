"""Unit and opt-in native-proof coverage for the disposable privilege lab."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_lab import (
    COMPOSITE_SUITE_CHECKS,
    ImageLock,
    LabReport,
    PrivilegeVM,
    ValidationError,
    verify_guest_records,
    verify_image,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Never


REPO = Path(__file__).resolve().parent.parent
GUEST_RUN = REPO / "privilege/lab/guest-run.sh"


@dataclass
class FixtureTransport:
    """A completed guest-run report fixture; it never starts a virtual machine."""

    report: Path
    requested_suites: list[str] = field(default_factory=list)

    def run_suite(self, name: str) -> Path:
        self.requested_suites.append(name)
        return self.report


def write_report(
    path: Path,
    *,
    events: Sequence[object],
    passed: bool = True,
    checks: Mapping[str, bool] | None = None,
    evidence: Mapping[str, str] | None = None,
    version: int | bool = 1,
) -> None:
    path.write_text(
        json.dumps(
            {
                "version": version,
                "passed": passed,
                "checks": checks
                if checks is not None
                else {
                    "real_setuid_transition": True,
                    "no_host_directory_or_usb": True,
                    "guest_fs_verity_capable": True,
                },
                "events": list(events),
                "evidence": evidence
                or {
                    "image_sha256": "0" * 64,
                    "guest_source_sha256": "1" * 64,
                    "qemu_sha256": "2" * 64,
                    "qemu_package_sha256": "3" * 64,
                    "polkit_package_sha256": "4" * 64,
                    "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
                    "polkit_package_signature_status": "verified",
                    "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
                },
            }
        )
    )


def test_guest_manifest_rejects_unverified_image(tmp_path: Path) -> None:
    """A changed image must be rejected before a signature verifier can run."""
    image = tmp_path / "Arch-Linux-x86_64-cloudimg.qcow2"
    image.write_bytes(b"not the locked image")
    locked_image = ImageLock(
        filename=image.name,
        sha256=hashlib.sha256(b"the locked image").hexdigest(),
        signature="Arch-Linux-x86_64-cloudimg.qcow2.sig",
        keyring=tmp_path / "trusted-arch-keyring.gpg",
    )

    with pytest.raises(ValidationError, match="digest"):
        verify_image(image, locked_image)


def test_guest_manifest_rejects_failed_signature(tmp_path: Path) -> None:
    """A matching digest is insufficient when gpgv rejects the detached signature."""
    image = tmp_path / "Arch-Linux-x86_64-cloudimg.qcow2"
    image.write_bytes(b"locked image")
    signature = tmp_path / "Arch-Linux-x86_64-cloudimg.qcow2.sig"
    signature.write_bytes(b"not an OpenPGP signature")
    keyring = tmp_path / "trusted-arch-keyring.gpg"
    keyring.write_bytes(b"not an OpenPGP keyring")
    lock = replace(
        ImageLock.from_file(REPO / "privilege/lab/image.lock"),
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature=signature.name,
        keyring=keyring,
        trust_anchor=str(REPO / "privilege/lab/arch-boxes.asc"),
    )

    with pytest.raises(ValidationError, match="signature"):
        verify_image(image, lock)


def test_guest_manifest_wraps_missing_gpgv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing verifier is a validation refusal, not an uncaught process error."""
    image = tmp_path / "Arch-Linux-x86_64-cloudimg.qcow2"
    image.write_bytes(b"locked image")
    signature = tmp_path / "Arch-Linux-x86_64-cloudimg.qcow2.sig"
    signature.write_bytes(b"not an OpenPGP signature")
    keyring = tmp_path / "trusted-arch-keyring.gpg"
    keyring.write_bytes(b"not an OpenPGP keyring")
    lock = replace(
        ImageLock.from_file(REPO / "privilege/lab/image.lock"),
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature=signature.name,
        keyring=keyring,
        trust_anchor=str(REPO / "privilege/lab/arch-boxes.asc"),
    )
    run = subprocess.run

    def missing_gpgv(
        arguments: Sequence[str], *, capture_output: bool, check: bool, text: bool, timeout: int
    ) -> subprocess.CompletedProcess[str]:
        if arguments[0] == "gpgv":
            raise FileNotFoundError("gpgv")
        return run(
            arguments, capture_output=capture_output, check=check, text=text, timeout=timeout
        )

    monkeypatch.setattr(subprocess, "run", missing_gpgv)

    with pytest.raises(ValidationError, match="signature"):
        verify_image(image, lock)


def test_guest_manifest_wraps_temporary_directory_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unwritable image directory is a validation refusal on every host."""
    image = tmp_path / "image.qcow2"
    image.write_bytes(b"locked image")
    image.with_suffix(".sig").write_bytes(b"invalid signature")
    lock = replace(
        ImageLock.from_file(REPO / "privilege/lab/image.lock"),
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature="image.sig",
        trust_anchor=str(REPO / "privilege/lab/arch-boxes.asc"),
    )

    def unavailable_directory(*, prefix: str, dir: Path) -> Never:
        raise PermissionError("image directory is read-only")

    monkeypatch.setattr(tempfile, "TemporaryDirectory", unavailable_directory)

    with pytest.raises(ValidationError, match="signature"):
        verify_image(image, lock)


@pytest.mark.parametrize("field_name", ["trust_anchor_sha256", "trust_anchor_primary"])
def test_guest_manifest_rejects_wrong_anchor(tmp_path: Path, field_name: str) -> None:
    """Neither the digest nor the primary fingerprint may bypass the image pin."""
    image = tmp_path / "image.qcow2"
    image.write_bytes(b"locked image")
    image.with_suffix(".sig").write_bytes(b"invalid signature")
    lock = replace(
        ImageLock.from_file(REPO / "privilege/lab/image.lock"),
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature="image.sig",
        trust_anchor=str(REPO / "privilege/lab/arch-boxes.asc"),
    )
    if field_name == "trust_anchor_sha256":
        lock = replace(lock, trust_anchor_sha256="0" * 64)
    else:
        lock = replace(lock, trust_anchor_primary="0" * 40)

    with pytest.raises(ValidationError, match="trust anchor"):
        verify_image(image, lock)


@pytest.mark.privilege_lab
@pytest.mark.skipif(os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1", reason="requires pinned private lab image")
@pytest.mark.parametrize("wrong_subkey", [False, True])
def test_guest_manifest_verifies_approved_pinned_image(wrong_subkey: bool) -> None:
    """The real image uses only the approved anchor and exact signing subkey."""
    lock = ImageLock.from_file(REPO / "privilege/lab/image.lock")
    image = REPO / ".privilege-build/images" / lock.filename
    # Image validation must remain independent of the installed package keyring.
    lock = replace(lock, keyring=REPO / ".privilege-build/absent-package-keyring.gpg")
    if wrong_subkey:
        with pytest.raises(ValidationError, match="signing subkey"):
            verify_image(image, replace(lock, signing_subkey="0" * 40))
    else:
        verify_image(image, lock)


def test_guest_runner_refuses_host_execution() -> None:
    """The guest root fixture must stop before package or filesystem commands on the host."""
    result = subprocess.run(
        ["/bin/bash", str(GUEST_RUN), "prepare"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "outside the disposable privilege lab guest" in result.stderr


def test_install_prepare_runner_is_an_opt_in_disposable_guest_suite() -> None:
    """The root-preparation acceptance suite must not fall through as unknown host work.

    This fails if its runner entry is removed or if a misspelled suite can reach a
    host-side execution path instead of the existing explicit lab gate.
    """
    result = subprocess.run(
        ["/bin/bash", str(REPO / "privilege/lab/run.sh"), "install-prepare"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
    assert "unsupported privilege lab suite" not in result.stderr


def test_install_image_runner_is_an_opt_in_disposable_guest_suite() -> None:
    """The image-construction acceptance suite must not reach host-side work."""
    result = subprocess.run(
        ["/bin/bash", str(REPO / "privilege/lab/run.sh"), "install-image"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
    assert "unsupported privilege lab suite" not in result.stderr


def test_install_enroll_runner_is_an_opt_in_disposable_guest_suite() -> None:
    """Initial enrollment has no host-side execution path."""
    result = subprocess.run(
        ["/bin/bash", str(REPO / "privilege/lab/run.sh"), "install-enroll"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
    assert "unsupported privilege lab suite" not in result.stderr


def test_install_activate_runner_is_an_opt_in_disposable_guest_suite() -> None:
    """Activation has no host-side execution path."""
    result = subprocess.run(
        ["/bin/bash", str(REPO / "privilege/lab/run.sh"), "install-activate"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
    assert "unsupported privilege lab suite" not in result.stderr


def test_install_disable_runner_is_an_opt_in_disposable_guest_suite() -> None:
    """Disable and post-boot cleanup have no host-side execution path."""
    result = subprocess.run(
        ["/bin/bash", str(REPO / "privilege/lab/run.sh"), "install-disable"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode == 69
    assert "set OMARCHY_PRIVILEGE_LAB=1" in result.stderr
    assert "unsupported privilege lab suite" not in result.stderr


def test_install_enroll_binds_its_private_var_lib_after_mounting_guest_data() -> None:
    """Enrollment must use one guest-data mount for source and policy hard links."""
    guest = (REPO / "privilege/lab/install-enroll-guest.sh").read_text()

    mount_index = guest.index('mount "$data_device" "$data_mount"')
    var_lib_index = guest.index('prepare_guest_var_lib "$data_mount"')
    staging_index = guest.index('install --directory --mode 0700 /var/lib/omarchy-privilege-staging')
    assert mount_index < var_lib_index < staging_index
    assert 'cp --archive --one-file-system /var/lib/. "$guest_var_lib/"' in guest
    assert 'mount --bind "$guest_var_lib" /var/lib' in guest
    assert "guest_var_lib_hardlink_probe passed" in guest


def test_install_enroll_never_writes_bytecode_into_the_immutable_candidate() -> None:
    guest = (REPO / "privilege/lab/install-enroll-guest.sh").read_text()

    assert "/usr/bin/python3 -B -I \"$mount/candidate/root/install-root.py\"" in guest
    assert "/usr/bin/python3 -B -I \"/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-policy.py\"" in guest
    assert "/usr/bin/python3 -B -I \"/var/lib/omarchy-privilege-staging/$candidate_hash/root/build-policy-image.py\"" in guest
    assert "/usr/bin/python3 -B -I \"$mount/install-enroll-fixture.py\"" in guest
    assert "/usr/bin/python3 -B -I \"/var/lib/omarchy-privilege-staging/$candidate_hash/root/install-root.py\"" in guest
    assert 'validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" staged' in guest
    assert 'validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" plan-rendered' in guest


def test_install_enroll_fixture_generates_canonical_two_field_broker_keys() -> None:
    fixture = (REPO / "privilege/lab/install-enroll-fixture.py").read_text()

    assert '"-C",\n            "",' in fixture
    assert 'if _derived_public(main_private) != "ssh-ed25519 "' in fixture
    assert 'if _derived_public(handle_0406) != public_0406:' in fixture
    assert 'if _derived_public(handle_0407) != public_0407:' in fixture
    assert 'b"\\x00",\n            _string(b"omarchy-lab-nonresident-handle-"' in fixture
    assert "bytes(range(1, 1 + (-len(private) % 8)))" in fixture
    assert fixture.count('_string(b"")') >= 2


def test_install_image_uses_the_native_collector_source_not_fixture_bytes() -> None:
    """The fixture review must bind the staged collector's live-source digest."""
    guest = (REPO / "privilege/lab/install-image-guest.sh").read_text()

    assert "prepare-policy.py" in guest
    assert "collect --candidate-sha256" in guest
    assert "install_image_fixture_script_sha256=" in guest
    assert "install_image_collected_source_sha256=" in guest
    assert 'fixture_script_sha=$(sha256sum "$mount/install-image-fixture.py"' in guest
    assert 'fixture_source=$(sha256sum "$mount/install-image-fixture.py"' not in guest
    fixture = (REPO / "privilege/lab/install-image-fixture.py").read_text()
    assert "def _require_lab_guest()" in fixture
    assert 'Path("/sys/class/dmi/id/product_name")' in fixture
    assert "unknown reviewed JavaScript" in fixture
    assert "s/^sha256:" in guest
    assert "grep -Eo '[0-9a-f]{64}' | tail -n 1" not in guest


def test_install_image_report_requires_bounded_construction_evidence(
    tmp_path: Path,
) -> None:
    """Removing a construction measurement must reject the pending-only report."""
    checks = {
        "reviewed_fixture_inventory_and_source_bound": True,
        "generic_defaults_and_all_javascript_fixture_reviewed": True,
        "real_squashfs_fsverity_and_native_profile_match": True,
        "tampered_inventory_and_unsupported_review_refused": True,
        "pending_profile_not_activated_and_live_state_unchanged": True,
        "guest_has_no_host_directory_usb_or_network": True,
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
        "install_image_source_manifest_sha256": "5" * 64,
        "install_image_seed_manifest_sha256": "6" * 64,
        "install_image_seed_iso_sha256": "7" * 64,
        "install_image_candidate_manifest_sha256": "8" * 64,
        "install_image_fixture_script_sha256": "9" * 64,
        "install_image_collected_source_sha256": "a" * 64,
        "install_image_fixture_review_sha256": "b" * 64,
        "install_image_native_profile_id_sha256": "c" * 64,
        "install_image_fsverity_measurement_sha256": "d" * 64,
        "install_image_manifest_sha256": "e" * 64,
    }
    report_path = tmp_path / "install-image.json"
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[
            {
                "phase": "install-image",
                "request_id": "install-image-v1",
                "outcome": "passed",
            }
        ],
    )

    report = PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
        "install-image"
    )

    assert report.passed
    assert report.evidence["install_image_native_profile_id_sha256"] == "c" * 64

    evidence.pop("install_image_fsverity_measurement_sha256")
    write_report(report_path, checks=checks, evidence=evidence, events=[])
    with pytest.raises(ValidationError, match="invalid evidence"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("install-image")


def test_install_prepare_report_requires_only_bounded_public_evidence(
    tmp_path: Path,
) -> None:
    """The new root-preparation evidence accepts hashes, never paths or private material.

    A report missing one of these fields must fail instead of being treated as a
    complete inactive-staging acceptance.
    """
    checks = {
        "tampered_candidate_refused_no_publication": True,
        "candidate_checked_and_staged_read_only": True,
        "software_ed25519_identity_is_public_and_idempotent": True,
        "policy_collection_is_pending_review_only": True,
        "no_live_install_pam_ssh_or_service_changes": True,
        "guest_has_no_host_directory_usb_or_network": True,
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
        "install_prepare_source_manifest_sha256": "5" * 64,
        "install_prepare_seed_manifest_sha256": "6" * 64,
        "install_prepare_seed_iso_sha256": "7" * 64,
        "install_prepare_candidate_manifest_sha256": "8" * 64,
        "install_prepare_staged_tree_sha256": "9" * 64,
        "install_prepare_identity_public_facts_sha256": "a" * 64,
        "install_prepare_policy_pending_review_sha256": "b" * 64,
    }
    report_path = tmp_path / "install-prepare.json"
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[
            {
                "phase": "install-prepare",
                "request_id": "install-prepare-v1",
                "outcome": "passed",
            }
        ],
    )

    report = PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
        "install-prepare"
    )

    assert report.passed
    assert report.evidence["install_prepare_candidate_manifest_sha256"] == "8" * 64

    evidence.pop("install_prepare_policy_pending_review_sha256")
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[],
    )
    with pytest.raises(ValidationError, match="invalid evidence"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("install-prepare")


def test_install_enroll_report_requires_maintenance_only_evidence(
    tmp_path: Path,
) -> None:
    """A real enrollment report cannot omit its bound profile or plan evidence."""
    checks = {
        "guest_var_lib_hardlink_probe": True,
        "bad_candidate_hash_refused_without_publication": True,
        "fixed_paths_bound_private_and_profile_verity_preserved": True,
        "no_overwrite_and_maintenance_until_activation": True,
        "no_pam_ssh_or_service_activation": True,
        "guest_has_no_host_directory_usb_or_network": True,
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
        "install_enroll_source_manifest_sha256": "5" * 64,
        "install_enroll_seed_manifest_sha256": "6" * 64,
        "install_enroll_seed_iso_sha256": "7" * 64,
        "install_enroll_candidate_manifest_sha256": "8" * 64,
        "install_enroll_fixture_sha256": "9" * 64,
        "install_enroll_plan_sha256": "a" * 64,
        "install_enroll_profile_id_sha256": "b" * 64,
        "install_enroll_profile_manifest_sha256": "c" * 64,
    }
    report_path = tmp_path / "install-enroll.json"
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[
            {
                "phase": "install-enroll",
                "request_id": "install-enroll-v1",
                "outcome": "passed",
            }
        ],
    )

    assert PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
        "install-enroll"
    ).passed

    evidence.pop("install_enroll_profile_manifest_sha256")
    write_report(report_path, checks=checks, evidence=evidence, events=[])
    with pytest.raises(ValidationError, match="invalid evidence"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("install-enroll")


def test_install_activate_report_requires_lifecycle_evidence(tmp_path: Path) -> None:
    """An activation report must bind the real lifecycle and its quiesce result."""
    checks = {
        "guest_var_lib_hardlink_probe": True,
        "bad_candidate_hash_refused_without_publication": True,
        "initial_activation_starts_broker_and_seat": True,
        "root_broker_control_closed_with_zero_jobs": True,
        "maintenance_stops_seat_and_preserves_broker": True,
        "guest_has_no_host_directory_usb_or_network": True,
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
        "install_activate_source_manifest_sha256": "5" * 64,
        "install_activate_seed_manifest_sha256": "6" * 64,
        "install_activate_seed_iso_sha256": "7" * 64,
        "install_activate_candidate_manifest_sha256": "8" * 64,
        "install_activate_fixture_sha256": "9" * 64,
        "install_activate_plan_sha256": "a" * 64,
        "install_activate_profile_id_sha256": "b" * 64,
        "install_activate_profile_manifest_sha256": "c" * 64,
    }
    report_path = tmp_path / "install-activate.json"
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[
            {
                "phase": "install-activate",
                "request_id": "install-activate-v1",
                "outcome": "passed",
            }
        ],
    )

    assert PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
        "install-activate"
    ).passed

    evidence.pop("install_activate_profile_manifest_sha256")
    write_report(report_path, checks=checks, evidence=evidence, events=[])
    with pytest.raises(ValidationError, match="invalid evidence"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
            "install-activate"
        )


def test_install_disable_report_requires_two_boot_lifecycle_evidence(
    tmp_path: Path,
) -> None:
    """A disable report binds explicit closure and the following real boot."""
    checks = {
        "guest_var_lib_hardlink_probe": True,
        "bad_candidate_hash_refused_without_publication": True,
        "initial_activation_starts_broker_and_seat": True,
        "explicit_disable_closes_services_and_publishes_disabled": True,
        "postboot_kernel_boot_id_differs": True,
        "postboot_guard_keeps_disabled_and_services_manual": True,
        "postboot_local_classification_for_uid1000": True,
        "guest_has_no_host_directory_usb_or_network": True,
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
        "install_disable_source_manifest_sha256": "5" * 64,
        "install_disable_seed_manifest_sha256": "6" * 64,
        "install_disable_seed_iso_sha256": "7" * 64,
        "install_disable_candidate_manifest_sha256": "8" * 64,
        "install_disable_wrapper_manifest_sha256": "d" * 64,
        "install_disable_fixture_sha256": "9" * 64,
        "install_disable_plan_sha256": "a" * 64,
        "install_disable_profile_id_sha256": "b" * 64,
        "install_disable_profile_manifest_sha256": "c" * 64,
    }
    report_path = tmp_path / "install-disable.json"
    write_report(
        report_path,
        checks=checks,
        evidence=evidence,
        events=[
            {
                "phase": "install-disable",
                "request_id": "install-disable-v1",
                "outcome": "passed",
            }
        ],
    )

    assert PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
        "install-disable"
    ).passed

    evidence.pop("install_disable_profile_manifest_sha256")
    write_report(report_path, checks=checks, evidence=evidence, events=[])
    with pytest.raises(ValidationError, match="invalid evidence"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite(
            "install-disable"
        )


def test_guest_preparation_identity_changes_with_source_or_attempt() -> None:
    """Each actual setup request gets a cloud-init identity that cannot be cached."""
    identities: list[str] = []
    cases = (("0" * 64, "attempt-a"), ("0" * 64, "attempt-b"), ("1" * 64, "attempt-a"))
    for source_hash, attempt in cases:
        result = subprocess.run(
            [
                "/bin/bash", "-euc",
                'source <(sed -n "/^write_prepare_metadata() {/,/^}/p" "$1"); write_prepare_metadata "$2" "$3"',
                "seed-identity", str(REPO / "privilege/lab/prepare.sh"), source_hash, attempt,
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0, result.stderr
        identity = result.stdout.splitlines()[0]
        assert identity == f"instance-id: omarchy-privilege-lab-prepare-{source_hash}-{attempt}"
        identities.append(identity)
    assert len(set(identities)) == len(identities)


@pytest.mark.parametrize(
    "changed_path",
    [
        "privilege/lab/policy-transition",
        "privilege/lab/policy_suite.cpp",
        ".privilege-build/native/privilege_policy_suite",
        ".privilege-build/native/privilege_pending_auth_agent",
    ],
)
def test_policy_input_manifest_refuses_changed_proof_input(tmp_path: Path, changed_path: str) -> None:
    """A source, helper, or copied native binary change invalidates the same run."""
    script = REPO / "privilege/lab/provenance.sh"
    source = script.read_text(encoding="utf-8")
    paths = [
        line.strip().strip('"')
        for line in source.split("policy_input_paths=(", 1)[1].split(")", 1)[0].splitlines()
        if line.strip()
    ]
    for relative in paths:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(relative.encode())
    manifest = tmp_path / "manifest.sha256"
    command = (
        'source "$1"; policy_record_inputs "$2" "$3"; '
        'printf changed >>"$2/$4"; policy_verify_inputs "$2" "$3"'
    )
    result = subprocess.run(
        ["/bin/bash", "-euc", command, "test", str(script), str(tmp_path), str(manifest), changed_path],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0


def test_policy_seed_manifest_refuses_changed_copy(tmp_path: Path) -> None:
    """The bytes copied to the seed must still match the input snapshot."""
    script = REPO / "privilege/lab/provenance.sh"
    seed_dir = tmp_path / "seed"
    seed_dir.mkdir()
    for name in ("guest-run.sh", "policy-suite", "pending-auth-agent", "policy-transition"):
        (seed_dir / name).write_bytes(name.encode())
    command = (
        'source "$1"; policy_record_seed "$2" "$3"; '
        'printf changed >>"$2/policy-suite"; policy_verify_seed "$2" "$3"'
    )
    result = subprocess.run(
        ["/bin/bash", "-euc", command, "test", str(script), str(seed_dir), str(tmp_path / "seed.sha256")],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0


def test_policy_seed_manifest_refuses_substituted_file_list(tmp_path: Path) -> None:
    """Four valid checksum lines cannot substitute one expected seed artifact."""
    script = REPO / "privilege/lab/provenance.sh"
    seed_dir = tmp_path / "seed"
    seed_dir.mkdir()
    for name in ("guest-run.sh", "policy-suite", "pending-auth-agent", "policy-transition"):
        (seed_dir / name).write_bytes(name.encode())
    manifest = tmp_path / "seed.sha256"
    command = (
        'source "$1"; policy_record_seed "$2" "$3"; '
        'duplicate=$(sed -n "2p" "$3"); head -n 3 "$3" >"$3.tmp"; mv "$3.tmp" "$3"; '
        'printf "%s\\n" "$duplicate" >>"$3"; '
        '(cd "$2" && sha256sum --check --status "$3"); policy_verify_seed "$2" "$3"'
    )
    result = subprocess.run(
        ["/bin/bash", "-euc", command, "test", str(script), str(seed_dir), str(manifest)],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0


def test_guest_preparation_refreshes_signed_package_database_before_dependencies() -> None:
    """A stale guest database must not select packages that mirrors have removed."""
    prepare = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")
    refresh = "pacman --sync --refresh --sysupgrade --ignore linux --noconfirm"
    clean_cache = "pacman --sync --clean --clean --noconfirm"
    dependencies = "pacman --sync --noconfirm gcc libfido2 make patch fsverity-utils python-pytest squashfs-tools"

    assert refresh in prepare
    assert clean_cache in prepare
    assert dependencies in prepare
    assert prepare.index(refresh) < prepare.index(clean_cache) < prepare.index(dependencies)
    assert "base-devel" not in prepare


def test_crypto_seed_staging_matches_the_iso_root_layout() -> None:
    """The guest must copy the read-only crypto inputs from their ISO locations."""
    guest = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")

    assert 'cp -a "$seed_mount/repository/." "$staged_root/"' in guest
    assert 'cp -a "$seed_mount/openssh-10.6p1" "$source"' in guest

    runner = (REPO / "privilege/lab/run.sh").read_text(encoding="utf-8")
    assert 'cp -- "$repo/privilege/protocol-v1.json" "$repo/privilege/protocol-v2.json"' in runner
    assert '"$seed_dir/repository/privilege/"' in runner
    assert 'cp -a "$repo/tests/fixtures" "$seed_dir/repository/tests/fixtures"' in runner


def test_guest_data_device_requires_marker_dmi_and_fixed_serial() -> None:
    """The destructive data format operation is bound to the disposable device."""
    guest = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")

    start = guest.index("guest_data_device() {")
    end = guest.index("\n}\n", start)
    guard = guest[start:end]
    assert "require_lab_guest" in guard
    assert 'ID_SERIAL=omarchy-lab-data' in guard


def test_policy_guest_exercises_native_mapping_and_forged_manifest_refusals() -> None:
    """The policy report must contain native negative outcomes, not inferred booleans."""
    guest = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")

    assert 'error=unsupported_operation' in guest
    assert 'activate-forged' in guest
    assert 'forged_manifest_refused=ok' in guest
    assert 'recapture_output=$("$native_suite" capture "$image" "$enrollment" "$review")' in guest
    assert 'test "$capture_output" = "$recapture_output"' in guest


def test_policy_guest_exercises_real_profile_adversaries() -> None:
    """Every adversarial marker must follow a native refusal or live authority result."""
    guest = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")

    assert 'escaping_symlink_error=/run/omarchy-privilege-escaping-symlink.err' in guest
    assert 'retaining_error=/run/omarchy-privilege-retaining-profile.err' in guest
    assert 'ambiguous_error=/run/omarchy-privilege-ambiguous-mapping.err' in guest
    assert 'error=unsupported_operation' in guest
    assert 'unrelated_retained_local_actions_preserved passed' in guest
    assert 'absent_sources_are_empty_layers passed' in guest
    assert 'activate-stale' in guest
    assert 'stale_capture_refused=ok' in guest
    assert 'reenable_requires_new_snapshot passed' in guest
    assert 'systemctl reset-failed polkit.service' in guest
    assert 'kernel_release=$(uname -r)' in guest
    assert 'emit "kernel_release=$kernel_release"' in guest


def test_policy_guest_unmounts_a_failed_snapshot_before_rebuilding() -> None:
    """A stale loop mount cannot supply a later authority instance's source tree."""
    guest = (REPO / "privilege/lab/guest-run.sh").read_text(encoding="utf-8")

    assert 'mountpoint -q "$image_root" && umount "$image_root"' in guest


def test_policy_transition_records_measured_image_identity() -> None:
    """The helper must persist the image digest, verity digest, device, and inode."""
    transition = (REPO / "privilege/lab/policy-transition").read_text(encoding="utf-8")

    assert "snapshot_verity_sha256=%s" in transition
    assert "snapshot_device=%s" in transition
    assert "snapshot_inode=%s" in transition
    assert "/usr/bin/stat --format='%d' \"$image\"" in transition
    assert "/usr/bin/stat --format='%i' \"$image\"" in transition
    assert "MountFlags=private" not in transition
    assert "BindReadOnlyPaths=" not in transition
    assert "ExecStartPre=/usr/bin/mount --make-rprivate /" not in transition
    assert 'rm -f -- "$dropin"' in transition
    assert "--property=PrivateMounts --property=MountFlags --value polkit.service" in transition
    assert '"/proc/1/ns/mnt"' in transition
    assert "--property=PrivateMounts --property=MountFlags polkit.service" in transition
    assert "/usr/bin/stat --dereference --format='%i' \"/proc/$pid/ns/mnt\"" in transition


def test_policy_transition_advances_the_root_owned_profile_epoch() -> None:
    """Maintenance invalidates captured authority state before it returns."""
    transition = (REPO / "privilege/lab/policy-transition").read_text(encoding="utf-8")

    assert "readonly profile_epoch=/var/lib/omarchy-privilege/profile-epoch" in transition
    assert '[[ $previous_epoch =~ ^[0-9]+$ ]]' in transition
    assert 'next_epoch=$((previous_epoch + 1))' in transition
    assert "/usr/bin/printf '%s\\n' \"$next_epoch\" >\"$profile_epoch\"" in transition
    assert '/usr/bin/chmod 0600 "$profile_epoch"' in transition
    assert 'if /usr/bin/mountpoint -q "$image_root"; then' in transition
    assert '/usr/bin/mountpoint -q "$image_root" && /usr/bin/umount "$image_root"' not in transition


def test_policy_transition_reports_public_activation_binding_failures() -> None:
    """The lab helper exposes only fixed activation diagnostics on failure."""
    transition = (REPO / "privilege/lab/policy-transition").read_text(encoding="utf-8")

    assert "set -Eeuo pipefail" in transition
    assert "policy_transition_fixture_error phase=%s line=%s status=%s\\n" in transition
    assert "transition_phase=activate_boot_generation" in transition
    assert "expected_boot=%s observed_boot=%s expected_generation=%s observed_generation=%s" in transition
    assert "transition_phase=activate_fixed_image_path" in transition
    assert "/mnt/omarchy-privilege-lab-data/policy.squashfs" in transition
    assert "/var/lib/omarchy-privilege/policy/profile.squashfs" in transition
    assert "transition_phase=activate_digest_shape" in transition
    assert "snapshot_image=%s" in transition


def test_authority_failure_prints_the_bounded_transition_diagnostic() -> None:
    """An authority activation refusal retains its lifecycle-helper evidence."""
    guest = GUEST_RUN.read_text(encoding="utf-8")

    authority_start = guest.index("authority() {")
    authority_failure = guest.index("if ((native_status != 0)); then", authority_start)
    authority_success = guest.index("marker_suite=authority", authority_failure)
    failure_branch = guest[authority_failure:authority_success]
    assert "tail -n 50 /run/omarchy-privilege-policy-transition.log >&2" in failure_branch
    assert "tail -n 50 /run/omarchy-privilege-policy-transition.log >/dev/ttyS0" in failure_branch


@pytest.mark.parametrize(
    ("filesystem_type", "read_only", "accepted"),
    [("ext4", "1", False), ("iso9660", "0", False), ("iso9660", "1", True)],
)
def test_guest_seed_requires_readonly_iso(
    filesystem_type: str, read_only: str, *, accepted: bool
) -> None:
    """The seed guard must refuse before mounting or running any proof."""
    # Source definitions only, and replace every operation that could mutate the host.
    script = r'''
source <(sed '/^case /,$d' "$1")
require_lab_guest() { :; }
lsblk() { :; }
udevadm() { :; }
blkid() {
    case "${4:-}" in
        LABEL) printf 'cidata\n' ;;
        TYPE) printf '%s\n' "$SEED_TYPE" ;;
    esac
}
blockdev() { printf '%s\n' "$SEED_RO"; }
test() {
    case "$1" in
        -b) return 0 ;;
        -f) [[ $2 == */omarchy-privilege-lab-bootstrap ]] ;;
        *) builtin test "$@" ;;
    esac
}
install() { :; }
mount() { printf 'TEST_MOUNT\n'; }
umount() { :; }
bootstrap() { printf 'TEST_BOOTSTRAP\n'; }
sync() { :; }
systemctl() { :; }
bootstrap_from_seed
'''
    result = subprocess.run(
        ["/bin/bash", "-c", script, "seed-guard", str(GUEST_RUN)],
        env={**os.environ, "SEED_TYPE": filesystem_type, "SEED_RO": read_only},
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    if accepted:
        assert result.returncode == 0, result.stderr + result.stdout
        assert "TEST_MOUNT" in result.stdout
        assert "TEST_BOOTSTRAP" in result.stdout
    else:
        assert result.returncode != 0
        assert "TEST_MOUNT" not in result.stdout
        assert "TEST_BOOTSTRAP" not in result.stdout


def test_guest_report_rejects_oversized_or_malformed_reports(tmp_path: Path) -> None:
    """The host must not accept an unbounded or schema-free guest report."""
    malformed = tmp_path / "malformed.json"
    malformed.write_text('{"passed": true, "events": [{"argv": ["secret"]}]}')
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * 65_537)

    for report in (malformed, oversized):
        vm = PrivilegeVM(transport=FixtureTransport(report))
        with pytest.raises(ValidationError):
            vm.run_suite("bootstrap")


def test_guest_report_keeps_only_bounded_public_events(tmp_path: Path) -> None:
    """A valid report exposes phase, request ID and outcome, but never an argv."""
    report_path = tmp_path / "bootstrap.json"
    write_report(
        report_path,
        events=[
            {
                "phase": "bootstrap",
                "request_id": "bootstrap-0001",
                "outcome": "passed",
            }
        ],
    )
    transport = FixtureTransport(report_path)

    report = PrivilegeVM(transport=transport).run_suite("bootstrap")

    assert report.passed
    assert report.checks["real_setuid_transition"]
    assert report.events[0].request_id == "bootstrap-0001"
    assert transport.requested_suites == ["bootstrap"]


@pytest.mark.parametrize("trusted", [True, False])
def test_guest_report_checks_the_archive_mirror(tmp_path: Path, trusted: bool) -> None:
    report_path = tmp_path / "mirror.json"
    write_report(report_path, events=[])
    archive_host = "umea.archive.pkgbuild.com" if trusted else "untrusted.invalid"
    report_path.write_text(
        report_path.read_text().replace("archive.archlinux.org", archive_host)
    )
    vm = PrivilegeVM(transport=FixtureTransport(report_path))
    if trusted:
        assert vm.run_suite("bootstrap").passed
    else:
        with pytest.raises(ValidationError, match="invalid evidence"):
            vm.run_suite("bootstrap")


def test_guest_report_rejects_inconsistent_top_level_status(tmp_path: Path) -> None:
    """A failed suite cannot be relabelled as passed by its final check."""
    report_path = tmp_path / "inconsistent.json"
    write_report(report_path, events=[], passed=False)

    with pytest.raises(ValidationError, match="inconsistent"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("bootstrap")


@pytest.mark.parametrize(
    "checks",
    [
        {},
        {"unrelated_proof": True},
        {"real_setuid_transition": True, "no_host_directory_or_usb": True},
        {
            "real_setuid_transition": True,
            "no_host_directory_or_usb": True,
            "guest_fs_verity_capable": True,
            "unexpected_proof": True,
        },
    ],
)
def test_guest_report_rejects_missing_or_unexpected_checks(
    tmp_path: Path, checks: Mapping[str, bool]
) -> None:
    """A passing report must contain exactly the complete bootstrap proof set."""
    report_path = tmp_path / "incomplete.json"
    write_report(report_path, events=[], checks=checks)

    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("bootstrap")


def test_admission_contract_covers_requester_and_scoped_relay_proofs() -> None:
    """The host accepts every admission check emitted by the reviewed guest proof."""
    requester_and_relay_checks = frozenset(
        {
            "broker_onward_precommit_binds_before_challenge",
            "broker_requester_proof_rpc_invalid_policy_refused_before_submission",
            "broker_requester_proof_rpc_success_and_replay_refused",
            "broker_requester_status_proof_rpc_modified_target_signature_refused",
            "broker_requester_status_proof_rpc_recovers_after_original_caller_exits",
            "broker_requester_status_proof_rpc_scoped_requester_refused",
            "broker_scoped_relay_rpc_close_reaps_unclaimed_relay",
            "broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay",
            "broker_scoped_relay_rpc_launches_after_ack",
            "broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams",
            "broker_scoped_relay_rpc_socket_tamper_refused",
            "controller_invalid_capability_reaps_relay_before_return",
            "requester_origin_proof_root_path",
            "requester_origin_proof_scoped_once",
        }
    )

    assert requester_and_relay_checks <= COMPOSITE_SUITE_CHECKS["authority-admission"]


def test_admission_serial_attests_root_helper_outside_native_assertions(
    tmp_path: Path,
) -> None:
    """The root helper has one main-process marker outside the native relay list."""
    source_hash = "a" * 64
    seed_hash = "b" * 64
    checks = tuple(sorted(COMPOSITE_SUITE_CHECKS["authority-admission"]))
    root_helper = "requester_origin_proof_root_path"
    records = [
        "proof_seed begin",
        f"authority_admission_source_manifest_sha256={source_hash}",
        f"authority_admission_seed_manifest_sha256={seed_hash}",
        "authority_admission_seed_installed_verified",
        "authority_admission_seed_installed_reverified",
        "native_assertion_relay_begin",
        *(f"native_assertion {check} passed" for check in checks if check != root_helper),
        f"{root_helper} passed",
        "authority-admission passed",
    ]
    serial = tmp_path / "authority-admission.log"
    prefix = "[    1.000000] omarchy-privilege-lab-guest[123]: OMARCHY_PRIVILEGE_LAB "
    serial.write_text(
        "\n".join(f"{prefix}{record}" for record in records) + "\n"
    )

    verify_guest_records(serial, "authority-admission", checks, source_hash, seed_hash)

    duplicated_records = [*records, f"{root_helper} passed"]
    serial.write_text(
        "\n".join(f"{prefix}{record}" for record in duplicated_records) + "\n"
    )
    with pytest.raises(ValidationError, match="incomplete"):
        verify_guest_records(serial, "authority-admission", checks, source_hash, seed_hash)

    mixed_records = [*records, f"native_assertion {root_helper} passed"]
    serial.write_text(
        "\n".join(f"{prefix}{record}" for record in mixed_records) + "\n"
    )
    with pytest.raises(ValidationError, match="native assertion set"):
        verify_guest_records(serial, "authority-admission", checks, source_hash, seed_hash)


def test_admission_requires_v4_authority_proofs() -> None:
    """The guest must attest real v4 execution and both live policy changes."""
    assert {
        "v4_signed_seat_proof_commits_and_finishes_zero",
        "v4_removed_key_refuses_at_authority_before_verify",
        "v4_lowered_flag_settles_pending_job_not_started",
    } <= COMPOSITE_SUITE_CHECKS["authority-admission"]


@pytest.mark.parametrize(
    ("version", "evidence"),
    [
        (True, None),
        (1, {"image_sha256": "0" * 64}),
        (
            1,
            {
                "image_sha256": "g" * 64,
                "guest_source_sha256": "1" * 64,
                "qemu_sha256": "2" * 64,
                "qemu_package_sha256": "3" * 64,
                "polkit_package_sha256": "4" * 64,
                "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
                "polkit_package_signature_status": "verified",
                "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
            },
        ),
    ],
)
def test_guest_report_rejects_invalid_version_or_evidence(
    tmp_path: Path, version: int | bool, evidence: Mapping[str, str] | None
) -> None:
    """Version and each recorded source hash are part of the report contract."""
    report_path = tmp_path / "bad-evidence.json"
    write_report(report_path, events=[], evidence=evidence, version=version)

    with pytest.raises(ValidationError):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("bootstrap")


@pytest.fixture(scope="module")
def bootstrap() -> LabReport:
    """Run the native guest proof only through its explicit opt-in."""
    if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        pytest.skip("native privilege lab requires OMARCHY_PRIVILEGE_LAB=1")
    return PrivilegeVM().run_suite("bootstrap")


@pytest.mark.privilege_lab
def test_guest_has_real_setuid_transition(bootstrap: LabReport) -> None:
    """Stock guest pkexec must make the named ntw-to-root transition."""
    assert bootstrap.checks["real_setuid_transition"]


@pytest.mark.privilege_lab
def test_guest_has_no_host_mount_or_usb(bootstrap: LabReport) -> None:
    """The proof guest must not receive host filesystems or USB devices."""
    assert bootstrap.checks["no_host_directory_or_usb"]


@pytest.mark.privilege_lab
def test_guest_has_fs_verity_capable_data_filesystem(bootstrap: LabReport) -> None:
    """The guest-only data disk must be formatted with the ext4 verity feature."""
    assert bootstrap.checks["guest_fs_verity_capable"]
