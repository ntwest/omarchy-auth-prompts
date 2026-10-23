"""Unit and opt-in native-proof coverage for the disposable privilege lab."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_lab import (
    ImageLock,
    LabReport,
    PrivilegeVM,
    ValidationError,
    verify_image,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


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
                or {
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
                    "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst",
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
    lock = ImageLock(
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature=signature.name,
        keyring=keyring,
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
    lock = ImageLock(
        filename=image.name,
        sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
        signature=signature.name,
        keyring=keyring,
    )
    monkeypatch.setenv("PATH", "")

    with pytest.raises(ValidationError, match="signature"):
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


def test_guest_report_rejects_inconsistent_top_level_status(tmp_path: Path) -> None:
    """A failed suite cannot be relabelled as passed by its final check."""
    report_path = tmp_path / "inconsistent.json"
    write_report(report_path, events=[], passed=False)

    with pytest.raises(ValidationError, match="inconsistent"):
        PrivilegeVM(transport=FixtureTransport(report_path)).run_suite("bootstrap")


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
                "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst",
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
