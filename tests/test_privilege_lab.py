"""Unit and opt-in native-proof coverage for the disposable privilege lab."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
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
    from collections.abc import Sequence
    from pathlib import Path


@dataclass
class FixtureTransport:
    """A completed guest-run report fixture; it never starts a virtual machine."""

    report: Path
    requested_suites: list[str] = field(default_factory=list)

    def run_suite(self, name: str) -> Path:
        self.requested_suites.append(name)
        return self.report


def write_report(path: Path, *, events: Sequence[object]) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "passed": True,
                "checks": {
                    "real_setuid_transition": True,
                    "no_host_directory_or_usb": True,
                },
                "events": list(events),
                "evidence": {"image_sha256": "0" * 64},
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
