"""Contract checks for the disposable authority guest proof."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest
from privilege_lab import LabReport, PrivilegeVM, ValidationError

if TYPE_CHECKING:
    from pathlib import Path


class FixtureTransport:
    """Return a saved report without claiming that a guest ran."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority"
        return self.report


def _fixture_report(path: Path, checks: dict[str, bool]) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "passed": all(checks.values()),
                "checks": checks,
                "events": [
                    {
                        "phase": "authority",
                        "request_id": "authority-v1",
                        "outcome": "passed" if all(checks.values()) else "failed",
                    }
                ],
                "evidence": {
                    "image_sha256": "0" * 64,
                    "guest_source_sha256": "1" * 64,
                    "qemu_sha256": "2" * 64,
                    "qemu_package_sha256": "3" * 64,
                    "polkit_package_sha256": "4" * 64,
                    "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst",
                    "polkit_package_signature_status": "verified",
                    "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
                    "authority_source_manifest_sha256": "5" * 64,
                    "authority_seed_manifest_sha256": "6" * 64,
                    "authority_seed_iso_sha256": "7" * 64,
                },
            }
        )
    )


def test_authority_report_rejects_partial_native_marker_set(tmp_path: Path) -> None:
    """Fourteen current source assertions cannot certify the full milestone."""
    report = tmp_path / "authority.json"
    _fixture_report(
        report,
        {
            "root_sender_subject_uid_accepted": True,
            "real_uid_and_environment": True,
            "command_cwd_is_root": True,
            "fd9_released_at_command_start": True,
        },
    )
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(FixtureTransport(report)).run_suite("authority")


@pytest.fixture(scope="module")
def authority() -> LabReport:
    """Run native authority assertions only with explicit guest opt-in."""
    if os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        pytest.skip("native privilege lab requires OMARCHY_PRIVILEGE_LAB=1")
    return PrivilegeVM().run_suite("authority")


@pytest.mark.privilege_lab
def test_native_authority_proof(authority: LabReport) -> None:
    """All required authority assertions must have run in the guest."""
    assert authority.passed
    assert authority.checks["root_sender_subject_uid_accepted"]
    assert authority.checks["agent_death_has_no_fallback"]
    assert authority.checks["committed_result_never_becomes_not_started"]
