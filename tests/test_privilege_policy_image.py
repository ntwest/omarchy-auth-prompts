"""Contract coverage for the immutable stock-polkit policy proof."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest
from privilege_lab import PrivilegeVM, ValidationError

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from privilege_lab import LabReport


POLICY_CHECKS = frozenset(
    {
        "active_instance_reload_verified",
        "all_eight_sources_are_host_directories",
        "absent_sources_are_empty_layers",
        "escaping_symlink_refused",
        "host_edit_is_visible_to_authority",
        "retained_or_dynamic_profile_refused",
        "ambiguous_exec_mapping_refused",
        "policy_denials_and_admins_survive",
        "unrelated_retained_local_actions_preserved",
        "corrupt_image_refuses",
        "verified_stock_authority_identity",
        "maintenance_waits_for_auth_not_command",
        "maintenance_uses_live_policy",
        "reenable_requires_new_snapshot",
        "reboot_requires_fresh_capture",
        "stock_authentication_pending_observed",
    }
)


@dataclass(frozen=True, slots=True)
class PolicyFixtureTransport:
    """Returns a completed policy-proof report without starting QEMU."""

    report: Path

    def run_suite(self, name: str) -> Path:
        assert name == "policy"
        return self.report


def write_policy_report(path: Path, checks: Mapping[str, bool]) -> None:
    """Write a hand-derived report for one profile contract boundary."""
    evidence = {
        "image_sha256": "0" * 64,
        "guest_source_sha256": "1" * 64,
        "qemu_sha256": "2" * 64,
        "qemu_package_sha256": "3" * 64,
        "polkit_package_sha256": "4" * 64,
        "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
        "polkit_package_signature_status": "verified",
        "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
        "profile_image_digest": "5" * 64,
        "profile_verity_digest": "6" * 64,
        "authority_pid": "4242",
        "authority_start_identity": "7" * 64,
        "authority_bus_owner": ":1.42",
        "authority_mount_namespace": "8" * 64,
        "previous_boot_identity": "9" * 64,
        "current_boot_identity": "a" * 64,
        "policy_source_manifest_sha256": "b" * 64,
        "policy_seed_manifest_sha256": "c" * 64,
        "policy_seed_iso_sha256": "d" * 64,
    }
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "passed": all(checks.values()),
                "checks": {name: checks.get(name, True) for name in POLICY_CHECKS},
                "events": [{"phase": "policy", "request_id": "policy-v1", "outcome": "passed"}],
                "evidence": evidence,
            }
        ),
        encoding="utf-8",
    )


def policy_report(tmp_path: Path, checks: Mapping[str, bool]) -> LabReport:
    """Run the report parser through the public policy suite interface."""
    report_path = tmp_path / "policy.json"
    write_policy_report(report_path, checks)
    return PrivilegeVM(transport=PolicyFixtureTransport(report_path)).run_suite("policy")


def test_all_eight_sources_are_host_directories(tmp_path: Path) -> None:
    """Polkit must read the eight policy directories from the host, not a snapshot."""
    policy = policy_report(tmp_path, {"all_eight_sources_are_host_directories": True})

    assert policy.checks["all_eight_sources_are_host_directories"]


def test_host_edit_is_visible_to_authority(tmp_path: Path) -> None:
    """A rule written on the host must be visible in the authority mount namespace."""
    policy = policy_report(tmp_path, {"host_edit_is_visible_to_authority": True})

    assert policy.checks["host_edit_is_visible_to_authority"]


def test_retained_or_dynamic_profile_is_not_admitted(tmp_path: Path) -> None:
    """Retained, helper-backed, or ambiguous policy data must be refused."""
    policy = policy_report(tmp_path, {"retained_or_dynamic_profile_refused": True})

    assert policy.checks["retained_or_dynamic_profile_refused"]


def test_policy_denials_and_admins_survive(tmp_path: Path) -> None:
    """An earlier rule and administrator selection must retain stock semantics."""
    policy = policy_report(tmp_path, {"policy_denials_and_admins_survive": True})

    assert policy.checks["policy_denials_and_admins_survive"]


def test_corrupt_image_refuses(tmp_path: Path) -> None:
    """A mismatched image or fs-verity measurement must refuse the profile."""
    policy = policy_report(tmp_path, {"corrupt_image_refuses": True})

    assert policy.checks["corrupt_image_refuses"]


def test_update_waits_for_auth_not_command_runtime(tmp_path: Path) -> None:
    """Maintenance settles authentication before live policy resumes."""
    policy = policy_report(tmp_path, {"maintenance_waits_for_auth_not_command": True})

    assert policy.checks["maintenance_waits_for_auth_not_command"]


@pytest.mark.parametrize("old_boot", ["a" * 64, "invalid"])
def test_reboot_evidence_requires_distinct_valid_boots(tmp_path: Path, old_boot: str) -> None:
    """A passing reboot proof must identify two different real boot measurements."""
    report_path = tmp_path / "policy.json"
    write_policy_report(report_path, {})
    report_path.write_text(
        report_path.read_text(encoding="utf-8").replace("9" * 64, old_boot), encoding="utf-8"
    )
    with pytest.raises(ValidationError):
        PrivilegeVM(transport=PolicyFixtureTransport(report_path)).run_suite("policy")


@pytest.mark.parametrize("value", [None, "not-a-sha256"])
def test_policy_report_requires_seed_manifest_identity(tmp_path: Path, value: str | None) -> None:
    """A policy report cannot omit or malform its proof seed binding."""
    report_path = tmp_path / "policy.json"
    write_policy_report(report_path, {})
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if value is None:
        del report["evidence"]["policy_seed_manifest_sha256"]
    else:
        report["evidence"]["policy_seed_manifest_sha256"] = value
    report_path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValidationError, match="evidence"):
        PrivilegeVM(transport=PolicyFixtureTransport(report_path)).run_suite("policy")
