"""Fail-closed host contracts for the future native broker guest proof."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from privilege_lab import LabReport, PrivilegeVM, ValidationError

REPOSITORY = Path(__file__).resolve().parent.parent
BROKER_CHECKS = {
    "root_policy_rejects_duplicate_writable_or_symlink",
    "enrolled_route_pins_requester_target_and_seat",
    "caller_uid_spoofing_refused",
    "origin_attestation_binds_route_nonce_and_invocation",
    "replayed_nonce_cannot_execute",
    "duplicate_request_id_refused",
    "implicit_auth_still_requires_fresh_signature",
    "status_does_not_resubmit",
    "crash_invalidates_pending_and_preserves_committed",
    "maintenance_refuses_new_remote_requests",
    "processed_precommit_event_is_not_started",
    "processed_postcommit_event_preserves_possible_execution",
}


class BrokerTransport:
    """Return a supplied report without launching a native guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "broker"
        return self.report


def _write_failed_broker_report(path: Path, checks: dict[str, bool]) -> None:
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "passed": False,
                "checks": checks,
                "events": [
                    {
                        "phase": "broker",
                        "request_id": "broker-v1",
                        "outcome": "failed",
                    }
                ],
                "evidence": {
                    "image_sha256": "0" * 64,
                    "guest_source_sha256": "1" * 64,
                    "qemu_sha256": "2" * 64,
                    "qemu_package_sha256": "3" * 64,
                    "polkit_package_sha256": "4" * 64,
                    "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
                    "polkit_package_signature_status": "verified",
                    "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
                    "broker_source_manifest_sha256": "5" * 64,
                    "broker_seed_manifest_sha256": "6" * 64,
                    "broker_seed_iso_sha256": "7" * 64,
                },
            }
        )
    )


def test_broker_report_schema_requires_every_native_claim(tmp_path: Path) -> None:
    """A later broker guest must state every required proof condition exactly once."""
    report_path = tmp_path / "broker.json"
    failed = dict.fromkeys(BROKER_CHECKS, False)
    _write_failed_broker_report(report_path, failed)

    report: LabReport = PrivilegeVM(BrokerTransport(report_path)).run_suite("broker")

    assert report.passed is False
    assert set(report.checks) == BROKER_CHECKS
    del failed["replayed_nonce_cannot_execute"]
    _write_failed_broker_report(report_path, failed)
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(BrokerTransport(report_path)).run_suite("broker")


def test_broker_report_refuses_a_pass_label_without_native_success(
    tmp_path: Path,
) -> None:
    """A forged all-true report cannot stand in for native relay evidence."""
    report_path = tmp_path / "broker.json"
    forged = dict.fromkeys(BROKER_CHECKS, True)
    _write_failed_broker_report(report_path, forged)
    contents = json.loads(report_path.read_text())
    contents["passed"] = True
    contents["events"][0]["outcome"] = "passed"
    report_path.write_text(json.dumps(contents))

    with pytest.raises(ValidationError, match="broker native proof is unavailable"):
        PrivilegeVM(BrokerTransport(report_path)).run_suite("broker")


def test_broker_runner_refuses_until_a_native_broker_suite_exists() -> None:
    """The opt-in runner must not fabricate the declared suite before its binary exists."""
    result = subprocess.run(
        ["/bin/bash", str(REPOSITORY / "privilege/lab/run.sh"), "broker"],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )

    assert result.returncode != 0
    assert "unsupported privilege lab suite: broker" in result.stderr
