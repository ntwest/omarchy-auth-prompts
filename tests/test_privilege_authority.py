"""Contract checks for the disposable authority guest proof."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from privilege_lab import LabReport, PrivilegeVM, ValidationError


def test_authority_image_matches_transition_helper_admission() -> None:
    """Capture must use the helper's pinned path after maintenance unmounts the old image."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    transition = (repository / "privilege/lab/policy-transition").read_text()
    image = re.search(r"local image=(/mnt/omarchy-privilege-lab-data/[^\s]+)", guest)
    accepted = re.search(r"\[\[ \$image == (/mnt/omarchy-privilege-lab-data/[^\s]+) \]\]", transition)
    assert image is not None
    assert accepted is not None
    assert image.group(1) == accepted.group(1)
    maintenance = guest.index("privilege_policy_suite maintenance")
    old_image_removal = guest.index('rm -f -- "$image"', maintenance)
    assert maintenance < guest.index("mountpoint -q /run/omarchy-policy-image") < old_image_removal


def test_guest_authority_rule_matches_launchers_stock_pkexec_action() -> None:
    """The guest must demand auth for the action and program bound by the native agent."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    launcher = (repository / "privilege/native/launcher.cpp").read_text()
    authority = guest.split("\nauthority() {\n", maxsplit=1)[1].split("\nbootstrap() {\n", maxsplit=1)[0]
    assert '.action = "org.freedesktop.policykit.exec"' in launcher
    assert 'rm -f -- /usr/share/polkit-1/actions/org.omarchy.privilege-lab.authority.policy' in authority
    assert 'action.id == "org.freedesktop.policykit.exec"' in authority
    assert 'action.lookup("program") == "/usr/local/libexec/privilege_authority_suite"' in authority
    assert 'return polkit.Result.AUTH_ADMIN' in authority
    assert 'return ["unix-user:root"]' in authority


def test_disposable_fake_key_cleanup_is_repeatable_and_refuses_symlinks(tmp_path: Path) -> None:
    """A second guest boot can generate a new proof key without touching unrelated files."""
    (tmp_path / ".nobackup").touch()
    guest = (Path(__file__).resolve().parent.parent / "privilege/lab/guest-run.sh").read_text()
    definitions = guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0]
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(definitions)
    for name in ("approval-key", "approval-key.pub", "public-key.blob", "key-inputs.sha256"):
        (tmp_path / name).write_text("old disposable input")
    unrelated = tmp_path / "keep"
    unrelated.write_text("kept")
    command = 'source "$1"; clear_authority_one_key_outputs "$2"'
    for _ in range(2):
        result = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(tmp_path)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert result.returncode == 0, result.stderr
    assert unrelated.read_text() == "kept"
    assert not (tmp_path / "approval-key").exists()
    (tmp_path / "approval-key").symlink_to(unrelated)
    refused = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(tmp_path)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert refused.returncode != 0
    assert unrelated.read_text() == "kept"


def test_authority_phase_emits_the_specific_stage(tmp_path: Path) -> None:
    """The diagnostic line carries the stage name, not only its fixed prefix."""
    (tmp_path / ".nobackup").touch()
    guest = (Path(__file__).resolve().parent.parent / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; authority_one_phase snapshot_built', "bash", str(functions)],
        capture_output=True,
        check=True,
        text=True,
    )
    assert result.stdout == "OMARCHY_PRIVILEGE_LAB authority_one_stage snapshot_built\n"


def test_guest_signer_feeds_exact_admission_and_pin_bytes() -> None:
    """The Task 4 signer reads an exact one-byte admission and a PIN without newline."""
    repository = Path(__file__).resolve().parent.parent
    wrapper = (repository / "privilege/lab/authority-one-sign").read_text()
    setup = "\n".join(line for line in wrapper.splitlines() if line.startswith(("exec 3<", "exec 4<")))
    assert setup.count("\n") == 1
    script = setup + "\n/usr/bin/python3 -c 'import os; print(os.read(3, 2).hex()); print(os.read(4, 8).hex())'"
    result = subprocess.run(["bash", "-c", script], capture_output=True, check=True, text=True)
    assert result.stdout.splitlines() == ["41", "31323334"]


def test_guest_fake_provider_path_matches_task4_proof_gate() -> None:
    """The proof signer admits only its specific fake-provider suffix."""
    repository = Path(__file__).resolve().parent.parent
    helper = (repository / "privilege/crypto/approval-helper.c").read_text()
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    wrapper = (repository / "privilege/lab/authority-one-sign").read_text()
    suffix = re.search(r'const char suffix\[\] = "([^"]+)"', helper)
    assert suffix is not None
    assert suffix.group(1) == "/regress/misc/sk-dummy/sk-dummy.so"
    assert f'$proof_root{suffix.group(1)}' in guest
    assert f'$root{suffix.group(1)}' in wrapper


class FixtureTransport:
    """Return a saved report without claiming that a guest ran."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority"
        return self.report


class OneRequestTransport:
    """Return a saved one-request report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-one"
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


def test_one_request_report_accepts_only_six_observed_native_markers(tmp_path: Path) -> None:
    """The checkpoint cannot claim any unrun full-authority assertion."""
    report = tmp_path / "authority-one.json"
    _fixture_report(
        report,
        {
            "root_sender_subject_uid_accepted": True,
            "real_uid_and_environment": True,
            "command_cwd_is_root": True,
            "fd9_released_at_command_start": True,
            "target_turn_blocks_then_releases_during_command": True,
            "unrelated_turn_sender_rejected": True,
        },
    )
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-one"
    contents["events"][0]["request_id"] = "authority-one-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_one_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_one_public_key_sha256"] = "8" * 64
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(OneRequestTransport(report)).run_suite("authority-one").passed
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(FixtureTransport(report)).run_suite("authority")
    del contents["checks"]["unrelated_turn_sender_rejected"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(OneRequestTransport(report)).run_suite("authority-one")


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
