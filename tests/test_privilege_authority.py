"""Contract checks for the disposable authority guest proof."""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from privilege_lab import LabReport, PrivilegeVM, ValidationError
from privilege_protocol import (
    BrokerPurpose,
    Challenge,
    Invocation,
    approval_record_for_challenge,
    encode_approval_record,
)


def native_assertion_records(output: str) -> list[str]:
    """Require a non-proof console sync before the clean native proof begin."""
    assert output.startswith(
        "\nOMARCHY_PRIVILEGE_LAB native_console_sync\n"
        "OMARCHY_PRIVILEGE_LAB native_assertion_relay_begin\n"
    )
    return output.splitlines()[3:]


def test_authority_image_matches_transition_helper_admission() -> None:
    """The helper admits only the lab and installed paths used by its callers."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    transition = (repository / "privilege/lab/policy-transition").read_text()
    native = (repository / "privilege/native/policy_image.cpp").read_text()
    authority = guest.split("\nauthority() {\n", maxsplit=1)[1].split(
        "\nbootstrap() {\n", maxsplit=1
    )[0]
    authority_image = re.search(r"local image=(/var/lib/omarchy-privilege/[^\s]+)", authority)
    accepted = re.search(
        r"case \$image in\n\s*(/mnt/omarchy-privilege-lab-data/[^|\s]+)\s*\|\s*"
        r"(/var/lib/omarchy-privilege/[^)\s]+)\)\s*;;",
        transition,
    )
    native_image = re.search(
        r"constexpr char runtime_profile_image_path\[\]\{\n\s*\"([^\"]+)\",",
        native,
    )
    assert authority_image is not None
    assert accepted is not None
    assert native_image is not None
    assert accepted.groups() == (
        "/mnt/omarchy-privilege-lab-data/policy.squashfs",
        "/var/lib/omarchy-privilege/policy/profile.squashfs",
    )
    assert authority_image.group(1) == accepted.group(2) == native_image.group(1)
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
    assert 'return polkit.Result.$policy_result' in authority
    assert "false|admission|lifecycle-death|timing|seat-loss|multiple|seat-death|reverse) printf '%s\\n' AUTH_ADMIN" in guest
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


def test_authority_one_serial_rejects_forged_marker_source(tmp_path: Path) -> None:
    """A native child or diagnostic line cannot satisfy a guest-verified assertion."""
    (tmp_path / ".nobackup").touch()
    serial = tmp_path / "authority.log"
    serial.write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        "[ 1.1] omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion root_sender_subject_uid_accepted passed\n"
        "[ 1.2] omarchy-privilege-lab-guest[200]: diagnostic "
        "OMARCHY_PRIVILEGE_LAB native_assertion root_sender_subject_uid_accepted passed\n"
        "[ 1.3] other[200]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion root_sender_subject_uid_accepted passed\n",
        encoding="utf-8",
    )
    command = (
        'source "$1"; native_assertion_count "$2" '
        '"root_sender_subject_uid_accepted passed"'
    )
    forged = subprocess.run(
        ["bash", "-c", command, "bash", str(Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"), str(serial)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert forged.returncode == 0, forged.stderr
    assert forged.stdout == "0\n"
    with serial.open("a", encoding="utf-8") as stream:
        stream.write(
            "[ 1.4] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB "
            "native_assertion root_sender_subject_uid_accepted passed\r\n"
        )
    genuine = subprocess.run(
        ["bash", "-c", command, "bash", str(Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"), str(serial)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert genuine.returncode == 0, genuine.stderr
    assert genuine.stdout == "1\n"


def test_native_assertion_rejects_control_prefixed_forgery(tmp_path: Path) -> None:
    """Only a clean guest journal line can attest a native FD3 record."""
    serial = tmp_path / "authority.log"
    serial.write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\r\n"
        "\x1b[!p\x1b]104\x1b\\\x1b[0m\x1b[?7h\x1b[1G\x1b[0J\x1b7"
        "\x1b[32766;32766H\x1b[6n\x1b8"
        "[ 1.1] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion root_sender_subject_uid_accepted passed\r\n"
        "arbitrary-prefix[ 1.2] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion root_sender_subject_uid_accepted passed\r\n",
        encoding="utf-8",
    )
    source = Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; native_assertion_count "$2" "root_sender_subject_uid_accepted passed"',
         "bash", str(source), str(serial)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "0\n"
    with serial.open("a", encoding="utf-8") as stream:
        stream.write(
            "[ 1.3] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB "
            "native_assertion root_sender_subject_uid_accepted passed\r\n"
        )
    clean = subprocess.run(
        ["bash", "-c", 'source "$1"; native_assertion_count "$2" "root_sender_subject_uid_accepted passed"',
         "bash", str(source), str(serial)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert clean.returncode == 0, clean.stderr
    assert clean.stdout == "1\n"


def test_authority_one_relay_requires_exact_native_fd_records(tmp_path: Path) -> None:
    """The guest relays ten exact FD3 records and rejects duplicates or diagnostics."""
    (tmp_path / ".nobackup").touch()
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "native-markers"
    checks = (
        "root_sender_subject_uid_accepted",
        "real_uid_and_environment",
        "command_cwd_is_root",
        "fd9_released_at_command_start",
        "target_turn_blocks_then_releases_during_command",
        "committed_job_polls_pending_while_held_command_runs",
        "independent_job_progresses_during_committed_execution",
        "committed_result_never_becomes_not_started",
        "unrelated_turn_sender_rejected",
        "mutated_or_reused_approval_refused_before_commit",
    )
    original = "".join(f"OMARCHY_PRIVILEGE_LAB {name} passed\n" for name in checks)
    command = 'source "$1"; lab_relay_native_assertions authority-one "$2"'
    marker_file.write_text(original)
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        *(f"OMARCHY_PRIVILEGE_LAB native_assertion {name} passed" for name in checks),
    ]
    for corrupted in (
        original.replace("OMARCHY_PRIVILEGE_LAB command_cwd_is_root passed\n", ""),
        original.replace("command_cwd_is_root", "real_uid_and_environment"),
        original + "diagnostic OMARCHY_PRIVILEGE_LAB command_cwd_is_root passed\n",
    ):
        marker_file.write_text(corrupted)
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_full_authority_fd3_relay_requires_every_host_authority_check(tmp_path: Path) -> None:
    """Full authority uses the same FD3 channel and its exact host check set."""
    (tmp_path / ".nobackup").touch()
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    runner = (repository / "privilege/lab/run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    outcome_checks = re.search(
        r"    native_checks=\(\n(?P<checks>.*?)\n    \)\n    if \[\[ \$suite == scope-attacks",
        runner,
        re.DOTALL,
    )
    full_checks = re.search(
        r"    else\n        native_checks\+=\(\n(?P<checks>.*?)\n        \)\n    fi",
        runner,
        re.DOTALL,
    )
    assert outcome_checks is not None
    assert full_checks is not None
    assert "committed_result_never_becomes_not_started" in outcome_checks.group("checks").split()
    checks = [*full_checks.group("checks").split(), "committed_result_never_becomes_not_started"]
    assert len(checks) == len(set(checks))
    assert "cross_job_cookie_rejected" in checks
    assert "seat_death_after_commit_closes_resources" in checks
    marker_file = tmp_path / "full-native-markers"
    original = "".join(f"OMARCHY_PRIVILEGE_LAB {name} passed\n" for name in checks)
    marker_file.write_text(original)
    command = 'source "$1"; lab_relay_native_assertions authority "$2"'
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert set(native_assertion_records(accepted.stdout)) == {
        f"OMARCHY_PRIVILEGE_LAB native_assertion {name} passed" for name in checks
    }
    marker_file.write_text(original.replace("OMARCHY_PRIVILEGE_LAB cross_job_cookie_rejected passed\n", ""))
    rejected = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert rejected.returncode != 0
    assert rejected.stdout == ""


def test_full_authority_serial_rejects_child_stdout_marker(tmp_path: Path) -> None:
    """A full-suite authority marker from a child PID cannot count."""
    (tmp_path / ".nobackup").touch()
    serial = tmp_path / "authority.log"
    serial.write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        "[ 1.1] omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB "
        "native_assertion cross_job_cookie_rejected passed\n",
        encoding="utf-8",
    )
    source = Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; native_assertion_count "$2" "cross_job_cookie_rejected passed"',
         "bash", str(source), str(serial)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "0\n"


def test_callback_suite_source_seed_and_fd3_records(tmp_path: Path) -> None:
    """The four real callback refusals have their own sealed native input and marker set."""
    (tmp_path / ".nobackup").touch()
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; printf "source:%s\\n" "${callback_input_paths[@]}"; '
            'printf "seed:%s\\n" "${callback_seed_paths[@]}"; '
            'printf "pair:%s\\n" "${callback_stage_pairs[@]}"',
            "bash", str(provenance),
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    assert listed.returncode == 0, listed.stderr
    assert "source:privilege/lab/callback_suite.cpp" in listed.stdout
    assert "source:.privilege-build/native/privilege_callback_suite" in listed.stdout
    assert "seed:callback-suite" in listed.stdout
    assert "pair:.privilege-build/native/privilege_callback_suite|callback-suite" in listed.stdout
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    markers = (
        "non_root_response_sender_rejected",
        "uid_zero_response_subject_rejected",
        "disallowed_identity_rejected",
        "cross_job_cookie_rejected",
    )
    marker_file = tmp_path / "callback-markers"
    marker_file.write_text("".join(f"OMARCHY_PRIVILEGE_LAB {name} passed\n" for name in markers))
    command = 'source "$1"; lab_relay_native_assertions authority-callbacks "$2"'
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert set(native_assertion_records(accepted.stdout)) == {
        f"OMARCHY_PRIVILEGE_LAB native_assertion {name} passed" for name in markers
    }
    marker_file.write_text(marker_file.read_text().replace("OMARCHY_PRIVILEGE_LAB cross_job_cookie_rejected passed\n", ""))
    rejected = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert rejected.returncode != 0
    assert rejected.stdout == ""


def test_fake_sk_signature_verifies_with_reviewed_production_helper(tmp_path: Path) -> None:
    """The proof signer and shipped offline verifier agree on key, frame, and SK flags."""
    (tmp_path / ".nobackup").touch()
    repository = Path(__file__).resolve().parent.parent
    proof = repository / ".privilege-build/crypto/review24-proof"
    production = repository / ".privilege-build/crypto/review24-production/privilege-verify"
    old_production = repository / ".privilege-build/crypto/production/privilege-verify"
    if not all(path.is_file() for path in (proof / "privilege-sign", production, old_production)):
        pytest.skip("Task 4 private proof artifacts are unavailable")
    key = tmp_path / "approval-key"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    provider = proof / "source/regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(proof / "source/ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(provider),
    }
    generated = subprocess.run(
        [
            str(proof / "source/ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(provider),
            "-O", "verify-required", "-O", "application=ssh:ntw", "-N", "", "-f", str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0
    challenge = Challenge(
        protocol_version=1,
        purpose=BrokerPurpose.CHALLENGE,
        request_id=bytes(range(16)),
        nonce=bytes(range(32)),
        broker_boot_identity=b"boot",
        policy_generation=1,
        route_id=bytes(range(16, 32)),
        approval_deadline_ns=1,
        requester=b"requester",
        target=b"target",
        seat=b"seat",
        caller_uid=1000,
        caller_pid=1,
        caller_start_identity=1,
        execution_uid=0,
        selected_key=b"selected",
        administrator_policy=b"policy",
        invocation=Invocation(
            argv=(b"/usr/bin/id",),
            executable_path=b"/usr/bin/id",
            executable_identity=b"dev:ino",
            working_directory=b"/",
            environment_policy=b"stock-pkexec-v1",
            output_machine=b"requester",
            output_uid=1000,
        ),
    )
    frame = encode_approval_record(approval_record_for_challenge(challenge))
    admission_fd, admission_write = os.pipe()
    os.write(admission_write, b"A")
    os.close(admission_write)
    pin_fd, pin_write = os.pipe()
    os.write(pin_write, b"1234")
    os.close(pin_write)
    try:
        signed = subprocess.run(
            [
                str(proof / "privilege-sign"), "--purpose", "approval", "--handle", str(key),
                "--provider", str(provider), "--admission-fd", str(admission_fd),
                "--pin-fd", str(pin_fd),
            ],
            input=frame,
            capture_output=True,
            check=False,
            env=env,
            pass_fds=(admission_fd, pin_fd),
        )
    finally:
        os.close(admission_fd)
        os.close(pin_fd)
    assert signed.returncode == 0
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    request = b"PVRQ\x01\x04" + b"".join(
        len(value).to_bytes(4, "big") + value for value in (public_key, frame, signed.stdout)
    )
    reviewed = subprocess.run(
        [str(production), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    stale = subprocess.run(
        [str(old_production), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert reviewed.returncode == 0
    assert reviewed.stdout.startswith(b"PVFY\x01\x04")
    assert stale.returncode != 0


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


class CallbackTransport:
    """Return a saved callback report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-callbacks"
        return self.report


class AdmissionTransport:
    """Return a saved admission report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-admission"
        return self.report


class LifecycleTransport:
    """Return a saved lifecycle report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-lifecycle"
        return self.report


class TimingTransport:
    """Return a saved timing report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-timing"
        return self.report


class SeatLossTransport:
    """Return a saved seat-loss report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-seat-loss"
        return self.report


class MultipleTransport:
    """Return a saved multiple-job report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-multiple"
        return self.report


class SeatDeathTransport:
    """Return a saved seat-death report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-seat-death"
        return self.report


class ReverseRouteTransport:
    """Return a saved same-guest reverse-route report without starting a guest."""

    def __init__(self, report: Path) -> None:
        self.report: Path = report

    def run_suite(self, name: str) -> Path:
        assert name == "authority-reverse"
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
                    "polkit_package_source_url": "https://archive.archlinux.org/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst",
                    "polkit_package_signature_status": "verified",
                    "polkit_package_signer": "83BC8889351B5DEBBB68416EB8AC08600F108CDF",
                    "authority_source_manifest_sha256": "5" * 64,
                    "authority_seed_manifest_sha256": "6" * 64,
                    "authority_seed_iso_sha256": "7" * 64,
                    "authority_public_key_sha256": "8" * 64,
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


def test_one_request_report_accepts_only_ten_observed_native_markers(tmp_path: Path) -> None:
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
            "committed_job_polls_pending_while_held_command_runs": True,
            "independent_job_progresses_during_committed_execution": True,
            "committed_result_never_becomes_not_started": True,
            "unrelated_turn_sender_rejected": True,
            "mutated_or_reused_approval_refused_before_commit": True,
        },
    )
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-one"
    contents["events"][0]["request_id"] = "authority-one-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_one_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_one_public_key_sha256"] = contents["evidence"].pop("authority_public_key_sha256")
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(OneRequestTransport(report)).run_suite("authority-one").passed
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(FixtureTransport(report)).run_suite("authority")
    del contents["checks"]["unrelated_turn_sender_rejected"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(OneRequestTransport(report)).run_suite("authority-one")


def test_callback_report_requires_exact_four_refusals(tmp_path: Path) -> None:
    """The callback checkpoint cannot borrow authority-one or full-suite checks."""
    report = tmp_path / "authority-callbacks.json"
    checks = {
        "non_root_response_sender_rejected": True,
        "uid_zero_response_subject_rejected": True,
        "disallowed_identity_rejected": True,
        "cross_job_cookie_rejected": True,
    }
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-callbacks"
    contents["events"][0]["request_id"] = "authority-callbacks-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_callbacks_{field}"] = contents["evidence"].pop(f"authority_{field}")
    del contents["evidence"]["authority_public_key_sha256"]
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(CallbackTransport(report)).run_suite("authority-callbacks").passed
    del contents["checks"]["cross_job_cookie_rejected"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(CallbackTransport(report)).run_suite("authority-callbacks")


def test_admission_report_requires_path_denials_broker_and_v4_proofs(tmp_path: Path) -> None:
    """Admission accepts only complete path, broker, and V4 proof reports."""
    report = tmp_path / "authority-admission.json"
    checks = {
        "relative_path_refused": True,
        "unsupported_form_refused": True,
        "writable_executable_refused": True,
        "writable_ancestor_refused": True,
        "invalid_permissions_refused": True,
        "executable_replacement_refused": True,
        "broker_wrong_route_binding_refused": True,
        "broker_wrong_uid_refused": True,
        "broker_wrong_cgroup_refused": True,
        "broker_legacy_prepare_refused": True,
        "broker_accepts_exact_scoped_kernel_peer": True,
        "broker_duplicate_request_refused": True,
        "broker_invalid_authority_refused": True,
        "broker_second_pending_job_accepted": True,
        "broker_pending_cap_refused": True,
        "broker_fixture_cancels_prepared_request": True,
        "broker_fixture_cancels_second_request": True,
        "broker_terminal_pending_request_retires": True,
        "broker_target_close_cancels_prepared_request": True,
        "v2_unbound_controller_refused": True,
        "v2_pap1_receipt_refused_at_commit": True,
        "v2_claimed_origin_sidecar_bound_and_pap2_receipt_commits_attested_owner": True,
        "broker_onward_precommit_binds_before_challenge": True,
        "requester_origin_proof_scoped_once": True,
        "requester_origin_proof_root_path": True,
        "broker_requester_proof_rpc_success_and_replay_refused": True,
        "broker_requester_status_proof_rpc_recovers_after_original_caller_exits": True,
        "broker_requester_status_proof_rpc_modified_target_signature_refused": True,
        "broker_requester_status_proof_rpc_scoped_requester_refused": True,
        "broker_requester_proof_rpc_invalid_policy_refused_before_submission": True,
        "broker_scoped_relay_rpc_socket_tamper_refused": True,
        "broker_scoped_relay_rpc_launches_after_ack": True,
        "broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams": True,
        "broker_scoped_relay_rpc_close_reaps_unclaimed_relay": True,
        "broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay": True,
        "broker_scoped_relay_rpc_root_artifact_launches": True,
        "broker_target_admission_probe_live_scoped_precommit": True,
        "v4_signed_seat_proof_commits_and_finishes_zero": True,
        "v4_removed_key_refuses_at_authority_before_verify": True,
        "v4_lowered_flag_settles_pending_job_not_started": True,
        "controller_invalid_capability_reaps_relay_before_return": True,
        "broker_route_rpc_open_launch_and_close": True,
        "broker_route_rpc_changed_enrolled_public_key_refused_at_admission": True,
        "broker_route_rpc_policy_drift_refuses_launch": True,
        "broker_route_rpc_policy_drift_refuses_classify": True,
        "broker_route_rpc_maintenance_closes_scope": True,
        "broker_route_rpc_socket_tamper_refused": True,
        "broker_route_rpc_unauthorized_group_refused": True,
        "broker_route_rpc_status_unknown_and_prepare_unavailable": True,
        "broker_service_legacy_prepare_refused": True,
    }
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-admission"
    contents["events"][0]["request_id"] = "authority-admission-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_admission_{field}"] = contents["evidence"].pop(f"authority_{field}")
    public_key_hash = contents["evidence"].pop("authority_public_key_sha256")
    contents["evidence"]["authority_admission_public_blob_sha256"] = public_key_hash
    contents["evidence"]["authority_admission_public_key_sha256"] = public_key_hash
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(AdmissionTransport(report)).run_suite("authority-admission").passed
    del contents["checks"]["executable_replacement_refused"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(AdmissionTransport(report)).run_suite("authority-admission")
    contents["checks"]["executable_replacement_refused"] = True
    for check in (
        "broker_route_rpc_changed_enrolled_public_key_refused_at_admission",
        "broker_route_rpc_policy_drift_refuses_classify",
        "v4_signed_seat_proof_commits_and_finishes_zero",
        "v4_removed_key_refuses_at_authority_before_verify",
        "v4_lowered_flag_settles_pending_job_not_started",
    ):
        del contents["checks"][check]
        report.write_text(json.dumps(contents))
        with pytest.raises(ValidationError, match="checks"):
            PrivilegeVM(AdmissionTransport(report)).run_suite("authority-admission")
        contents["checks"][check] = False
        contents["passed"] = False
        contents["events"][0]["outcome"] = "failed"
        report.write_text(json.dumps(contents))
        assert not PrivilegeVM(AdmissionTransport(report)).run_suite("authority-admission").passed
        contents["checks"][check] = True
        contents["passed"] = True
        contents["events"][0]["outcome"] = "passed"
    del contents["checks"]["broker_target_admission_probe_live_scoped_precommit"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(AdmissionTransport(report)).run_suite("authority-admission")


def test_admission_seed_stages_reviewed_signers_and_fake_sk_proof_assets() -> None:
    """Admission pins the broker signer and the guest-only fake SK approval inputs."""
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${admission_input_paths[@]}"; '
         'printf "seed:%s\n" "${admission_seed_paths[@]}"; '
         'printf "pair:%s\n" "${admission_stage_pairs[@]}"; '
         'printf "lifecycle:%s\n" "${lifecycle_input_paths[@]}"',
         "bash", str(provenance)],
        capture_output=True,
        check=True,
        text=True,
    )
    source = {line.removeprefix("source:") for line in result.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in result.stdout.splitlines() if line.startswith("seed:")}
    lifecycle = [
        line.removeprefix("lifecycle:")
        for line in result.stdout.splitlines() if line.startswith("lifecycle:")
    ]
    assert len(lifecycle) == len(set(lifecycle))
    pairs = {
        tuple(line.removeprefix("pair:").split("|", maxsplit=1))
        for line in result.stdout.splitlines() if line.startswith("pair:")
    }
    assert {original for original, _ in pairs} <= source
    assert {staged for _, staged in pairs} == seed
    assert {
        "privilege/lab/admission-public-blob",
        ".privilege-build/native/privilege_authority_suite",
        ".privilege-build/crypto/review24-production/privilege-verify",
        ".privilege-build/crypto/review24-production/privilege-broker-sign",
        ".privilege-build/crypto/review24-proof/privilege-sign",
        ".privilege-build/crypto/review24-proof/source/ssh-keygen",
        ".privilege-build/crypto/review24-proof/source/ssh-sk-helper",
        ".privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so",
        "privilege/lab/authority-one-sign",
        "privilege/lab/authority-one-askpass",
        "privilege/packaging/build-scoped-relay.py",
        ".privilege-build/root-candidate/root/privilege-scoped-relay",
        "privilege/native/target_exchange_wire.hpp",
        "privilege/native/target_exchange_wire.cpp",
        "tests/native/privilege/target_exchange_wire_test.cpp",
        "privilege/native/status_helper_crypto.hpp",
        "privilege/native/status_helper_crypto.cpp",
        "tests/native/privilege/status_helper_crypto_test.cpp",
        "privilege/native/target_controller.hpp",
        "privilege/native/target_controller.cpp",
        "tests/native/privilege/target_controller_test.cpp",
        "privilege/native/origin_preflight.hpp",
        "privilege/native/origin_preflight.cpp",
        "tests/native/privilege/origin_preflight_test.cpp",
        "privilege/native/seat_challenge_verifier.hpp",
        "privilege/native/seat_challenge_verifier.cpp",
        "tests/native/privilege/seat_challenge_verifier_test.cpp",
    } <= source
    assert seed == {
        "guest-run.sh",
        "authority-suite",
        "requester-origin-proof-test",
        "scope-suite",
        "root-scoped-relay",
        "policy-suite",
        "policy-transition",
        "admission-public-blob",
        "production-verifier",
        "production-broker-signer",
        "production-manifest.json",
        "production-artifacts.sha256",
        "proof-signer",
        "proof-manifest.json",
        "proof-artifacts.sha256",
        "ssh-keygen",
        "ssh-sk-helper",
        "sk-dummy.so",
        "authority-one-sign",
        "authority-one-askpass",
    }
    assert "pair:privilege/lab/admission-public-blob|admission-public-blob" in result.stdout
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    seed_count = re.search(r"authority-admission\) printf '%s\\n' (\d+) ;;", guest)
    assert seed_count is not None
    assert int(seed_count.group(1)) == len(seed)
    admission_branch = guest.split("if [[ $admission == admission ]]; then", maxsplit=1)[1].split(
        "elif [[ $lifecycle_phase == false ]]", maxsplit=1
    )[0]
    assert "authority_fake_key authority-admission" in admission_branch
    assert 'public_blob=/var/lib/omarchy-privilege-lab/admission-public-blob' in admission_branch
    assert 'public_blob=/var/lib/omarchy-privilege-lab/crypto/public-key.blob' in admission_branch
    assert 'sha256sum --check --status key-inputs.sha256' in guest
    assert 'runuser -u ntw -- /usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate' in guest


def test_lifecycle_report_requires_exact_three_observed_paths(tmp_path: Path) -> None:
    """Death, stock denial, and implicit approval are a distinct guest checkpoint."""
    report = tmp_path / "authority-lifecycle.json"
    checks = {
        "agent_death_has_no_fallback": True,
        "native_denial_preserved": True,
        "implicit_authorization_requires_approval": True,
    }
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-lifecycle"
    contents["events"][0]["request_id"] = "authority-lifecycle-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_lifecycle_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_lifecycle_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    for phase, digit in (("death", "9"), ("deny", "a"), ("implicit", "b")):
        contents["evidence"][f"authority_lifecycle_{phase}_profile_sha256"] = digit * 64
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(LifecycleTransport(report)).run_suite("authority-lifecycle").passed
    del contents["checks"]["native_denial_preserved"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(LifecycleTransport(report)).run_suite("authority-lifecycle")


def test_lifecycle_policy_results_and_separate_fd3_records(tmp_path: Path) -> None:
    """Each stock decision has its own native invocation and single-record FD3 gate."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    definitions = tmp_path / "guest-functions.sh"
    definitions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    cases = (
        ("death", "AUTH_ADMIN", "agent_death_has_no_fallback"),
        ("deny", "NO", "native_denial_preserved"),
        ("implicit", "YES", "implicit_authorization_requires_approval"),
    )
    for phase, decision, marker in cases:
        selected = subprocess.run(
            ["bash", "-c", 'source "$1"; authority_policy_result "lifecycle-$2"',
             "bash", str(definitions), phase],
            capture_output=True,
            check=True,
            text=True,
        )
        assert selected.stdout == f"{decision}\n"
        marker_file = tmp_path / f"{phase}-markers"
        marker_file.write_text(f"OMARCHY_PRIVILEGE_LAB {marker} passed\n")
        accepted = subprocess.run(
            ["bash", "-c", 'source "$1"; lab_relay_native_assertions "lifecycle-$2" "$3"',
             "bash", str(definitions), phase, str(marker_file)],
            capture_output=True,
            check=True,
            text=True,
        )
        assert native_assertion_records(accepted.stdout) == [
            f"OMARCHY_PRIVILEGE_LAB native_assertion {marker} passed",
        ]
        marker_file.write_text("OMARCHY_PRIVILEGE_LAB unrelated passed\n")
        rejected = subprocess.run(
            ["bash", "-c", 'source "$1"; lab_relay_native_assertions "lifecycle-$2" "$3"',
             "bash", str(definitions), phase, str(marker_file)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_lifecycle_queue_turn_reuse_checks_inode_owner_mode_and_lock(tmp_path: Path) -> None:
    """Later phases reuse only the released target queue inode, while the first starts empty."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    definitions = tmp_path / "guest-functions.sh"
    definitions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    lock = tmp_path / "pkexec.lock"
    owner = os.getuid()

    def ready(phase: str, expected_uid: int = owner) -> bool:
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; lifecycle_queue_turn_ready "$2" "$3" "$4"',
             "bash", str(definitions), str(lock), phase, str(expected_uid)],
            capture_output=True,
            check=False,
            text=True,
        )
        return result.returncode == 0

    assert ready("lifecycle-death")
    lock.write_text("")
    lock.chmod(0o600)
    assert not ready("lifecycle-death")
    assert not ready("false")
    assert ready("lifecycle-deny")
    assert ready("lifecycle-implicit")
    assert not ready("lifecycle-deny", owner + 1)
    lock.chmod(0o644)
    assert not ready("lifecycle-deny")
    lock.chmod(0o600)
    with lock.open("r+") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert not ready("lifecycle-deny")
    lock.unlink()
    lock.symlink_to(definitions)
    assert not ready("lifecycle-deny")
    lock.unlink()
    lock.mkdir()
    assert not ready("lifecycle-deny")


def test_lifecycle_profile_transitions_use_one_restart_each() -> None:
    """Maintenance and measured activation restart stock Polkit without a guest extra restart."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    transition = (repository / "privilege/lab/policy-transition").read_text()
    authority = guest.split("\nauthority() {\n", maxsplit=1)[1].split("\nbootstrap() {\n", maxsplit=1)[0]
    maintenance = transition.split("\nmaintenance() {\n", maxsplit=1)[1].split("\ncase \"${1:-}\" in\n", maxsplit=1)[0]
    activation = transition.split("\nactivate() {\n", maxsplit=1)[1].split("\nmaintenance() {\n", maxsplit=1)[0]
    assert maintenance.count("/usr/bin/systemctl restart polkit.service") == 1
    assert activation.count("/usr/bin/systemctl restart polkit.service") == 1
    assert "systemctl restart polkit.service" not in authority
    assert 'lifecycle_polkit_start_diagnostics' in authority


def test_lifecycle_clears_guest_start_limit_only_between_completed_phases(tmp_path: Path) -> None:
    """A failed reset stops before the next measured policy phase begins."""
    guest = (Path(__file__).resolve().parent.parent / "privilege/lab/guest-run.sh").read_text()
    definitions = tmp_path / "guest-functions.sh"
    definitions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    command = (
        'source "$1"; authority() { printf "phase:%s\\n" "$2"; }; '
        'systemctl() { printf "reset:%s:%s\\n" "$1" "$2"; '
        'if [[ ${FAIL_RESET:-0} == 1 ]]; then return 1; fi; }; '
        'run_lifecycle_phases'
    )
    success = subprocess.run(
        ["bash", "-c", command, "bash", str(definitions)],
        capture_output=True,
        check=True,
        text=True,
    )
    assert success.stdout.splitlines() == [
        "phase:lifecycle-death",
        "reset:reset-failed:polkit.service",
        "phase:lifecycle-deny",
        "reset:reset-failed:polkit.service",
        "phase:lifecycle-implicit",
    ]
    failure = subprocess.run(
        ["bash", "-c", command, "bash", str(definitions)],
        env={**os.environ, "FAIL_RESET": "1"},
        capture_output=True,
        check=False,
        text=True,
    )
    assert failure.returncode != 0
    assert failure.stdout.splitlines() == [
        "phase:lifecycle-death",
        "reset:reset-failed:polkit.service",
    ]


def test_lifecycle_seed_closes_over_task4_without_scope_test_binaries() -> None:
    """Lifecycle signs real fake-SK receipts but cannot borrow unrelated B test binaries."""
    provenance = Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${lifecycle_input_paths[@]}"; '
         'printf "seed:%s\n" "${lifecycle_seed_paths[@]}"; '
         'printf "pair:%s\n" "${lifecycle_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True,
        check=True,
        text=True,
    )
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_timing_report_requires_exact_two_native_checks(tmp_path: Path) -> None:
    """Cancellation and expiry form a separate guest proof with no inferred races."""
    report = tmp_path / "authority-timing.json"
    checks = {"cancel_before_commit_is_not_started": True, "expiry_before_commit_refuses": True}
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-timing"
    contents["events"][0]["request_id"] = "authority-timing-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_timing_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_timing_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(TimingTransport(report)).run_suite("authority-timing").passed
    del contents["checks"]["expiry_before_commit_refuses"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(TimingTransport(report)).run_suite("authority-timing")


def test_timing_fd3_and_source_seed_contract(tmp_path: Path) -> None:
    """Timing requires two native records and the signer, verifier, and frozen A binary."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "timing-markers"
    lines = [
        "OMARCHY_PRIVILEGE_LAB cancel_before_commit_is_not_started passed\n",
        "OMARCHY_PRIVILEGE_LAB expiry_before_commit_refuses passed\n",
    ]
    command = 'source "$1"; lab_relay_native_assertions authority-timing "$2"'
    marker_file.write_text("".join(lines))
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        "OMARCHY_PRIVILEGE_LAB native_assertion cancel_before_commit_is_not_started passed",
        "OMARCHY_PRIVILEGE_LAB native_assertion expiry_before_commit_refuses passed",
    ]
    for damaged in (lines[1:], [*lines, lines[0]]):
        marker_file.write_text("".join(damaged))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${timing_input_paths[@]}"; '
         'printf "seed:%s\n" "${timing_seed_paths[@]}"; '
         'printf "pair:%s\n" "${timing_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True, check=False, text=True,
    )
    assert listed.returncode == 0, listed.stderr
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_seat_loss_report_requires_exact_two_native_checks(tmp_path: Path) -> None:
    """Seat lock and transport loss are a separate precommit proof."""
    report = tmp_path / "authority-seat-loss.json"
    checks = {"seat_lock_before_commit_refuses": True, "disconnect_before_commit_refuses": True}
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-seat-loss"
    contents["events"][0]["request_id"] = "authority-seat-loss-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_seat_loss_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_seat_loss_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(SeatLossTransport(report)).run_suite("authority-seat-loss").passed
    del contents["checks"]["disconnect_before_commit_refuses"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(SeatLossTransport(report)).run_suite("authority-seat-loss")


def test_seat_loss_fd3_requires_exact_records(tmp_path: Path) -> None:
    """Missing or duplicate native controller assertions cannot enter the report."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "seat-loss-markers"
    lines = [
        "OMARCHY_PRIVILEGE_LAB seat_lock_before_commit_refuses passed\n",
        "OMARCHY_PRIVILEGE_LAB disconnect_before_commit_refuses passed\n",
    ]
    command = 'source "$1"; lab_relay_native_assertions authority-seat-loss "$2"'
    marker_file.write_text("".join(lines))
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        "OMARCHY_PRIVILEGE_LAB native_assertion seat_lock_before_commit_refuses passed",
        "OMARCHY_PRIVILEGE_LAB native_assertion disconnect_before_commit_refuses passed",
    ]
    for damaged in (lines[1:], [*lines, lines[0]]):
        marker_file.write_text("".join(damaged))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_seat_loss_source_seed_contract() -> None:
    """Controller loss stages the frozen authority and proof inputs without B test binaries."""
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${seat_loss_input_paths[@]}"; '
         'printf "seed:%s\n" "${seat_loss_seed_paths[@]}"; '
         'printf "pair:%s\n" "${seat_loss_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True, check=False, text=True,
    )
    assert listed.returncode == 0, listed.stderr
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_multiple_report_requires_exact_three_native_checks(tmp_path: Path) -> None:
    """Distinct jobs, receipt isolation, and fresh approval form one bounded proof."""
    report = tmp_path / "authority-multiple.json"
    checks = {
        "two_jobs_one_scope_fresh_ids": True,
        "old_receipt_refused_for_new_job": True,
        "second_fresh_approval_required": True,
    }
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-multiple"
    contents["events"][0]["request_id"] = "authority-multiple-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_multiple_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_multiple_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(MultipleTransport(report)).run_suite("authority-multiple").passed
    del contents["checks"]["second_fresh_approval_required"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(MultipleTransport(report)).run_suite("authority-multiple")


def test_multiple_fd3_requires_exact_records(tmp_path: Path) -> None:
    """The guest cannot infer a second approval from partial or duplicated output."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "multiple-markers"
    checks = (
        "two_jobs_one_scope_fresh_ids",
        "old_receipt_refused_for_new_job",
        "second_fresh_approval_required",
    )
    lines = [f"OMARCHY_PRIVILEGE_LAB {check} passed\n" for check in checks]
    command = 'source "$1"; lab_relay_native_assertions authority-multiple "$2"'
    marker_file.write_text("".join(lines))
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        f"OMARCHY_PRIVILEGE_LAB native_assertion {check} passed" for check in checks
    ]
    for damaged in (lines[1:], [*lines, lines[0]]):
        marker_file.write_text("".join(damaged))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_multiple_source_seed_contract() -> None:
    """The two-job proof binds A and reviewed crypto without unrelated B binaries."""
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${multiple_input_paths[@]}"; '
         'printf "seed:%s\n" "${multiple_seed_paths[@]}"; '
         'printf "pair:%s\n" "${multiple_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True, check=False, text=True,
    )
    assert listed.returncode == 0, listed.stderr
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_seat_death_report_requires_exact_three_native_checks(tmp_path: Path) -> None:
    """Before and after commitment use distinct claims in one bounded report."""
    report = tmp_path / "authority-seat-death.json"
    checks = {
        "seat_death_before_commit_closes_resources": True,
        "seat_death_after_commit_closes_resources": True,
        "post_commit_cancel_never_promises_nonexecution": True,
    }
    _fixture_report(report, checks)
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-seat-death"
    contents["events"][0]["request_id"] = "authority-seat-death-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_seat_death_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_seat_death_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(SeatDeathTransport(report)).run_suite("authority-seat-death").passed
    del contents["checks"]["post_commit_cancel_never_promises_nonexecution"]
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(SeatDeathTransport(report)).run_suite("authority-seat-death")


def test_seat_death_fd3_requires_exact_records(tmp_path: Path) -> None:
    """Child output and partial records cannot certify postcommit behavior."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "seat-death-markers"
    checks = (
        "seat_death_before_commit_closes_resources",
        "seat_death_after_commit_closes_resources",
        "post_commit_cancel_never_promises_nonexecution",
    )
    lines = [f"OMARCHY_PRIVILEGE_LAB {check} passed\n" for check in checks]
    command = 'source "$1"; lab_relay_native_assertions authority-seat-death "$2"'
    marker_file.write_text("".join(lines))
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        f"OMARCHY_PRIVILEGE_LAB native_assertion {check} passed" for check in checks
    ]
    for damaged in (lines[1:], [*lines, lines[0]]):
        marker_file.write_text("".join(damaged))
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_seat_death_source_seed_contract() -> None:
    """The controller proof binds the authority binary and reviewed Task 4 inputs."""
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${seat_death_input_paths[@]}"; '
         'printf "seed:%s\n" "${seat_death_seed_paths[@]}"; '
         'printf "pair:%s\n" "${seat_death_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True, check=False, text=True,
    )
    assert listed.returncode == 0, listed.stderr
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_reverse_route_report_requires_one_exact_native_check(tmp_path: Path) -> None:
    """A saved same-guest two-target result has one specific runtime assertion."""
    report = tmp_path / "authority-reverse.json"
    _fixture_report(report, {"simultaneous_reverse_routes_no_deadlock": True})
    contents = json.loads(report.read_text())
    contents["events"][0]["phase"] = "authority-reverse"
    contents["events"][0]["request_id"] = "authority-reverse-v1"
    for field in ("source_manifest_sha256", "seed_manifest_sha256", "seed_iso_sha256"):
        contents["evidence"][f"authority_reverse_{field}"] = contents["evidence"].pop(f"authority_{field}")
    contents["evidence"]["authority_reverse_public_key_sha256"] = contents["evidence"].pop(
        "authority_public_key_sha256"
    )
    report.write_text(json.dumps(contents))
    assert PrivilegeVM(ReverseRouteTransport(report)).run_suite("authority-reverse").passed
    contents["checks"]["second_route_also_passed"] = True
    report.write_text(json.dumps(contents))
    with pytest.raises(ValidationError, match="checks"):
        PrivilegeVM(ReverseRouteTransport(report)).run_suite("authority-reverse")


def test_reverse_route_fd3_requires_exact_record(tmp_path: Path) -> None:
    """A forged diagnostic or duplicate cannot certify two simultaneous routes."""
    repository = Path(__file__).resolve().parent.parent
    guest = (repository / "privilege/lab/guest-run.sh").read_text()
    functions = tmp_path / "guest-functions.sh"
    functions.write_text(guest.split('\ncase "${1:-}" in\n', maxsplit=1)[0])
    marker_file = tmp_path / "reverse-markers"
    record = "OMARCHY_PRIVILEGE_LAB simultaneous_reverse_routes_no_deadlock passed\n"
    command = 'source "$1"; lab_relay_native_assertions authority-reverse "$2"'
    marker_file.write_text(record)
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(functions), str(marker_file)],
        capture_output=True, check=False, text=True,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert native_assertion_records(accepted.stdout) == [
        "OMARCHY_PRIVILEGE_LAB native_assertion simultaneous_reverse_routes_no_deadlock passed",
    ]
    for damaged in ("", record * 2, "diagnostic " + record):
        marker_file.write_text(damaged)
        rejected = subprocess.run(
            ["bash", "-c", command, "bash", str(functions), str(marker_file)],
            capture_output=True, check=False, text=True,
        )
        assert rejected.returncode != 0
        assert rejected.stdout == ""


def test_reverse_route_source_seed_contract() -> None:
    """The simulation binds the native binary and reviewed proof artifacts."""
    repository = Path(__file__).resolve().parent.parent
    provenance = repository / "privilege/lab/provenance.sh"
    listed = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "source:%s\n" "${reverse_input_paths[@]}"; '
         'printf "seed:%s\n" "${reverse_seed_paths[@]}"; '
         'printf "pair:%s\n" "${reverse_stage_pairs[@]}"',
         "bash", str(provenance)],
        capture_output=True, check=False, text=True,
    )
    assert listed.returncode == 0, listed.stderr
    source = {line.removeprefix("source:") for line in listed.stdout.splitlines() if line.startswith("source:")}
    seed = {line.removeprefix("seed:") for line in listed.stdout.splitlines() if line.startswith("seed:")}
    assert {".privilege-build/native/privilege_authority_suite", ".privilege-build/crypto/review24-production/privilege-verify",
            ".privilege-build/crypto/review24-proof/privilege-sign"} <= source
    assert {"authority-suite", "policy-suite", "production-verifier", "proof-signer", "sk-dummy.so"} <= seed
    assert "scope-suite" not in seed
    assert "outcomes-test" not in seed
    assert "pair:.privilege-build/crypto/review24-production/privilege-verify|production-verifier" in listed.stdout


def test_lifecycle_profile_hash_requires_one_clean_guest_record(tmp_path: Path) -> None:
    """A control-prefixed or duplicate profile hash cannot enter public evidence."""
    provenance = Path(__file__).resolve().parent.parent / "privilege/lab/provenance.sh"
    serial = tmp_path / "lifecycle.log"
    prefix = "authority_lifecycle_death_profile_sha256"
    serial.write_text(
        "[ 1.0] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        f"\x1b[!p[ 1.1] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB {prefix}={'a' * 64}\n"
        f"[ 1.2] omarchy-privilege-lab-guest[201]: OMARCHY_PRIVILEGE_LAB {prefix}={'b' * 64}\n",
        encoding="utf-8",
    )
    command = 'source "$1"; guest_hash_value "$2" "$3"'
    rejected = subprocess.run(
        ["bash", "-c", command, "bash", str(provenance), str(serial), prefix],
        capture_output=True,
        check=True,
        text=True,
    )
    assert rejected.stdout == ""
    with serial.open("a", encoding="utf-8") as stream:
        stream.write(f"[ 1.3] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB {prefix}={'c' * 64}\n")
    accepted = subprocess.run(
        ["bash", "-c", command, "bash", str(provenance), str(serial), prefix],
        capture_output=True,
        check=True,
        text=True,
    )
    assert accepted.stdout == f"{'c' * 64}\n"
    with serial.open("a", encoding="utf-8") as stream:
        stream.write(f"[ 1.4] omarchy-privilege-lab-guest[200]: OMARCHY_PRIVILEGE_LAB {prefix}={'d' * 64}\n")
    duplicate = subprocess.run(
        ["bash", "-c", command, "bash", str(provenance), str(serial), prefix],
        capture_output=True,
        check=True,
        text=True,
    )
    assert duplicate.stdout == ""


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
