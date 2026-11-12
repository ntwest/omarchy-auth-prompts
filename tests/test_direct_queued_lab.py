"""Execute the guest enrollment rewrite without mounting or starting a guest."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_WRAPPER = _ROOT / "privilege/lab/direct-queued-guest.sh"
_ENROLLMENT = _ROOT / "privilege/lab/install-enroll-guest.sh"
_FRAME_DIGEST = "0" * 64
_REPORT_FRAMES = (
    f"handoff_observer_log_begin bytes=0 chunks=0 sha256={_FRAME_DIGEST}\n"
    "handoff_observer_log_end\n"
    f"handoff_observer_log_sha256={_FRAME_DIGEST}\n"
)


def _prepare_user_runtime(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; direct_prepare_user_runtime "$2"',
            "runtime-test",
            str(_WRAPPER),
            str(directory),
        ),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def test_guest_prepares_private_user_directories_without_issuing_a_turn(
    tmp_path: Path,
) -> None:
    (tmp_path / ".nobackup").touch()
    parent = tmp_path / "user"
    result = _prepare_user_runtime(parent)
    assert result.returncode == 0, result.stderr
    assert parent.stat().st_mode & 0o777 == 0o755
    for path in (parent / "1000", parent / "1000/omarchy-auth-prompts"):
        metadata = path.stat()
        assert (metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777) == (
            1000,
            1000,
            0o700,
        )
    assert not (parent / "1000/omarchy-auth-prompts/pkexec.lock").exists()


@pytest.mark.parametrize("component", ["parent", "user", "application"])
def test_guest_user_runtime_refuses_symlinks(tmp_path: Path, component: str) -> None:
    (tmp_path / ".nobackup").touch()
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o750)
    parent = tmp_path / "user"
    if component == "parent":
        parent.symlink_to(outside, target_is_directory=True)
    elif component == "user":
        parent.mkdir()
        (parent / "1000").symlink_to(outside, target_is_directory=True)
    else:
        (parent / "1000").mkdir(parents=True)
        (parent / "1000/omarchy-auth-prompts").symlink_to(
            outside, target_is_directory=True
        )
    result = _prepare_user_runtime(parent)
    assert result.returncode == 65
    assert "Unsafe guest user runtime directory" in result.stderr
    assert outside.stat().st_mode & 0o777 == 0o750
    assert list(outside.iterdir()) == []


def _rewrite(
    source: Path, destination: Path, *, case: str = "true"
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; direct_rewrite_enrollment "$2" "$3" "$4"',
            "rewrite-test",
            str(_WRAPPER),
            str(source),
            str(destination),
            case,
        ),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def test_guest_entry_refuses_an_unprivileged_host() -> None:
    descriptor: int | None = None
    command = ("/usr/bin/bash", str(_WRAPPER), "true")
    try:
        if os.geteuid() == 0:
            descriptor = os.memfd_create("direct-guest-host-refusal", os.MFD_CLOEXEC)
            os.write(descriptor, _WRAPPER.read_bytes())
            os.fchmod(descriptor, 0o444)
            command = (
                "/usr/bin/setpriv",
                "--reuid=1000",
                "--regid=1000",
                "--clear-groups",
                "--",
                "/usr/bin/bash",
                f"/proc/self/fd/{descriptor}",
                "true",
            )
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
            pass_fds=() if descriptor is None else (descriptor,),
        )
    finally:
        if descriptor is not None:
            os.close(descriptor)
    assert result.returncode == 69
    assert "direct_queued_report" not in result.stdout


def test_direct_enrollment_opts_in_before_inventory_capture(tmp_path: Path) -> None:
    (tmp_path / ".nobackup").touch()
    before = hashlib.sha256(_ENROLLMENT.read_bytes()).digest()
    destination = tmp_path / "enrollment.sh"
    result = _rewrite(_ENROLLMENT, destination)
    assert result.returncode == 0, result.stderr
    rewritten = destination.read_text()
    assert rewritten.count('install-image-fixture.py" install --output-proof') == 1
    assert rewritten.count('install-image-fixture.py" review --output-proof') == 1
    assert rewritten.count("--signable-owner-keys --target-role-proof") == 1
    assert (
        rewritten.index("bootstrap_recovery_policy stage")
        < rewritten.index('install-image-fixture.py" install --output-proof')
        < rewritten.index("collect-preview --candidate-sha256")
    )
    assert rewritten.index("bootstrap_recovery_policy release") < rewritten.index(
        "--signable-owner-keys --target-role-proof"
    )
    assert "install-enroll-seed.sha256" not in rewritten
    assert "direct-queued-seed.sha256" in rewritten
    assert 'sha256sum "$0"' not in rewritten
    assert "systemctl poweroff" not in rewritten
    assert 'umount "$mount"' not in rewritten
    assert 'mount --read-only "$device" "$mount"' not in rewritten
    assert "mount=/run/omarchy-privilege-lab-direct-seed" in rewritten
    assert 'mountpoint -q "$mount"' in rewritten
    assert hashlib.sha256(_ENROLLMENT.read_bytes()).digest() == before
    assert (
        subprocess.run(
            ("/usr/bin/bash", "-n", str(destination)), check=False
        ).returncode
        == 0
    )


def test_postcommit_enrollment_opts_in_sleep_before_inventory_capture(
    tmp_path: Path,
) -> None:
    (tmp_path / ".nobackup").touch()
    destination = tmp_path / "enrollment.sh"
    result = _rewrite(_ENROLLMENT, destination, case="frontend-postcommit-loss")
    assert result.returncode == 0, result.stderr
    rewritten = destination.read_text()
    install = 'install-image-fixture.py" install --output-proof --postcommit-proof'
    review = 'install-image-fixture.py" review --output-proof --postcommit-proof'
    assert rewritten.count(install) == 1
    assert rewritten.count(review) == 1
    assert (
        rewritten.index(install)
        < rewritten.index("collect-preview --candidate-sha256")
        < rewritten.index(review)
    )


def test_output_fixture_capture_precedes_enrollment() -> None:
    """Policy capture must follow the retained root filesystem observation."""
    wrapper = _WRAPPER.read_text()
    capture = '/usr/bin/python3 -B -I "$mount/direct-queued-output-fixture.py"'
    assert (
        wrapper.index("test ! -e /root/omarchy-privilege-output-proof/absent")
        < wrapper.index(capture)
        < wrapper.index('\n\tdirect_prepare_enrollment "$proof_case"\n')
    )
    assert (
        "install --owner root --group root --mode 0644 "
        '"$mount/direct-queued-output-fixture.py" '
        '"$runtime/direct-queued-output-fixture.py"'
    ) in wrapper
    collector = (_ROOT / "privilege/lab/direct-queued-run.sh").read_text()
    scripts = collector.split("local -a seed_scripts=(", 1)[1].split(")", 1)[0]
    assert scripts.split().count("direct-queued-output-fixture.py") == 1


def _emit_report_frames(
    *, tmp_path: Path, frames: str, failure: str = ""
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run the guest frame emission boundary with its status-manager call observed."""
    commands = tmp_path / "commands"
    commands.mkdir()
    trace = tmp_path / "trace"
    frames_path = tmp_path / "report.frames"
    frames_path.write_text(frames, encoding="ascii")
    busctl = commands / "busctl"
    busctl.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "printf 'busctl' >>\"$DIRECT_EMIT_TRACE\"\n"
        'for argument in "$@"; do printf \' <%s>\' "$argument" >>"$DIRECT_EMIT_TRACE"; done\n'
        "printf '\\n' >>\"$DIRECT_EMIT_TRACE\"\n"
        "last=${!#}\n"
        'case "${DIRECT_EMIT_FAILURE:-}:$last" in\n'
        "  disable:no | reset:) exit 71 ;;\n"
        "esac\n",
        encoding="ascii",
    )
    busctl.chmod(0o700)
    environment = os.environ.copy()
    environment.update(
        {
            "DIRECT_EMIT_FAILURE": failure,
            "DIRECT_EMIT_TRACE": str(trace),
            "PATH": f"{commands}:/usr/bin:/bin",
        }
    )
    result = subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; exec 3>>"$2"; direct_emit_report_frames "$3" >&3',
            "emit-report-frames-test",
            str(_WRAPPER),
            str(trace),
            str(frames_path),
        ),
        capture_output=True,
        check=False,
        env=environment,
        text=True,
        timeout=5,
    )
    return result, trace.read_text(encoding="ascii")


def test_guest_report_frames_leave_status_disabled_for_shutdown(
    tmp_path: Path,
) -> None:
    """Status remains disabled while journal forwarding and shutdown finish."""
    (tmp_path / ".nobackup").touch()
    result, trace = _emit_report_frames(
        tmp_path=tmp_path,
        frames=_REPORT_FRAMES,
    )

    assert result.returncode == 0, result.stderr
    assert trace == (
        "busctl <call> <org.freedesktop.systemd1> </org/freedesktop/systemd1> "
        "<org.freedesktop.systemd1.Manager> <SetShowStatus> <s> <no>\n"
        "OMARCHY_PRIVILEGE_LAB handoff_observer_log_begin bytes=0 chunks=0 sha256="
        + _FRAME_DIGEST
        + "\nOMARCHY_PRIVILEGE_LAB handoff_observer_log_end\n"
        "OMARCHY_PRIVILEGE_LAB handoff_observer_log_sha256=" + _FRAME_DIGEST + "\n"
    )


@pytest.mark.parametrize(
    ("failure", "expected_trace"),
    [
        (
            "disable",
            "busctl <call> <org.freedesktop.systemd1> </org/freedesktop/systemd1> "
            "<org.freedesktop.systemd1.Manager> <SetShowStatus> <s> <no>\n",
        ),
    ],
)
def test_guest_report_frames_fail_when_status_disable_fails(
    tmp_path: Path, failure: str, expected_trace: str
) -> None:
    """A status disable failure leaves the caller with a nonzero result."""
    (tmp_path / ".nobackup").touch()
    result, trace = _emit_report_frames(
        tmp_path=tmp_path,
        frames=_REPORT_FRAMES,
        failure=failure,
    )

    assert result.returncode == 71
    assert result.stdout == ""
    assert trace == expected_trace


@pytest.mark.parametrize(
    "mutation", ["missing-install", "duplicate-plan", "identity-drift"]
)
def test_direct_enrollment_refuses_drift_without_replacing_output(
    tmp_path: Path, mutation: str
) -> None:
    (tmp_path / ".nobackup").touch()
    original = _ENROLLMENT.read_text()
    install = '    /usr/bin/python3 -I "$mount/install-image-fixture.py" install\n'
    plan = next(
        line for line in original.splitlines(keepends=True) if "    plan_sha=" in line
    )
    if mutation == "missing-install":
        changed = original.replace(install, "", 1)
    elif mutation == "duplicate-plan":
        changed = original.replace(plan, plan + plan, 1)
    else:
        changed = original.replace('sha256sum "$0"', 'sha256sum "$mount/other.sh"', 1)
    source = tmp_path / "drift.sh"
    source.write_text(changed)
    destination = tmp_path / "enrollment.sh"
    destination.write_text("preserve this prior artifact\n")
    result = _rewrite(source, destination)
    assert result.returncode != 0
    assert destination.read_text() == "preserve this prior artifact\n"
