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


def _rewrite(source: Path, destination: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; direct_rewrite_enrollment "$2" "$3"',
            "rewrite-test",
            str(_WRAPPER),
            str(source),
            str(destination),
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
    assert rewritten.count('--signable-owner-keys --target-role-proof') == 1
    assert rewritten.index("bootstrap_recovery_policy stage") < rewritten.index(
        'install-image-fixture.py" install --output-proof'
    ) < rewritten.index("collect --candidate-sha256")
    assert rewritten.index("bootstrap_recovery_policy release") < rewritten.index(
        '--signable-owner-keys --target-role-proof'
    )
    assert "install-enroll-seed.sha256" not in rewritten
    assert "direct-queued-seed.sha256" in rewritten
    assert 'sha256sum "$0"' not in rewritten
    assert "systemctl poweroff" not in rewritten
    assert 'umount "$mount"' not in rewritten
    assert 'mount --read-only "$device" "$mount"' not in rewritten
    assert 'mount=/run/omarchy-privilege-lab-direct-seed' in rewritten
    assert 'mountpoint -q "$mount"' in rewritten
    assert hashlib.sha256(_ENROLLMENT.read_bytes()).digest() == before
    assert subprocess.run(
        ("/usr/bin/bash", "-n", str(destination)), check=False
    ).returncode == 0


@pytest.mark.parametrize(
    "mutation", ["missing-install", "duplicate-plan", "identity-drift"]
)
def test_direct_enrollment_refuses_drift_without_replacing_output(
    tmp_path: Path, mutation: str
) -> None:
    (tmp_path / ".nobackup").touch()
    original = _ENROLLMENT.read_text()
    install = '    /usr/bin/python3 -I "$mount/install-image-fixture.py" install\n'
    plan = next(line for line in original.splitlines(keepends=True) if "    plan_sha=" in line)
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
