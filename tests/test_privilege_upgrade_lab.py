"""Unprivileged refusal and exact-byte tests; these never boot a guest."""

from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "privilege/lab"
PUBLIC = ROOT / ".privilege-build/root-upgrade-legacy-main-public"


@pytest.fixture
def fixture() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "upgrade_lab_fixture", LAB / "upgrade-fixture.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_bash(
    script: str, *arguments: str, opt_in: bool = False
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script, "upgrade-test", *arguments],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
        env={
            "PATH": os.environ["PATH"],
            "OMARCHY_PRIVILEGE_LAB": "1" if opt_in else "0",
        },
    )


def test_host_requires_explicit_opt_in() -> None:
    result = run_bash('exec bash "$1"', str(LAB / "upgrade-run.sh"))
    assert result.returncode == 69


def test_full_upgrade_refuses_before_any_attempt(tmp_path: Path) -> None:
    before = sorted(tmp_path.iterdir())
    result = run_bash(
        'exec bash "$1" full-upgrade "$2" a "$2" b "$2" "$2" c "$2"',
        str(LAB / "upgrade-run.sh"),
        str(tmp_path),
        opt_in=True,
    )
    assert result.returncode == 69
    assert "authenticated native UpgradePlan" in result.stderr
    assert sorted(tmp_path.iterdir()) == before


def test_source_order_mode_requires_pinned_approval_before_any_attempt(
    tmp_path: Path,
) -> None:
    """The source-order case is a full-upgrade path, never a host-side shortcut."""
    before = sorted(tmp_path.iterdir())
    result = run_bash(
        'exec bash "$1" full-upgrade-source-order "$2" a "$2" b "$2" "$2" c "$2"',
        str(LAB / "upgrade-run.sh"),
        str(tmp_path),
        opt_in=True,
    )
    assert result.returncode == 69
    assert "authenticated native UpgradePlan" in result.stderr
    assert sorted(tmp_path.iterdir()) == before


def test_disabled_mode_requires_pinned_approval_before_any_attempt(
    tmp_path: Path,
) -> None:
    before = sorted(tmp_path.iterdir())
    result = run_bash(
        'exec bash "$1" full-upgrade-disabled "$2" a "$2" b "$2" "$2" c "$2"',
        str(LAB / "upgrade-run.sh"),
        str(tmp_path),
        opt_in=True,
    )
    assert result.returncode == 69
    assert "authenticated native UpgradePlan" in result.stderr
    assert sorted(tmp_path.iterdir()) == before


@pytest.mark.parametrize(
    "prefix", ["", "[   12.123456] omarchy-privilege-lab-guest[375]: "]
)
def test_disabled_guest_evidence_requires_one_real_settlement_frame(
    tmp_path: Path, prefix: str
) -> None:
    serial = tmp_path / "serial.log"
    frame = (
        "OMARCHY_UPGRADE initial_mode=disabled broker_pid=42 "
        "epoch_before=1 epoch_after=2 active_committed_jobs=0 old_helper=disable"
    )
    serial.write_text(
        "unrelated boot output\n"
        + prefix
        + frame
        + "\r\n"
    )
    result = run_bash(
        'source "$1"; upgrade_validate_disabled_state "$2" "$3"',
        str(LAB / "upgrade-run.sh"),
        str(serial),
        "3",
    )
    assert result.returncode == 0, result.stderr


def test_disabled_guest_precondition_refuses_host_before_any_state_change(
    tmp_path: Path,
) -> None:
    seed = tmp_path / "seed"
    seed.mkdir()
    marker = seed / "initial-mode"
    marker.write_text("disabled\n")
    result = run_bash(
        'source "$1"; upgrade_apply_initial_mode "$2"',
        str(LAB / "upgrade-guest.sh"),
        str(seed),
    )
    assert result.returncode != 0
    assert "OMARCHY_UPGRADE initial_mode=" not in result.stdout
    assert marker.read_text() == "disabled\n"
    assert sorted(path.name for path in seed.iterdir()) == ["initial-mode"]


def test_normal_guest_precondition_does_not_invoke_legacy_disable(
    tmp_path: Path,
) -> None:
    seed = tmp_path / "seed"
    seed.mkdir()
    result = run_bash(
        'source "$1"; upgrade_apply_initial_mode "$2"',
        str(LAB / "upgrade-guest.sh"),
        str(seed),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert list(seed.iterdir()) == []


@pytest.mark.parametrize(
    ("replacement", "generation"),
    [
        ("", "3"),
        ("{frame}\n{frame}", "3"),
        ("untrusted: {frame}", "3"),
        ("{frame} trailing", "3"),
        ("{frame}", "2"),
        ("{frame}", "03"),
        ("{frame}", "9223372036854775807"),
    ],
)
def test_disabled_guest_evidence_rejects_missing_ambiguous_or_stale_target(
    tmp_path: Path, replacement: str, generation: str
) -> None:
    frame = (
        "OMARCHY_UPGRADE initial_mode=disabled broker_pid=42 "
        "epoch_before=1 epoch_after=2 active_committed_jobs=0 old_helper=disable"
    )
    serial = tmp_path / "serial.log"
    serial.write_text(replacement.format(frame=frame) + "\n")
    result = run_bash(
        'source "$1"; upgrade_validate_disabled_state "$2" "$3"',
        str(LAB / "upgrade-run.sh"),
        str(serial),
        generation,
    )
    assert result.returncode != 0
    assert "disabled-state evidence:" in result.stderr


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("broker_pid=42", "broker_pid=0"),
        ("broker_pid=42", "broker_pid=042"),
        ("epoch_before=1", "epoch_before=01"),
        ("epoch_after=2", "epoch_after=1"),
        ("epoch_after=2", "epoch_after=3"),
        ("active_committed_jobs=0", "active_committed_jobs=1"),
        ("old_helper=disable", "old_helper=maintenance"),
    ],
)
def test_disabled_guest_evidence_rejects_wrong_native_observations(
    tmp_path: Path, original: str, replacement: str
) -> None:
    frame = (
        "OMARCHY_UPGRADE initial_mode=disabled broker_pid=42 "
        "epoch_before=1 epoch_after=2 active_committed_jobs=0 old_helper=disable"
    )
    serial = tmp_path / "serial.log"
    serial.write_text(frame.replace(original, replacement) + "\n")
    result = run_bash(
        'source "$1"; upgrade_validate_disabled_state "$2" "$3"',
        str(LAB / "upgrade-run.sh"),
        str(serial),
        "3",
    )
    assert result.returncode != 0
    assert "disabled-state evidence:" in result.stderr


def test_guest_refuses_without_host_mutation() -> None:
    result = run_bash('exec bash "$1"', str(LAB / "upgrade-guest.sh"))
    assert result.returncode != 0
    assert "OMARCHY_UPGRADE guest_exit" not in result.stdout


def test_python_full_upgrade_reports_missing_interface(
    fixture: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert fixture.main(["full-upgrade"]) == 1
    assert "target/target-manifest.json" in capsys.readouterr().err


def test_inventory_pin_and_canonical_order(fixture: ModuleType) -> None:
    raw = b"version=1\nartifact=alpha|/usr/bin/alpha|absent|0|0|0000|-\n"
    parsed = fixture.inventory(raw, fixture.digest(raw))
    assert len(parsed) == 1
    assert parsed[0].present is False
    with pytest.raises(ValueError, match="digest"):
        fixture.inventory(raw)
    for bad in (
        raw + raw.split(b"\n", 1)[1],
        raw.replace(b"0000", b"0755"),
        raw.replace(b"/usr/bin/alpha", b"/usr/bin/../etc/passwd"),
        raw.replace(b"absent", b"unknown"),
        raw.rstrip(b"\n"),
    ):
        with pytest.raises(ValueError):
            fixture.inventory(bad, fixture.digest(bad))


def test_regular_read_refuses_symlink_hardlink_and_oversize(
    fixture: ModuleType, tmp_path: Path
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"abc")
    with pytest.raises(ValueError, match="oversized"):
        fixture.read_regular(source, 2)
    link = tmp_path / "link"
    link.symlink_to(source)
    with pytest.raises(OSError):
        fixture.read_regular(link)
    link.unlink()
    link.hardlink_to(source)
    with pytest.raises(ValueError, match="unsafe"):
        fixture.read_regular(source)


def test_candidate_rejects_undeclared_bytes_and_unsafe_mode(
    fixture: ModuleType, tmp_path: Path
) -> None:
    payload = tmp_path / "payload"
    payload.write_bytes(b"measured")
    # Candidate staging permissions differ from the declared installed permissions.
    payload.chmod(0o600)
    manifest: dict[str, object] = {
        "version": 1,
        "proof_provider": False,
        "state": "inactive-unavailable",
        "artifacts": {
            "role": {
                "path": "payload",
                "sha256": fixture.digest(b"measured"),
                "mode": 0o644,
            }
        },
    }
    contents = fixture.canonical(manifest)
    (tmp_path / "manifest.json").write_bytes(contents)
    pin = fixture.digest(contents)
    fixture.candidate_artifacts(tmp_path, pin)
    payload.chmod(0o666)
    with pytest.raises(ValueError, match="changed"):
        fixture.candidate_artifacts(tmp_path, pin)
    payload.chmod(0o644)
    (tmp_path / "private-key").write_bytes(b"undeclared")
    with pytest.raises(ValueError, match="undeclared"):
        fixture.candidate_artifacts(tmp_path, pin)


def test_pinned_capture_and_legacy_overlay(fixture: ModuleType, tmp_path: Path) -> None:
    if not PUBLIC.is_dir():
        pytest.skip("exact public legacy capture is a coordinator-provided local input")
    records = fixture.validate_fixture(PUBLIC)
    current = tmp_path / "current"
    current.mkdir()
    artifacts: dict[str, object] = {}
    for item in records:
        path = current / item.role
        path.write_bytes(b"current candidate bytes")
        path.chmod(0o755)
        artifacts[item.role] = {
            "path": item.role,
            "payload": str(item.destination),
            "sha256": fixture.digest(path.read_bytes()),
            "mode": 0o755,
            "owner": "root",
        }
    manifest = fixture.canonical(
        {
            "version": 1,
            "proof_provider": False,
            "state": "inactive-unavailable",
            "unavailable_roles": ["policy_snapshot"],
            "required_local_inputs": ["guest policy snapshot"],
            "artifacts": artifacts,
        }
    )
    (current / "manifest.json").write_bytes(manifest)
    output = tmp_path / "legacy"
    pin = fixture.legacy_candidate(current, fixture.digest(manifest), PUBLIC, output)
    fixture.candidate_artifacts(output, pin)
    checked = subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            str(output / "root_lifecycle_executor"),
            "check",
            "--candidate",
            str(output),
            "--manifest-sha256",
            pin,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert checked.returncode == 0, checked.stderr
    converted = json.loads((output / "manifest.json").read_bytes())
    for item in records:
        expected = (
            (PUBLIC / item.role).read_bytes()
            if item.present
            else b"current candidate bytes"
        )
        assert (output / item.role).read_bytes() == expected
        if item.present:
            assert converted["artifacts"][item.role]["mode"] == item.mode
    with pytest.raises(ValueError, match="exists"):
        fixture.legacy_candidate(current, fixture.digest(manifest), PUBLIC, output)


def test_legacy_plan_preserves_route_and_grant_bytes(
    fixture: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fixture, "require_guest", lambda: None)
    monkeypatch.setattr(fixture, "STAGING", tmp_path)
    public: dict[str, object] = {
        "version": 3,
        "policy_generation": 1,
        "routes": [{"route_id": "fixed", "grants": ["original"]}],
        "keys": ["original-key"],
    }
    public_bytes = fixture.canonical(public)
    candidate = "a" * 64
    plan: dict[str, object] = {
        "candidate_sha256": candidate,
        "public_enrollment_sha256": fixture.digest(public_bytes),
        "seat_inbox_configuration_sha256": "b" * 64,
        "owner_handles": {"0406": "unchanged"},
    }
    contents = fixture.canonical(plan)
    original = fixture.digest(contents)
    source = tmp_path / "enrollment/main" / original
    source.mkdir(parents=True)
    (source / "plan.json").write_bytes(contents)
    (source / "public-enrollment-v2.json").write_bytes(public_bytes)
    for name in (
        "administrator-enrollment-v1",
        "root-policy-v1.json",
        "owner-0406",
        "owner-0407",
    ):
        (source / name).write_bytes(name.encode())
    converted_sha = fixture.legacy_plan(candidate, original)
    output = source.parent / converted_sha
    converted_public = json.loads((output / "public-enrollment-v2.json").read_bytes())
    assert converted_public == {
        key: value
        for key, value in public.items()
        if key not in {"version", "policy_generation"}
    } | {"version": 2}
    converted_plan = json.loads((output / "plan.json").read_bytes())
    assert "seat_inbox_configuration_sha256" not in converted_plan
    assert converted_plan["owner_handles"] == plan["owner_handles"]
    assert fixture.digest((output / "plan.json").read_bytes()) == converted_sha
    assert (source / "public-enrollment-v2.json").read_bytes() == public_bytes


def test_qemu_arguments_have_no_network_usb_or_forwarding(tmp_path: Path) -> None:
    result = run_bash(
        'source "$1/direct-queued-run.sh"; direct_build_qemu_arguments "$2/root" "$2/data" "$2/seed" "$2/serial" tcg; printf "%s\\n" "${direct_qemu_args[@]}"',
        str(LAB),
        str(tmp_path),
    )
    assert result.returncode == 0
    assert "q35,usb=off" in result.stdout
    assert "-nic\nnone\n" in result.stdout
    assert "PrivilegeLab" in result.stdout
    assert not any(
        value in result.stdout for value in ("virtfs", "hostfwd", "usb-host", "-netdev")
    )


def observation(fixture: ModuleType) -> dict[str, object]:
    state = dict.fromkeys(fixture.PRESERVED_PATHS, "e" * 64)
    state["/var/lib/omarchy-privilege/profile-epoch"] = fixture.digest(b"1\n")
    record = "lock:\t1: OFDLCK ADVISORY WRITE -1 08:01:1234 0 EOF"
    return {
        "version": 1,
        "case": "legacy-compatibility",
        "accepted": False,
        "source_manifest_sha256": "a" * 64,
        "seed_manifest_sha256": "b" * 64,
        "legacy_candidate_sha256": "c" * 64,
        "current_candidate_sha256": "d" * 64,
        "legacy_inventory_sha256": fixture.INVENTORY_SHA256,
        "authentication_settlement_proven": False,
        "upgrade_proven": False,
        "native_acknowledgement_proven": False,
        "pmnt": {
            "active_committed_jobs": 0,
            "admission_closed": True,
            "scopes_closed": True,
        },
        "outcomes_entries": ["outcomes.lock"],
        "outcomes_entries_before": ["outcomes.lock"],
        "broker_pid": 37,
        "broker_start": "123",
        "broker_start_after": "123",
        "outcomes_lock_device": os.makedev(8, 1),
        "outcomes_lock_inode": 1234,
        "outcomes_lock_record": record,
        "outcomes_lock_after_device": os.makedev(8, 1),
        "outcomes_lock_after_inode": 1234,
        "outcomes_lock_after_record": record,
        "profile_epoch": "1",
        "profile_epoch_after": "1",
        "preserved_state_sha256": state,
        "preserved_state_after_sha256": dict(state),
        "limitations": list(fixture.LIMITATIONS),
    }


def test_report_requires_every_field_and_rejects_unknown_fields(
    fixture: ModuleType, tmp_path: Path
) -> None:
    report = observation(fixture)
    path = tmp_path / "report.json"
    path.write_bytes(fixture.canonical(report))
    fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)
    for key in report:
        missing = {field: value for field, value in report.items() if field != key}
        path.write_bytes(fixture.canonical(missing))
        with pytest.raises(ValueError, match="report binding"):
            fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)
    path.write_bytes(fixture.canonical(report | {"fake_native_settlement": True}))
    with pytest.raises(ValueError, match="report binding"):
        fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", True),
        ("version", 1.0),
        ("accepted", 0),
        ("accepted", True),
        ("authentication_settlement_proven", 0),
        ("upgrade_proven", 0),
        ("native_acknowledgement_proven", 0),
        ("broker_pid", True),
        ("broker_pid", 1),
        ("broker_pid", -1),
        ("broker_pid", 1 << 31),
        ("broker_start", 123),
        ("broker_start", "0"),
        ("broker_start", "01"),
        ("broker_start", str(1 << 64)),
        ("profile_epoch", True),
        ("profile_epoch", 1),
        ("profile_epoch", "0"),
        ("profile_epoch", "01"),
        ("profile_epoch", str((1 << 63) - 1)),
        ("outcomes_lock_device", True),
        ("outcomes_lock_device", -1),
        ("outcomes_lock_device", 1 << 64),
        ("outcomes_lock_inode", False),
        ("outcomes_lock_inode", 0),
        ("outcomes_lock_inode", 1 << 64),
        ("source_manifest_sha256", "e" * 64),
        ("seed_manifest_sha256", 0),
        ("legacy_candidate_sha256", "C" * 64),
        ("current_candidate_sha256", "d" * 63),
        ("legacy_inventory_sha256", "770b142d"),
        ("broker_start_after", "124"),
        ("profile_epoch_after", "2"),
        ("outcomes_lock_after_inode", 1235),
        ("outcomes_entries_before", []),
        ("preserved_state_sha256", {}),
        ("preserved_state_after_sha256", {}),
        ("limitations", []),
    ],
)
def test_report_rejects_invalid_types_identities_and_changed_state(
    fixture: ModuleType,
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    path = tmp_path / "report.json"
    changed = observation(fixture) | {field: value}
    paired = {
        "broker_start": "broker_start_after",
        "profile_epoch": "profile_epoch_after",
        "outcomes_lock_device": "outcomes_lock_after_device",
        "outcomes_lock_inode": "outcomes_lock_after_inode",
        "preserved_state_sha256": "preserved_state_after_sha256",
    }
    if field in paired:
        changed[paired[field]] = value
    path.write_bytes(fixture.canonical(changed))
    with pytest.raises(ValueError, match="report binding"):
        fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


@pytest.mark.parametrize(
    "pmnt",
    [
        {
            "active_committed_jobs": False,
            "admission_closed": True,
            "scopes_closed": True,
        },
        {"active_committed_jobs": 0.0, "admission_closed": True, "scopes_closed": True},
        {"active_committed_jobs": 1, "admission_closed": True, "scopes_closed": True},
        {"active_committed_jobs": 0, "admission_closed": 1, "scopes_closed": True},
        {"active_committed_jobs": 0, "admission_closed": True, "scopes_closed": 1},
        {"active_committed_jobs": 0, "admission_closed": True, "scopes_closed": False},
        {"error": "unavailable"},
        {},
        {"settlement": "complete", "active_committed_jobs": 0},
    ],
)
def test_report_rejects_refused_or_non_native_pmnt(
    fixture: ModuleType, tmp_path: Path, pmnt: dict[str, object]
) -> None:
    path = tmp_path / "report.json"
    path.write_bytes(fixture.canonical(observation(fixture) | {"pmnt": pmnt}))
    with pytest.raises(ValueError, match="report binding"):
        fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


@pytest.mark.parametrize(
    "record",
    [
        "",
        "original lock observed",
        "lock: 1: POSIX ADVISORY WRITE -1 08:01:1234 0 EOF",
        "lock: 1: OFDLCK ADVISORY READ -1 08:01:1234 0 EOF",
        "lock: 1: OFDLCK ADVISORY WRITE 37 08:01:1234 0 EOF",
        "lock: 1: OFDLCK ADVISORY WRITE -1 08:02:1234 0 EOF",
        "lock: 1: OFDLCK ADVISORY WRITE -1 08:01:1235 0 EOF",
        "lock: 1: OFDLCK ADVISORY WRITE -1 08:01:1234 0 10",
        "lock: 1: OFDLCK ADVISORY WRITE -1 08:01:1234 0 EOF\n",
        f"lock: {1 << 64}: OFDLCK ADVISORY WRITE -1 08:01:1234 0 EOF",
    ],
)
def test_report_requires_matching_native_whole_file_ofd_record(
    fixture: ModuleType, tmp_path: Path, record: str
) -> None:
    path = tmp_path / "report.json"
    path.write_bytes(
        fixture.canonical(
            observation(fixture)
            | {"outcomes_lock_record": record, "outcomes_lock_after_record": record}
        )
    )
    with pytest.raises(ValueError, match="report binding"):
        fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


def test_report_checks_complete_preserved_maps_and_epoch_bytes(
    fixture: ModuleType, tmp_path: Path
) -> None:
    path = tmp_path / "report.json"
    for changed in (
        dict.fromkeys(fixture.PRESERVED_PATHS, "invalid hash"),
        dict.fromkeys(fixture.PRESERVED_PATHS, False),
        dict.fromkeys(fixture.PRESERVED_PATHS, "e" * 64),
        dict.fromkeys(fixture.PRESERVED_PATHS[:-1], "e" * 64),
        dict.fromkeys((*fixture.PRESERVED_PATHS, "/unknown/path"), "e" * 64),
    ):
        report = observation(fixture) | {
            "preserved_state_sha256": changed,
            "preserved_state_after_sha256": changed,
        }
        path.write_bytes(fixture.canonical(report))
        with pytest.raises(ValueError, match="report binding"):
            fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


def test_report_rejects_duplicate_keys_and_non_json_numbers(
    fixture: ModuleType, tmp_path: Path
) -> None:
    path = tmp_path / "report.json"
    original = fixture.canonical(observation(fixture))
    for malformed in (
        original.rstrip()[:-1] + b',"version":1}\n',
        original.replace(b'"version":1', b'"version":NaN'),
    ):
        path.write_bytes(malformed)
        with pytest.raises(ValueError):
            fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


def test_pinned_fixture_rejects_changed_bytes_and_false_absence(
    fixture: ModuleType, tmp_path: Path
) -> None:
    if not PUBLIC.is_dir():
        pytest.skip("exact public legacy capture is a coordinator-provided local input")
    records = fixture.validate_fixture(PUBLIC)
    for name in ("inventory", "capture.json"):
        (tmp_path / name).write_bytes((PUBLIC / name).read_bytes())
    for item in records:
        if item.present:
            (tmp_path / item.role).write_bytes((PUBLIC / item.role).read_bytes())
    present = next(item for item in records if item.present)
    (tmp_path / present.role).write_bytes(b"recompiled guessed legacy binary")
    with pytest.raises(ValueError, match="captured bytes changed"):
        fixture.validate_fixture(tmp_path)
    (tmp_path / present.role).write_bytes((PUBLIC / present.role).read_bytes())
    absent = next(item for item in records if not item.present)
    (tmp_path / absent.role).write_bytes(b"substituted new role")
    with pytest.raises(ValueError, match="recorded absence"):
        fixture.validate_fixture(tmp_path)


def snapshot_inputs(tmp_path: Path) -> tuple[Path, bytes]:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / ".nobackup").touch()
    lab = snapshot / "privilege/lab"
    lab.mkdir(parents=True)
    names = (
        "upgrade-run.sh",
        "direct-queued-run.sh",
        "upgrade-guest.sh",
        "upgrade-fixture.py",
        "upgrade-source-order.py",
        "install-enroll-guest.sh",
        "install-enroll-fixture.py",
        "install-image-fixture.py",
        "activation-handoff-log.py",
    )
    for name in names:
        contents = (
            (LAB / name).read_bytes()
            if name == "upgrade-run.sh"
            else b"# source input\n"
        )
        (lab / name).write_bytes(contents)
    (lab / "direct-queued-run.sh").write_text(': >"${UPGRADE_TEST_MARKER:?}"\n')
    environment = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    for arguments in (("init", "--quiet"), ("add", "--all")):
        subprocess.run(
            ["/usr/bin/git", "-C", str(snapshot), *arguments],
            check=True,
            capture_output=True,
            env=environment,
        )
    # The test indexes temporary inputs; it creates no commit.
    paths = subprocess.run(
        ["/usr/bin/git", "-C", str(snapshot), "ls-files", "-z"],
        check=True,
        capture_output=True,
        env=environment,
    ).stdout.split(b"\0")[:-1]
    manifest = subprocess.run(
        [b"/usr/bin/sha256sum", b"--", *paths],
        cwd=snapshot,
        check=True,
        capture_output=True,
    ).stdout
    return snapshot, manifest


def test_source_pin_verified_without_executing_snapshot(
    fixture: ModuleType, tmp_path: Path
) -> None:
    snapshot, manifest = snapshot_inputs(tmp_path)
    result = run_bash(
        'source "$1"; upgrade_source_manifest "$2" "$3"',
        str(LAB / "upgrade-run.sh"),
        str(snapshot),
        fixture.digest(manifest),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.encode() == manifest
    # An untracked source addition is part of the complete manifest and invalidates the pin.
    (snapshot / "extra-source.py").write_text("raise SystemExit(99)\n")
    changed = run_bash(
        'source "$1"; upgrade_source_manifest "$2" "$3"',
        str(LAB / "upgrade-run.sh"),
        str(snapshot),
        fixture.digest(manifest),
    )
    assert changed.returncode == 65
    assert "source manifest SHA256 mismatch" in changed.stderr


def test_wrong_source_pin_refuses_before_snapshot_code_or_attempts(
    tmp_path: Path,
) -> None:
    snapshot, _ = snapshot_inputs(tmp_path)
    marker = tmp_path / "sourced-marker"
    attempts = tmp_path / "attempts"
    result = run_bash(
        'export UPGRADE_TEST_MARKER="$3"; exec bash "$1" legacy-compatibility "$2" "$5" "$2" "$5" "$2" "$2" "$5" "$4"',
        str(LAB / "upgrade-run.sh"),
        str(snapshot),
        str(marker),
        str(attempts),
        "a" * 64,
        opt_in=True,
    )
    assert result.returncode == 65
    assert "source manifest SHA256 mismatch" in result.stderr
    assert not marker.exists()
    assert not attempts.exists()


def test_real_encoder_guest_prefix_and_serial_decoder_roundtrip(tmp_path: Path) -> None:
    payload = b'{"unit_transport_only":true,"accepted":false}\n'
    source, frames, serial = (
        tmp_path / name for name in ("source.json", "frames", "serial.log")
    )
    source.write_bytes(payload)
    subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            str(LAB / "activation-handoff-log.py"),
            "encode",
            str(source),
            str(frames),
        ],
        check=True,
        capture_output=True,
    )
    emitted = run_bash(
        'source "$1"; upgrade_emit_frames "$2"',
        str(LAB / "upgrade-guest.sh"),
        str(frames),
    )
    assert emitted.returncode == 0, emitted.stderr
    lines = emitted.stdout.splitlines()
    assert lines
    assert all(
        line.startswith("OMARCHY_PRIVILEGE_LAB handoff_observer_") for line in lines
    )
    journal = "[1.0] omarchy-privilege-lab-guest[37]: "
    serial.write_text(
        journal
        + "OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        + "".join(journal + line + "\n" for line in lines)
    )
    decoded = subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            str(LAB / "activation-handoff-log.py"),
            "decode",
            str(serial),
        ],
        check=False,
        capture_output=True,
    )
    assert decoded.returncode == 0, decoded.stderr
    assert decoded.stdout == payload
    serial.write_text(
        serial.read_text().replace("OMARCHY_PRIVILEGE_LAB handoff", "handoff")
    )
    rejected = subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            str(LAB / "activation-handoff-log.py"),
            "decode",
            str(serial),
        ],
        check=False,
        capture_output=True,
    )
    assert rejected.returncode != 0


def test_serial_collector_allows_disposable_disk_larger_than_32_mib(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Host collector IO test only; this is not guest acceptance."""
    disk = tmp_path / "disk-overlay"
    serial = tmp_path / "serial.log"
    status = fixture.collect_serial(
        serial,
        [
            sys.executable,
            "-c",
            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'd'*(40*1024*1024));print('serial complete')",
            str(disk),
        ],
    )
    assert status == 0
    assert disk.stat().st_size == 40 * 1024 * 1024
    assert serial.read_bytes() == b"serial complete\n"


def test_serial_collector_caps_only_serial_and_kills_term_ignoring_writer(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Host collector IO test only; no QEMU or native evidence is involved."""
    serial = tmp_path / "serial.log"
    pid_file = tmp_path / "child.pid"
    started = time.monotonic()
    status = fixture.collect_serial(
        serial,
        [
            sys.executable,
            "-c",
            "import os,pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));sys.stdout.buffer.write(b's'*(16*1024*1024+1));sys.stdout.flush();time.sleep(60)",
            str(pid_file),
        ],
        kill_after=0.1,
    )
    assert status == 65
    assert serial.stat().st_size == 16 * 1024 * 1024
    assert time.monotonic() - started < 5
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


def test_serial_collector_timeout_kills_term_ignoring_child(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Host collector IO test only; no real guest is claimed."""
    serial = tmp_path / "serial.log"
    started = time.monotonic()
    status = fixture.collect_serial(
        serial,
        [
            sys.executable,
            "-c",
            "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print('ready',flush=True);time.sleep(60)",
        ],
        timeout=0.2,
        kill_after=0.1,
    )
    assert status == 124
    assert serial.read_bytes() == b"ready\n"
    assert time.monotonic() - started < 5


def test_upgrade_qemu_routes_serial_to_collector(tmp_path: Path) -> None:
    result = run_bash(
        'source "$1/direct-queued-run.sh"; source "$1/upgrade-run.sh"; upgrade_qemu_arguments "$2/root" "$2/data" "$2/seed" "$2/serial" tcg; printf "%s\\n" "${direct_qemu_args[@]}"',
        str(LAB),
        str(tmp_path),
    )
    assert result.returncode == 0, result.stderr
    assert "-serial\nstdio\n" in result.stdout
    assert "file:" + str(tmp_path / "serial") not in result.stdout


def test_report_requires_equal_valid_preserved_states(
    fixture: ModuleType, tmp_path: Path
) -> None:
    report = observation(fixture)
    after = dict.fromkeys(fixture.PRESERVED_PATHS, "e" * 64)
    after["/var/lib/omarchy-privilege/profile-epoch"] = fixture.digest(b"1\n")
    after["/etc/omarchy-privilege/handles/0406"] = "f" * 64
    report["preserved_state_after_sha256"] = after
    path = tmp_path / "report.json"
    path.write_bytes(fixture.canonical(report))
    with pytest.raises(ValueError, match="changed across PMNT"):
        fixture.validate_report(path, "a" * 64, "b" * 64, "c" * 64, "d" * 64)


def test_unit_copy_current_candidate_preserves_exact_declared_bytes(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Unprivileged IO only; never an installed candidate or guest proof."""
    current = tmp_path / "candidate"
    current.mkdir()
    (current / "program").write_bytes(b"measured native payload")
    (current / "program").chmod(0o600)
    manifest: dict[str, object] = {
        "version": 1,
        "state": "inactive-unavailable",
        "proof_provider": False,
        "artifacts": {
            "native_upgrade_guard": {
                "path": "program",
                "mode": 0o755,
                "owner": "root",
                "payload": "/usr/libexec/omarchy-privilege/privilege-upgrade-guard",
                "sha256": fixture.digest(b"measured native payload"),
            }
        },
    }
    contents = fixture.canonical(manifest)
    (current / "manifest.json").write_bytes(contents)
    output = tmp_path / "copied"
    fixture.copy_candidate(current, fixture.digest(contents), output)
    fixture.candidate_artifacts(output, fixture.digest(contents))
    assert (output / "program").read_bytes() == b"measured native payload"
    assert (output / "manifest.json").read_bytes() == contents
    with pytest.raises(ValueError, match="exists"):
        fixture.copy_candidate(current, fixture.digest(contents), output)


def test_unit_approval_bundle_requires_external_pin_and_exact_companions(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Synthetic approval bytes test parsing only; cannot authorize any real guest."""
    root = tmp_path / "unit-approval"
    root.mkdir()
    (root / "fixtures").mkdir()
    (root / "reports").mkdir()
    source_manifest = b"unit-only fixture manifest\n"
    manifest_sha = fixture.digest(source_manifest)
    report = fixture.canonical(observation(fixture))
    report_sha = fixture.digest(report)
    candidate = "d" * 64
    profile = (
        f"version=1\ninventory_sha256={fixture.INVENTORY_SHA256}\nfixture_sha256={manifest_sha}\nguest_report_sha256={report_sha}\ncandidate_sha256={candidate}\n"
    ).encode()
    profile_sha = fixture.digest(profile)
    (root / f"{fixture.INVENTORY_SHA256}.profile").write_bytes(profile)
    companion = root / "fixtures" / f"{manifest_sha}.manifest"
    companion.write_bytes(source_manifest)
    (root / "reports" / f"{report_sha}.json").write_bytes(report)
    bundle = fixture.approval_bundle(root, profile_sha, candidate)
    assert len(bundle) == 3
    with pytest.raises(ValueError, match="approval"):
        fixture.approval_bundle(root, "0" * 64, candidate)
    with pytest.raises(ValueError, match="approval"):
        fixture.approval_bundle(root, profile_sha, "e" * 64)
    # Even a correctly pinned profile/report pair cannot approve a different candidate.
    different = observation(fixture) | {"current_candidate_sha256": "e" * 64}
    different_bytes = fixture.canonical(different)
    different_sha = fixture.digest(different_bytes)
    (root / "reports" / f"{different_sha}.json").write_bytes(different_bytes)
    rebound_profile = profile.replace(report_sha.encode(), different_sha.encode())
    (root / f"{fixture.INVENTORY_SHA256}.profile").write_bytes(rebound_profile)
    with pytest.raises(ValueError, match=r"approval.*candidate"):
        fixture.approval_bundle(root, fixture.digest(rebound_profile), candidate)
    (root / f"{fixture.INVENTORY_SHA256}.profile").write_bytes(profile)
    companion.write_bytes(b"changed public fixture")
    with pytest.raises(ValueError, match="approval"):
        fixture.approval_bundle(root, profile_sha, candidate)


@pytest.mark.parametrize(
    ("checkpoint", "method", "phase", "reconciliation", "expected"),
    [
        ("artifacts-installed", "_publish", "artifacts-installed", "", True),
        ("artifacts-installed", "_publish", "backed-up", "", False),
        ("native-acknowledged", "acknowledge", "", "acknowledged", True),
        ("native-acknowledged", "acknowledge", "", "prepared", False),
        ("none", "acknowledge", "", "acknowledged", False),
    ],
)
def test_unit_crash_checkpoint_matches_only_finished_production_boundary(
    fixture: ModuleType,
    checkpoint: str,
    method: str,
    phase: str,
    reconciliation: str,
    expected: bool,
) -> None:
    """Decision test only; no native receipt or guest crash proof is minted."""
    assert (
        fixture.checkpoint_matches(checkpoint, method, phase, reconciliation)
        is expected
    )


@pytest.mark.parametrize(
    "arguments",
    [
        ["bootstrap-current", "/unused/candidate", "a" * 64, "/unused/bootstrap.py"],
        ["prepare-full", "a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 40, "f" * 64],
        ["coordinator-run", "a" * 64, "b" * 64, "upgrade", "none"],
        ["full-report", "a" * 64, "b" * 64, "normal", "/unused/before.json"],
    ],
)
def test_full_guest_entrypoints_refuse_host_before_io(
    fixture: ModuleType, arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert fixture.main(arguments) == 1
    assert "refusing outside isolated prepared guest" in capsys.readouterr().err


def test_terminating_collector_kills_and_reaps_term_ignoring_child(
    tmp_path: Path,
) -> None:
    """Host IO regression only; terminates the actual collector, never QEMU."""
    serial = tmp_path / "serial.log"
    child_pid_file = tmp_path / "child.pid"
    launcher = (
        "import importlib.util,pathlib,sys;"
        "spec=importlib.util.spec_from_file_location('collector_under_test',sys.argv[1]);"
        "module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module);"
        "child=[sys.executable,'-c',\"import os,pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));print('ready',flush=True);time.sleep(60)\",sys.argv[3]];"
        "raise SystemExit(module.collect_serial(pathlib.Path(sys.argv[2]),child,kill_after=0.1))"
    )
    collector = subprocess.Popen(
        [
            sys.executable,
            "-B",
            "-c",
            launcher,
            str(LAB / "upgrade-fixture.py"),
            str(serial),
            str(child_pid_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    child_pid: int | None = None
    try:
        deadline = time.monotonic() + 5
        while not child_pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert child_pid_file.exists()
        child_pid = int(child_pid_file.read_text())
        collector.terminate()
        collector.communicate(timeout=5)
        assert collector.returncode == 143
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)
    finally:
        if collector.poll() is None:
            collector.kill()
        if child_pid is not None:
            with suppress(ProcessLookupError):
                os.kill(child_pid, 9)
        collector.communicate(timeout=5)


def test_mock_io_prepare_adapter_passes_shared_generation(
    fixture: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mock IO seam only; this cannot satisfy native or guest acceptance."""
    from types import SimpleNamespace

    candidate = "a" * 64
    contents = b"unit mock plan bytes\n"
    pin = fixture.digest(contents)
    calls: list[dict[str, object]] = []

    def prepare(*arguments: object, **keywords: object) -> object:
        calls.append({"arguments": arguments, **keywords})
        directory = tmp_path / "upgrades/main" / pin
        directory.mkdir(parents=True)
        (directory / "plan").write_bytes(contents)
        return SimpleNamespace(plan_sha256=pin)

    def typed_inputs(*args: object) -> tuple[object, ...]:
        return args

    def decode_mock_plan(_data: bytes) -> SimpleNamespace:
        return SimpleNamespace(
            candidate_sha256=candidate,
            legacy_inventory_sha256=fixture.INVENTORY_SHA256,
            target_generation=9,
        )

    producer = SimpleNamespace(
        ReviewedPolicyInputs=typed_inputs,
        TargetUserRelease=typed_inputs,
        prepare_upgrade_plan=prepare,
    )
    records = SimpleNamespace(decode_plan=decode_mock_plan)
    monkeypatch.setattr(fixture, "require_guest", lambda: None)
    monkeypatch.setattr(fixture, "STAGING", tmp_path)

    def mock_module(_candidate: str, name: str) -> SimpleNamespace:
        return producer if name == "upgrade_plan" else records

    monkeypatch.setattr(fixture, "candidate_module", mock_module)
    assert (
        fixture.prepare_full_plan(
            candidate, "b" * 64, "c" * 64, "d" * 64, "e" * 40, "f" * 64, 9
        )
        == pin
    )
    assert calls == [
        {
            "arguments": (candidate, "main"),
            "reviewed_policy": ("b" * 64, "c" * 64, "d" * 64),
            "target_release": ("e" * 40, "f" * 64),
            "target_generation": 9,
        }
    ]


def test_unit_full_report_requires_native_ack_and_never_grants_acceptance(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Synthetic report transport validation only, never guest acceptance."""
    path = tmp_path / "full.json"
    identity_paths = [
        name
        for name in fixture.PRESERVED_PATHS
        if name.endswith(
            (
                "0406",
                "0407",
                "target-broker-ed25519",
                "seat-broker-ed25519",
                "administrator-enrollment-v1",
            )
        )
    ]
    report: dict[str, object] = {
        "version": 1,
        "case": "full-upgrade",
        "scenario": "normal",
        "accepted": False,
        "source_manifest_sha256": "a" * 64,
        "seed_manifest_sha256": "b" * 64,
        "candidate_sha256": "c" * 64,
        "compatibility_profile_sha256": "d" * 64,
        "legacy_inventory_sha256": fixture.INVENTORY_SHA256,
        "plan_sha256": "e" * 64,
        "journal_sha256": "f" * 64,
        "journal_phase": "acknowledged",
        "ever_acknowledged": True,
        "profile_epoch": "2",
        "modern_settlement_stdout": "settlement=complete active_committed_jobs=0\n",
        "preserved_state": {
            "identities": dict.fromkeys(identity_paths, "a" * 64),
            "documents": {
                "/etc/omarchy-privilege/public-enrollment-v2.json": {},
                "/etc/omarchy-privilege/root-policy-v1.json": {},
            },
            "outcomes": {},
        },
        "verified_native_receipts": [
            {
                "sha256": "a" * 64,
                "operation": "reconcile",
                "proof_kind": "reconciliation",
                "reconciliation": "acknowledged",
                "after_epoch": 2,
                "evidence_sha256": "b" * 64,
            }
        ],
        "limitations": ["synthetic unit transport only"],
    }
    path.write_bytes(fixture.canonical(report))
    fixture.validate_full_report(path, "a" * 64, "b" * 64, "c" * 64, "normal", "d" * 64)
    changes: list[dict[str, object]] = [
        {"accepted": True},
        {"accepted": 0},
        {"ever_acknowledged": 1},
        {"verified_native_receipts": []},
        {
            "verified_native_receipts": [
                {
                    "sha256": "a" * 64,
                    "operation": "reconcile",
                    "proof_kind": "reconciliation",
                    "reconciliation": "prepared",
                    "after_epoch": 2,
                    "evidence_sha256": "b" * 64,
                }
            ]
        },
    ]
    for changed in changes:
        path.write_bytes(fixture.canonical(report | changed))
        with pytest.raises(ValueError):
            fixture.validate_full_report(
                path, "a" * 64, "b" * 64, "c" * 64, "normal", "d" * 64
            )
    path.write_bytes(fixture.canonical(report | {"preserved_state": {}}))
    with pytest.raises(ValueError):
        fixture.validate_full_report(
            path, "a" * 64, "b" * 64, "c" * 64, "normal", "d" * 64
        )


def test_unit_positive_blocker_report_requires_real_positive_count_shape(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Synthetic transport fields only; this does not prove a committed job."""
    path = tmp_path / "positive.json"
    report: dict[str, object] = {
        "version": 1,
        "case": "full-upgrade",
        "scenario": "positive-job",
        "accepted": False,
        "source_manifest_sha256": "a" * 64,
        "seed_manifest_sha256": "b" * 64,
        "candidate_sha256": "c" * 64,
        "compatibility_profile_sha256": "d" * 64,
        "legacy_inventory_sha256": fixture.INVENTORY_SHA256,
        "plan_sha256": "e" * 64,
        "inspect_receipt_sha256": "f" * 64,
        "active_committed_jobs_before": 2,
        "active_committed_jobs_after": 2,
        "profile_epoch_before": "1",
        "profile_epoch_after": "1",
        "native_close_refused": True,
        "preserved_state_unchanged": True,
    }
    path.write_bytes(fixture.canonical(report))
    fixture.validate_full_report(
        path, "a" * 64, "b" * 64, "c" * 64, "positive-job", "d" * 64
    )
    changes: list[dict[str, object]] = [
        {"accepted": True},
        {"native_close_refused": 1},
        {"active_committed_jobs_before": 0, "active_committed_jobs_after": 0},
        {"active_committed_jobs_before": True, "active_committed_jobs_after": True},
        {"profile_epoch_after": "2"},
        {"active_committed_jobs_after": 1},
        {"preserved_state_unchanged": False},
    ]
    for changed in changes:
        path.write_bytes(fixture.canonical(report | changed))
        with pytest.raises(ValueError):
            fixture.validate_full_report(
                path, "a" * 64, "b" * 64, "c" * 64, "positive-job", "d" * 64
            )


def test_full_image_command_uses_offline_source_preview() -> None:
    """Argument construction only; never runs a policy-image build or guest."""
    result = run_bash(
        'source "$1"; upgrade_target_image_arguments "$2" "$3" "$4"; printf "%s\\n" "${upgrade_image_args[@]}"',
        str(LAB / "upgrade-guest.sh"),
        "a" * 64,
        "b" * 64,
        "c" * 64,
    )
    assert result.returncode == 0, result.stderr
    arguments = result.stdout.splitlines()
    assert arguments.count("--source-preview") == 1
    assert (
        arguments[3]
        == "/var/lib/omarchy-privilege-staging/"
        + "a" * 64
        + "/root/build-policy-image.py"
    )
    assert arguments[-3:] == ["--machine", "main", "--source-preview"]


def test_unit_modern_inventory_matches_all_candidate_roles(fixture: ModuleType) -> None:
    """Synthetic inventory codec only; never an installed-runtime proof."""
    roles = {f"role_{index:02}": f"/usr/libexec/lab-{index}" for index in range(37)}
    artifacts: dict[str, object] = {
        role: {"payload": path, "owner": "root", "mode": 0o755, "sha256": "a" * 64}
        for role, path in roles.items()
    }
    encoded = (
        "version=1\n"
        + "".join(
            f"artifact={role}|{path}|present|0|0|0755|{'a' * 64}\n"
            for role, path in roles.items()
        )
    ).encode()
    assert fixture.verify_current_inventory(
        encoded, {"artifacts": artifacts}, roles
    ) == fixture.digest(encoded)
    for bad in (
        encoded.replace(b"|present|0|0|0755|" + b"a" * 64, b"|absent|0|0|0000|-", 1),
        encoded.replace(b"a" * 64, b"b" * 64, 1),
        b"\n".join(encoded.split(b"\n")[:-2]) + b"\n",
    ):
        with pytest.raises(ValueError):
            fixture.verify_current_inventory(bad, {"artifacts": artifacts}, roles)


def test_unit_masks_require_real_matching_owned_links(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Temporary IO only; synthetic ownership records cannot authorize a guest."""
    assert fixture.read_absent_masks(tmp_path) == {
        role: {"mask": "absent", "ownership": "absent"} for role in ("broker", "seat")
    }
    mask_root = tmp_path / "run/systemd/system"
    mask_root.mkdir(parents=True)
    ownership_root = tmp_path / "run/omarchy-privilege/runtime-masks"
    ownership_root.mkdir(parents=True)
    for role in ("broker", "seat"):
        unit = f"omarchy-privilege-{role}.service"
        path = mask_root / unit
        path.symlink_to("/dev/null")
        details = path.lstat()
        contents = f"version=1\nunit={unit}\ndevice={details.st_dev}\ninode={details.st_ino}\nepoch=2\npolicy_generation=2\nboot_sha256={'b' * 64}\npolicy_sha256={'c' * 64}\n".encode()
        record = ownership_root / (role + ".ownership")
        record.write_bytes(contents)
        record.chmod(0o600)
    with pytest.raises(ValueError, match="mask"):
        fixture.read_absent_masks(tmp_path)
    observed = fixture.read_owned_masks(
        tmp_path, "b" * 64, 2, 2, "c" * 64, required_uid=os.getuid()
    )
    assert set(observed) == {"broker", "seat"}
    record = ownership_root / "seat.ownership"
    record.write_bytes(record.read_bytes().replace(b"epoch=2", b"epoch=3"))
    with pytest.raises(ValueError, match="mask"):
        fixture.read_owned_masks(
            tmp_path, "b" * 64, 2, 2, "c" * 64, required_uid=os.getuid()
        )


def test_modern_guest_entry_refuses_host(
    fixture: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        fixture.main(
            [
                "modern-upgrade",
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "d" * 64,
                "e" * 64,
                "f" * 40,
                "a" * 64,
            ]
        )
        == 1
    )
    assert "refusing outside isolated prepared guest" in capsys.readouterr().err


def test_modern_host_mode_requires_pinned_approval_before_io(tmp_path: Path) -> None:
    before = sorted(tmp_path.iterdir())
    result = run_bash(
        'exec bash "$1" full-upgrade-modern "$2" a "$2" b "$2" "$2" c "$2"',
        str(LAB / "upgrade-run.sh"),
        str(tmp_path),
        opt_in=True,
    )
    assert result.returncode == 69
    assert "externally pinned compatibility approval" in result.stderr
    assert sorted(tmp_path.iterdir()) == before


def test_unit_full_capacity_resizes_only_attempt_child(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Unprivileged qcow2 IO only; this does not boot QEMU or resize a filesystem."""
    import shutil

    executable = shutil.which("qemu-img")
    if executable is None:
        candidate = ROOT / ".privilege-build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
        if not candidate.is_file():
            pytest.skip("unprivileged qemu-img tool is unavailable")
        executable = str(candidate)
    backing = tmp_path / "prepared-data.raw"
    with backing.open("wb") as stream:
        stream.truncate(256 * 1024 * 1024)
    before = fixture.backing_identity(backing)
    for mode, expected in (
        ("legacy-compatibility", 256 * 1024 * 1024),
        ("full-upgrade", 4 * 1024 * 1024 * 1024),
    ):
        attempt = tmp_path / mode
        attempt.mkdir()
        (attempt / ".nobackup").touch()
        child = attempt / "data.qcow2"
        subprocess.run(
            [
                executable,
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "raw",
                "-b",
                str(backing),
                str(child),
            ],
            check=True,
        )
        result = run_bash(
            'source "$1"; upgrade_resize_data_child "$2" "$3" "$4" "$5" "$6"',
            str(LAB / "upgrade-run.sh"),
            mode,
            executable,
            str(attempt),
            str(backing),
            str(LAB / "upgrade-fixture.py"),
        )
        assert result.returncode == 0, result.stderr
        geometry = json.loads(
            subprocess.run(
                [executable, "info", "--output=json", str(child)],
                check=True,
                capture_output=True,
            ).stdout
        )
        assert geometry["virtual-size"] == expected
        assert fixture.backing_identity(backing) == before
    assert not (tmp_path / "legacy-compatibility/data-backing-before.json").exists()
    (tmp_path / "linked").mkdir()
    (tmp_path / "linked/.nobackup").touch()
    (tmp_path / "linked/data.qcow2").hardlink_to(backing)
    refused = run_bash(
        'source "$1"; upgrade_resize_data_child full-upgrade "$2" "$3" "$4" "$5"',
        str(LAB / "upgrade-run.sh"),
        executable,
        str(tmp_path / "linked"),
        str(backing),
        str(LAB / "upgrade-fixture.py"),
    )
    assert refused.returncode != 0
    assert fixture.backing_identity(backing) == before


@pytest.mark.parametrize("full", [False, True])
def test_mock_io_guest_capacity_grows_after_guards_before_mount(
    tmp_path: Path, full: bool
) -> None:
    """Command-order spies only; these never access a device or mount anything."""
    seed = tmp_path / "seed"
    seed.mkdir()
    if full:
        (seed / "current-candidate").mkdir()
        (seed / "data-size-bytes").write_text("4294967296\n")
    log = tmp_path / "calls"
    script = """source "$1"
    export LAB_CAPACITY_LOG="$4"
    upgrade_require_guest() { printf 'guard\n' >>"$LAB_CAPACITY_LOG"; }
    sha256sum() { printf 'seed\n' >>"$LAB_CAPACITY_LOG"; }
    guest_data_device() { printf 'device\n' >>"$LAB_CAPACITY_LOG"; printf '/dev/disk/by-id/virtio-omarchy-lab-data\n'; }
    blockdev() { printf 'size\n' >>"$LAB_CAPACITY_LOG"; printf '4294967296\n'; }
    blkid() { if [[ $* == *TYPE* ]]; then printf 'ext4\n'; else printf 'unchanged-uuid\n'; fi; }
    resize2fs() { printf 'resize %s\n' "$1" >>"$LAB_CAPACITY_LOG"; }
    mount() { printf 'mount %s\n' "$1" >>"$LAB_CAPACITY_LOG"; }
    upgrade_mount_data "$2" "$3"
    """
    result = run_bash(
        script,
        str(LAB / "upgrade-guest.sh"),
        str(seed),
        str(tmp_path / "mount"),
        str(log),
    )
    assert result.returncode == 0, result.stderr
    lines = log.read_text().splitlines()
    assert lines[:3] == ["guard", "seed", "device"]
    assert lines[-1] == "mount /dev/disk/by-id/virtio-omarchy-lab-data"
    assert ("resize /dev/disk/by-id/virtio-omarchy-lab-data" in lines) is full
    if full:
        assert (
            lines.index("seed")
            < lines.index("resize /dev/disk/by-id/virtio-omarchy-lab-data")
            < lines.index("mount /dev/disk/by-id/virtio-omarchy-lab-data")
        )


def test_mock_io_guest_capacity_stops_at_failed_identity_guard(tmp_path: Path) -> None:
    """Guard failure spy only; no device or guest operation runs."""
    log = tmp_path / "calls"
    result = run_bash(
        'source "$1"; export LAB_CAPACITY_LOG="$2"; upgrade_require_guest() { printf "guard\n" >>"$LAB_CAPACITY_LOG"; return 69; }; resize2fs() { printf "resize\n" >>"$LAB_CAPACITY_LOG"; }; mount() { printf "mount\n" >>"$LAB_CAPACITY_LOG"; }; upgrade_mount_data /unused /unused',
        str(LAB / "upgrade-guest.sh"),
        str(log),
    )
    assert result.returncode == 69
    assert log.read_text() == "guard\n"


def test_unit_modern_report_binds_inventory_receipts_masks_and_profile_reuse(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Synthetic transport/IO only; this never establishes kernel or guest acceptance."""
    if not PUBLIC.is_dir():
        pytest.skip("public catalogue fixture unavailable")
    catalogue = fixture.inventory((PUBLIC / "inventory").read_bytes())
    legacy = tmp_path / "legacy-fixture"
    legacy.mkdir()
    (legacy / "inventory").write_bytes((PUBLIC / "inventory").read_bytes())
    candidate_root = tmp_path / "current-candidate"
    candidate_root.mkdir()
    artifacts: dict[str, object] = {}
    for item in catalogue:
        (candidate_root / item.role).write_bytes(b"unit current artifact")
        (candidate_root / item.role).chmod(0o600)
        artifacts[item.role] = {
            "path": item.role,
            "owner": "root",
            "mode": 0o755,
            "payload": str(item.destination),
            "sha256": fixture.digest(b"unit current artifact"),
        }
    manifest = fixture.canonical(
        {
            "version": 1,
            "state": "inactive-unavailable",
            "proof_provider": False,
            "artifacts": artifacts,
        }
    )
    (candidate_root / "manifest.json").write_bytes(manifest)
    candidate = fixture.digest(manifest)
    inventory_bytes = (
        "version=1\n"
        + "".join(
            f"artifact={item.role}|{item.destination}|present|0|0|0755|{fixture.digest(b'unit current artifact')}\n"
            for item in catalogue
        )
    ).encode()
    identities = {
        name: "a" * 64
        for name in fixture.PRESERVED_PATHS
        if name.endswith(
            (
                "0406",
                "0407",
                "target-broker-ed25519",
                "seat-broker-ed25519",
                "administrator-enrollment-v1",
            )
        )
    }
    first: dict[str, object] = {
        "version": 1,
        "case": "full-upgrade",
        "scenario": "normal",
        "accepted": False,
        "source_manifest_sha256": "a" * 64,
        "seed_manifest_sha256": "b" * 64,
        "candidate_sha256": candidate,
        "compatibility_profile_sha256": "d" * 64,
        "legacy_inventory_sha256": fixture.INVENTORY_SHA256,
        "plan_sha256": "e" * 64,
        "journal_sha256": "f" * 64,
        "journal_phase": "acknowledged",
        "ever_acknowledged": True,
        "profile_epoch": "2",
        "modern_settlement_stdout": "settlement=complete active_committed_jobs=0\n",
        "preserved_state": {
            "identities": identities,
            "documents": {
                "/etc/omarchy-privilege/public-enrollment-v2.json": {},
                "/etc/omarchy-privilege/root-policy-v1.json": {},
            },
            "outcomes": {},
        },
        "verified_native_receipts": [
            {
                "sha256": "a" * 64,
                "operation": "reconcile",
                "proof_kind": "reconciliation",
                "reconciliation": "acknowledged",
                "after_epoch": 2,
                "evidence_sha256": "b" * 64,
            }
        ],
        "limitations": ["synthetic transport only"],
    }

    def receipt(
        operation: str, proof: str, reconciliation: str, epoch: int
    ) -> dict[str, object]:
        return {
            "sha256": "a" * 64,
            "operation": operation,
            "proof_kind": proof,
            "reconciliation": reconciliation,
            "after_epoch": epoch,
            "evidence_sha256": "b" * 64,
        }

    sequence = [
        receipt("close", "modern_settlement", "not_applicable", 2),
        receipt("advance", "epoch_transition", "not_applicable", 3),
        receipt("reconcile", "reconciliation", "acknowledged", 3),
    ]
    absent = {
        role: {"mask": "absent", "ownership": "absent"} for role in ("broker", "seat")
    }
    owned: dict[str, object] = {}
    for index, role in enumerate(("broker", "seat"), 10):
        record = f"version=1\nunit=omarchy-privilege-{role}.service\ndevice=1\ninode={index}\nepoch=2\npolicy_generation=2\nboot_sha256={'b' * 64}\npolicy_sha256={'c' * 64}\n"
        owned[role] = {"device": 1, "inode": index, "record": record}
    profile: dict[str, object] = {
        "device": 1,
        "inode": 99,
        "image_sha256": "a" * 64,
        "verity_sha256": "b" * 64,
        "profile_id": "c" * 128,
    }
    report: dict[str, object] = first | {
        "scenario": "modern",
        "plan_sha256": "f" * 64,
        "legacy_inventory_sha256": fixture.digest(inventory_bytes),
        "profile_epoch": "3",
        "modern_settlement_stdout": "",
        "verified_native_receipts": sequence,
        "first_upgrade": first,
        "modern_inventory": inventory_bytes.decode(),
        "modern_reconciliation": receipt(
            "reconcile", "reconciliation", "old_closed", 2
        ),
        "profile_reuse": {"before": profile, "after": profile},
        "mask_observations": {
            "initial": absent,
            "before_second": absent,
            "owned_during_close": owned,
            "after_second": absent,
        },
    }
    path = tmp_path / "modern.json"
    path.write_bytes(fixture.canonical(report))
    fixture.validate_full_report(
        path,
        "a" * 64,
        "b" * 64,
        candidate,
        "modern",
        "d" * 64,
        candidate_root=candidate_root,
    )
    changes: list[dict[str, object]] = [
        {"legacy_inventory_sha256": fixture.INVENTORY_SHA256},
        {"profile_epoch": "4"},
        {
            "modern_reconciliation": receipt(
                "reconcile", "reconciliation", "acknowledged", 2
            )
        },
        {"verified_native_receipts": sequence[1:]},
        {"verified_native_receipts": [sequence[1], sequence[0], sequence[2]]},
        {"verified_native_receipts": [*sequence, sequence[1]]},
        {"profile_reuse": {"before": profile, "after": profile | {"inode": 100}}},
        {
            "mask_observations": {
                "initial": absent,
                "before_second": absent,
                "owned_during_close": owned,
                "after_second": owned,
            }
        },
        {"first_upgrade": first | {"accepted": True}},
        {
            "modern_inventory": inventory_bytes.decode().replace(
                "|present|", "|absent|", 1
            )
        },
    ]
    for changed in changes:
        path.write_bytes(fixture.canonical(report | changed))
        with pytest.raises(ValueError):
            fixture.validate_full_report(
                path,
                "a" * 64,
                "b" * 64,
                candidate,
                "modern",
                "d" * 64,
                candidate_root=candidate_root,
            )


def test_modern_durable_closure_checkpoint_is_available(fixture: ModuleType) -> None:
    """Checkpoint selection only, never a native settlement assertion."""
    assert "modern-settled" in fixture.FULL_CHECKPOINTS
    assert (
        fixture.checkpoint_matches("modern-settled", "_publish", "modern-settled", "")
        is True
    )
    assert (
        fixture.checkpoint_matches("modern-settled", "close", "modern-settled", "")
        is False
    )


def test_pair_collector_inherits_only_the_explicit_anonymous_socket(
    fixture: ModuleType, tmp_path: Path
) -> None:
    """Real process inheritance test; no guest, signing, or acceptance evidence."""
    endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    read_fd, write_fd = os.pipe()
    other = fcntl.fcntl(read_fd, fcntl.F_DUPFD_CLOEXEC, 64)
    os.set_inheritable(other, True)
    owned = os.dup(endpoint.fileno())
    code = """import os,socket,sys
fd=int(sys.argv[1]);other=int(sys.argv[2])
s=socket.socket(fileno=fd)
assert s.family == socket.AF_UNIX and s.getsockname() == '' and s.getpeername() == ''
try:
    os.fstat(other)
except OSError:
    s.sendall(b'only-pair')
else:
    raise SystemExit('unrelated descriptor leaked')
print('isolated')
"""
    try:
        status = fixture.collect_serial(
            tmp_path / "serial.log",
            [
                sys.executable,
                "-c",
                code,
                str(owned),
                str(other),
                "-netdev",
                f"socket,id=pair,fd={owned}",
            ],
            network_fd=owned,
        )
        assert status == 0
        assert peer.recv(32) == b"only-pair"
        assert (tmp_path / "serial.log").read_bytes() == b"isolated\n"
        with pytest.raises(OSError):
            os.fstat(owned)
    finally:
        endpoint.close()
        peer.close()
        for descriptor in (read_fd, write_fd, other):
            os.close(descriptor)


def test_pair_collector_refuses_mismatched_fd_backend_before_child(
    fixture: ModuleType, tmp_path: Path
) -> None:
    endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with pytest.raises(ValueError, match="sole backend"):
            fixture.collect_serial(
                tmp_path / "serial.log",
                [sys.executable, "-netdev", "socket,id=pair,fd=999"],
                network_fd=endpoint.fileno(),
            )
        assert not (tmp_path / "serial.log").exists()
    finally:
        endpoint.close()
        peer.close()


def test_serial_collector_flushes_ready_before_emitter_exits(tmp_path: Path) -> None:
    """Live host IO only: a small record must reach observers before child exit."""
    serial = tmp_path / "serial.log"
    release = tmp_path / "release"
    program = "import pathlib,sys,time;release=pathlib.Path(sys.argv[1]);print('READY',flush=True)\nwhile not release.exists(): time.sleep(0.025)\nprint('DONE',flush=True)"
    collector = subprocess.Popen(
        [
            sys.executable,
            "-B",
            "-I",
            str(LAB / "upgrade-fixture.py"),
            "collect-serial",
            str(serial),
            sys.executable,
            "-c",
            program,
            str(release),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if serial.exists() and serial.read_bytes() == b"READY\n":
                break
            assert collector.poll() is None
            time.sleep(0.025)
        assert serial.read_bytes() == b"READY\n"
        assert collector.poll() is None
        release.touch()
        assert collector.wait(timeout=5) == 0
        assert serial.read_bytes() == b"READY\nDONE\n"
    finally:
        if collector.poll() is None:
            collector.terminate()
        collector.wait(timeout=15)
        if collector.stderr is not None:
            collector.stderr.close()
