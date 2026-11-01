"""Fail-closed source/seed inventories and native-wire contracts for the VM proof."""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

from privilege.packaging import lifecycle

if TYPE_CHECKING:
    from types import ModuleType

REPO = Path(__file__).resolve().parent.parent
PROVENANCE = REPO / "privilege/lab/provenance.sh"


class _Backend(Protocol):
    case: str
    negative_proved: bool

    def start(self, unit: str) -> None: ...


class _BackendFactory(Protocol):
    def __call__(self, *, case: str) -> _Backend: ...


class _Observer(Protocol):
    ObservedBackend: _BackendFactory

    def observe_lifecycle(self, backend: _Backend) -> None: ...

    def outcome_snapshot(self) -> tuple[tuple[str, str], ...]: ...

    def verify_outcome_conservation(
        self,
        before: tuple[tuple[str, str], ...],
        after: tuple[tuple[str, str], ...],
        trace: bytes,
    ) -> None: ...


def _is_observer(module: ModuleType) -> TypeGuard[_Observer]:
    return callable(getattr(module, "ObservedBackend", None)) and callable(
        getattr(module, "observe_lifecycle", None)
    )


@pytest.fixture
def observer(monkeypatch: pytest.MonkeyPatch) -> _Observer:
    name = "activation_handoff_observer_test"
    loader = SourceFileLoader(
        name, str(REPO / "privilege/lab/activation-handoff-observe.py")
    )
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    loader.exec_module(module)
    assert _is_observer(module)
    return module


@pytest.mark.parametrize("case", ["root", "public", "authority", "send-failure"])
def test_negative_case_propagates_pre_prepare_failure(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, case: str
) -> None:
    injected = lifecycle.LifecycleError("injected before prepare")

    def fail_before_prepare(_self: lifecycle.Lifecycle) -> None:
        raise injected

    monkeypatch.setattr(lifecycle.Lifecycle, "initial_activate", fail_before_prepare)
    backend = observer.ObservedBackend(case=case)
    assert backend.negative_proved is False
    with pytest.raises(
        lifecycle.LifecycleError, match="injected before prepare"
    ) as caught:
        observer.observe_lifecycle(backend)
    assert caught.value is injected


@pytest.mark.parametrize("closed", [True, False])
def test_observer_start_delegates_then_checks_closed_once(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, *, closed: bool
) -> None:
    events: list[tuple[str, str | bytes]] = []

    def production_start(_self: lifecycle.SystemBackend, unit: str) -> None:
        events.append(("start", unit))

    def fixed_rpc(frame: bytes) -> bytes:
        events.append(("rpc", frame))
        return b"PCSA\x01" if closed else b"PCSR\x01\x02"

    monkeypatch.setattr(lifecycle.SystemBackend, "start", production_start)
    monkeypatch.setattr(observer, "rpc", fixed_rpc)
    backend = observer.ObservedBackend(case="success")
    if closed:
        backend.start("omarchy-privilege-broker.service")
    else:
        with pytest.raises(RuntimeError, match="started broker is not closed"):
            backend.start("omarchy-privilege-broker.service")
    assert events == [
        ("start", "omarchy-privilege-broker.service"),
        ("rpc", b"PCST\x01"),
    ]


@pytest.fixture
def outcome_state(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, tmp_path: Path
) -> Path:
    monkeypatch.setattr(observer, "STATE", tmp_path)
    original_fstat = os.fstat

    def root_metadata(descriptor: int) -> os.stat_result:
        details = original_fstat(descriptor)
        return os.stat_result((*details[:4], 0, *details[5:]))

    monkeypatch.setattr(os, "fstat", root_metadata)
    (tmp_path / "outcomes").mkdir(mode=0o700)
    (tmp_path / "requester-submissions").mkdir(mode=0o700)
    return tmp_path


def test_empty_native_outcome_lock_creation_is_not_record_mutation(
    observer: _Observer, outcome_state: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (outcome_state / "outcomes/record").write_bytes(b"unchanged\n")
    before = observer.outcome_snapshot()
    lock = outcome_state / "outcomes/outcomes.lock"
    lock.touch(mode=0o600)
    after = observer.outcome_snapshot()
    assert after == (
        ("outcomes/outcomes.lock", hashlib.sha256(b"").hexdigest()),
        *before,
    )
    trace = b'42 sendto(7, "PAHA\\1", 5, MSG_NOSIGNAL, NULL, 0) = -1 EPIPE\n'
    observer.verify_outcome_conservation(before, after, trace)
    output = capsys.readouterr().out.splitlines()
    assert json.loads(output[0].split("=", 1)[1]) == {
        "phase": "before",
        "files": [list(item) for item in before],
    }
    assert json.loads(output[1].split("=", 1)[1]) == {
        "phase": "after",
        "files": [list(item) for item in after],
    }
    assert output[2].endswith(
        f"handoff_trace_sha256={hashlib.sha256(trace).hexdigest()} bytes={len(trace)}"
    )
    assert base64.b64decode(output[3].split("=", 1)[1], validate=True) == trace


@pytest.mark.parametrize("directory", ["outcomes", "requester-submissions"])
@pytest.mark.parametrize("mutation", ["alter", "create", "delete", "unknown-lock"])
def test_real_outcome_mutation_refuses_after_publishing_exact_diagnostics(
    observer: _Observer,
    outcome_state: Path,
    capsys: pytest.CaptureFixture[str],
    directory: str,
    mutation: str,
) -> None:
    record = outcome_state / directory / "record"
    record.write_bytes(b"original\n")
    before = observer.outcome_snapshot()
    if mutation == "alter":
        record.write_bytes(b"changed\n")
    elif mutation == "delete":
        record.unlink()
    else:
        (
            record.parent / ("other.lock" if mutation == "unknown-lock" else "new")
        ).write_bytes(b"new\n")
    after = observer.outcome_snapshot()
    trace = b"actual trace\tbytes\r\n"
    with pytest.raises(RuntimeError, match="changed durable outcomes"):
        observer.verify_outcome_conservation(before, after, trace)
    output = capsys.readouterr().out.splitlines()
    assert json.loads(output[0].split("=", 1)[1])["files"] == [
        list(item) for item in before
    ]
    assert json.loads(output[1].split("=", 1)[1])["files"] == [
        list(item) for item in after
    ]
    assert base64.b64decode(output[3].split("=", 1)[1], validate=True) == trace


@pytest.mark.parametrize(
    "unsafe", ["content", "mode", "owner", "hardlink", "symlink", "directory", "fifo"]
)
def test_fixed_outcome_lock_is_not_blindly_excluded(
    monkeypatch: pytest.MonkeyPatch,
    observer: _Observer,
    outcome_state: Path,
    unsafe: str,
) -> None:
    lock = outcome_state / "outcomes/outcomes.lock"
    if unsafe == "directory":
        lock.mkdir(mode=0o600)
    elif unsafe == "fifo":
        os.mkfifo(lock, mode=0o600)
    else:
        lock.touch(mode=0o600)
        if unsafe == "content":
            lock.write_bytes(b"not infrastructure")
        elif unsafe == "mode":
            lock.chmod(0o644)
        elif unsafe == "owner":
            original_fstat = os.fstat

            def foreign_metadata(descriptor: int) -> os.stat_result:
                details = original_fstat(descriptor)
                uid = 1001 if stat.S_ISREG(details.st_mode) else details.st_uid
                return os.stat_result((*details[:4], uid, *details[5:]))

            monkeypatch.setattr(os, "fstat", foreign_metadata)
        elif unsafe == "hardlink":
            os.link(lock, lock.parent / "second")
        elif unsafe == "symlink":
            lock.unlink()
            lock.symlink_to(lock.parent / "absent")
    with pytest.raises((RuntimeError, OSError)):
        observer.verify_outcome_conservation((), (), b"actual trace\n")


def test_same_lock_basename_in_requester_store_remains_conserved(
    observer: _Observer, outcome_state: Path
) -> None:
    before = observer.outcome_snapshot()
    (outcome_state / "requester-submissions/outcomes.lock").touch(mode=0o600)
    after = observer.outcome_snapshot()
    with pytest.raises(RuntimeError, match="changed durable outcomes"):
        observer.verify_outcome_conservation(before, after, b"actual trace\n")


@pytest.mark.parametrize(
    ("behavior", "expected_status"),
    [("success", 0), ("failure", 1), ("unset", 1), ("INT", 130), ("TERM", 143)],
)
def test_guest_shell_failure_signal_and_publication(
    behavior: str, expected_status: int
) -> None:
    script = r"""
source "$1" activation-handoff-success
requested_behavior=$2
sync() { printf 'stub_sync\n'; }
systemctl() { [[ $* == poweroff ]]; printf 'stub_poweroff\n'; }
proof_main() {
    case "$requested_behavior" in
        failure) false ;;
        unset) printf '%s\n' "$activation_missing_variable" ;;
        INT|TERM) kill -s "$requested_behavior" "$BASHPID" ;;
    esac
    emit "$proof_suite passed"
}
run_handoff_guest "$1" "$2"
"""
    completed = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            script,
            "proof-test",
            str(REPO / "privilege/lab/activation-handoff-guest.sh"),
            behavior,
        ),
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == expected_status, completed.stderr
    assert completed.stdout.count("stub_sync") == 1
    assert completed.stdout.count("stub_poweroff") == 1
    assert ("activation-handoff-success passed" in completed.stdout) == (
        behavior == "success"
    )
    assert ("activation_handoff error" in completed.stdout) == (behavior != "success")


@pytest.mark.parametrize("failed_cleanup", ["log", "sync", "poweroff", "all"])
def test_guest_shell_cleanup_failure_preserves_primary_status(
    failed_cleanup: str,
) -> None:
    script = r"""
source "$1" activation-handoff-success
failed_cleanup=$2
emit() { printf 'LOG %s\n' "$1"; if [[ $failed_cleanup == log || $failed_cleanup == all ]]; then return 21; fi; }
sync() { printf 'SYNC\n'; if [[ $failed_cleanup == sync || $failed_cleanup == all ]]; then return 22; fi; }
systemctl() { printf 'POWEROFF\n'; if [[ $failed_cleanup == poweroff || $failed_cleanup == all ]]; then return 23; fi; }
proof_main() { return 17; }
run_handoff_guest
"""
    completed = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            script,
            "proof-test",
            str(REPO / "privilege/lab/activation-handoff-guest.sh"),
            failed_cleanup,
        ),
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 17, completed.stderr
    assert completed.stdout.count("SYNC") == 1
    assert completed.stdout.count("POWEROFF") == 1
    assert "activation-handoff-success passed" not in completed.stdout


@pytest.mark.parametrize(
    "scenario",
    ["root", "success", "launcher", "duplicate", "bad_seed", "none", "foreign"],
)
def test_guest_shell_trusted_bootstrap_dispatch(tmp_path: Path, scenario: str) -> None:
    selected = "root" if scenario in {"root", "duplicate", "bad_seed"} else scenario
    if scenario != "none":
        (tmp_path / f"omarchy-privilege-lab-activation-handoff-{selected}").touch()
    if scenario == "duplicate":
        (tmp_path / "omarchy-privilege-lab-activation-handoff-public").touch()
    driver = tmp_path / "activation-handoff-guest.sh"
    driver.write_text("verified driver bytes\n")
    digest = hashlib.sha256(driver.read_bytes()).hexdigest()
    (tmp_path / f"activation-handoff-{selected}-seed.sha256").write_text(
        f"{digest}  activation-handoff-guest.sh\n"
    )
    if scenario == "bad_seed":
        driver.write_text("changed after manifest\n")
    script = r"""
source <(sed '/^case /,$d' "$1")
require_lab_guest() { :; }
lsblk() { :; }
udevadm() { :; }
blkid() { case "${4:-}" in LABEL) printf 'cidata\n' ;; TYPE) printf 'iso9660\n' ;; esac; }
blockdev() { printf '1\n'; }
test() {
    case "$1" in
        -b) return 0 ;;
        -f) builtin test -f "$TEST_SEED/${2##*/}" ;;
        *) builtin test "$@" ;;
    esac
}
install() { printf 'INSTALL'; printf ' <%s>' "$@"; printf '\n'; }
mount() { printf 'MOUNT\n'; }
umount() { printf 'UNMOUNT <%s>\n' "$1"; }
sync() { :; }
systemctl() { printf 'POWER <%s>\n' "$*"; }
cd() { [[ $1 == /run/omarchy-privilege-lab-seed ]]; builtin cd "$TEST_SEED"; }
sha256sum() { printf 'SEED_CHECK <%s>\n' "$*"; command sha256sum "$@"; }
cmp() { printf 'COMPARE'; printf ' <%s>' "$@"; printf '\n'; }
exec() { printf 'EXEC'; printf ' <%s>' "$@"; printf '\n'; exit 0; }
bootstrap_from_seed
"""
    completed = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            script,
            "proof-test",
            str(REPO / "privilege/lab/guest-run.sh"),
        ),
        cwd=REPO,
        env={**os.environ, "TEST_SEED": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if scenario in {"root", "success", "launcher"}:
        assert completed.returncode == 0, completed.stderr
        assert (
            f"SEED_CHECK <--check --status activation-handoff-{selected}-seed.sha256>"
            in completed.stdout
        )
        assert (
            "COMPARE <--> </run/omarchy-privilege-lab-seed/activation-handoff-guest.sh> </run/omarchy-privilege-lab-handoff-driver.sh>"
            in completed.stdout
        )
        assert (
            f"EXEC </usr/bin/bash> </run/omarchy-privilege-lab-handoff-driver.sh> <activation-handoff-{selected}>"
            in completed.stdout
        )
        assert (
            completed.stdout.index("SEED_CHECK")
            < completed.stdout.index("COMPARE")
            < completed.stdout.index("EXEC")
        )
    else:
        assert "EXEC " not in completed.stdout
        assert completed.returncode == (
            1 if scenario in {"duplicate", "bad_seed"} else 0
        )
        if scenario == "bad_seed":
            assert "SEED_CHECK" in completed.stdout
        else:
            assert "SEED_CHECK" not in completed.stdout


@pytest.mark.parametrize(
    "variation",
    [
        "complete",
        "missing",
        "duplicate",
        "unknown",
        "foreign_case",
        "cloud_init",
        "child",
    ],
)
def test_guest_shell_attestation_requires_all_exact_observer_checks(
    tmp_path: Path, variation: str
) -> None:
    checks = [
        "captured_enrolled_live_sources_equal",
        "production_prepare",
        "closed_witness_pending",
        "enabled_stays_closed",
        "drift_root",
    ]
    if variation == "missing":
        checks.remove("production_prepare")
    elif variation == "duplicate":
        checks.append("production_prepare")
    log = tmp_path / "observer.log"
    contents = "OMARCHY_PRIVILEGE_LAB handoff_case=root topology=laptop/laptop/main\n"
    contents += "".join(
        f"OMARCHY_PRIVILEGE_LAB handoff_check {check} passed\n" for check in checks
    )
    contents += "OMARCHY_PRIVILEGE_LAB handoff_case_complete=root\n"
    if variation == "unknown":
        contents += "OMARCHY_PRIVILEGE_LAB handoff_check invented passed\n"
    elif variation == "foreign_case":
        contents += "OMARCHY_PRIVILEGE_LAB handoff_check drift_public passed\n"
    elif variation in {"cloud_init", "child"}:
        prefix = (
            "cloud-init[99]: "
            if variation == "cloud_init"
            else "omarchy-privilege-lab-guest[99]: "
        )
        contents = contents.replace(
            "OMARCHY_PRIVILEGE_LAB handoff_check production_prepare passed",
            prefix + "OMARCHY_PRIVILEGE_LAB handoff_check production_prepare passed",
        )
    log.write_text(contents)
    completed = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            'source "$1" activation-handoff-root; attest_observer "$2"',
            "proof-test",
            str(REPO / "privilege/lab/activation-handoff-guest.sh"),
            str(log),
        ),
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == (0 if variation == "complete" else 70)
    assert ("handoff_check" in completed.stdout) == (variation == "complete")


def shell(script: str, *arguments: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "/bin/bash",
            "-euc",
            script,
            "proof-test",
            str(PROVENANCE),
            *(str(path) for path in arguments),
        ),
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_source_inventory_captures_producer_lifecycle_and_current_native(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "inputs.sha256"
    completed = shell(
        'source "$1"; lab_record_inputs activation-handoff-success "$2" "$3"; lab_verify_inputs activation-handoff-success "$2" "$3"',
        REPO,
        manifest,
    )
    assert completed.returncode == 0, completed.stderr
    paths = {line.split("  ", 1)[1] for line in manifest.read_text().splitlines()}
    assert {
        "lib/privilege_enrollment_builder.py",
        "privilege/packaging/lifecycle.py",
        "privilege/lab/activation-handoff-observe.py",
        "privilege/lab/activation-handoff-guest.sh",
        "privilege/native/admission_handoff_main.cpp",
        "privilege/native/admission_handoff_wire.cpp",
        "privilege/native/broker_server.cpp",
        "privilege/lab/guest-run.sh",
    } <= paths


def test_activation_records_require_the_trusted_service_pid(tmp_path: Path) -> None:
    serial = tmp_path / "serial.log"
    prefix = "[ 1.000] omarchy-privilege-lab-guest[42]: "
    serial.write_text(
        prefix
        + "OMARCHY_PRIVILEGE_LAB proof_seed begin\n"
        + "[ 2.000] cloud-init[99]: OMARCHY_PRIVILEGE_LAB handoff_check production_prepare passed\n"
    )
    check = (
        'source "$1"; guest_record_count "$2" "handoff_check production_prepare passed"'
    )
    assert shell(check, serial).stdout.strip() == "0"
    with serial.open("a") as output:
        output.write(
            prefix + "OMARCHY_PRIVILEGE_LAB handoff_check production_prepare passed\n"
        )
    assert shell(check, serial).stdout.strip() == "1"


def test_plain_readable_observer_lines_are_not_transport_evidence(
    tmp_path: Path,
) -> None:
    serial = tmp_path / "serial.log"
    prefix = "[ 1.000] omarchy-privilege-lab-guest[42]: OMARCHY_PRIVILEGE_LAB "
    serial.write_text(
        prefix
        + "proof_seed begin\n"
        + prefix
        + "handoff_observer=first\n"
        + prefix
        + "handoff_observer=\n"
        + "[ 2.000] omarchy-privilege-lab-guest[99]: OMARCHY_PRIVILEGE_LAB handoff_observer=foreign\n"
        + prefix
        + "handoff_observer=last\n"
    )
    completed = shell('source "$1"; activation_handoff_observer_log "$2"', serial)
    assert completed.returncode == 1
    assert completed.stdout == ""


@pytest.mark.parametrize(
    "modified",
    [
        "user-data",
        "activation-handoff-observe.py",
        "activation-handoff-log.py",
        "candidate/root/helper",
        "privilege/packaging/lifecycle.py",
    ],
)
def test_seed_inventory_refuses_each_boundary_change(
    tmp_path: Path, modified: str
) -> None:
    seed = tmp_path / "seed"
    names = (
        "install-activate-guest.sh",
        "install-activate-diagnostic-guest.sh",
        "install-activate-fixture.py",
        "install-enroll-guest.sh",
        "install-enroll-fixture.py",
        "install_enroll_fixture.py",
        "install-image-fixture.py",
        "candidate-manifest.sha256",
        "candidate/root/helper",
        "activation-handoff-guest.sh",
        "activation-handoff-observe.py",
        "activation-handoff-log.py",
        "privilege/packaging/lifecycle.py",
        "meta-data",
        "user-data",
    )
    for name in names:
        path = seed / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    manifest = tmp_path / "seed.sha256"
    completed = shell(
        'source "$1"; lab_record_seed activation-handoff-success "$2" "$3"; lab_verify_seed activation-handoff-success "$2" "$3"',
        seed,
        manifest,
    )
    assert completed.returncode == 0, completed.stderr
    (seed / modified).write_text("changed")
    completed = shell(
        'source "$1"; lab_verify_seed activation-handoff-success "$2" "$3"',
        seed,
        manifest,
    )
    assert completed.returncode != 0


def test_probe_wire_constants_match_native_golden_vectors() -> None:
    tree = ast.parse((REPO / "privilege/lab/activation-handoff-observe.py").read_text())
    constants: dict[str, bytes] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, bytes)
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = node.value.value
    # broker_wire_test.cpp::status_mapping_matches_existing_client and canonical status outcomes;
    # operation_to_wire(status)=8, classify=3, error tags ff, unsupported=1, denied=2.
    assert constants["CLOSED_STATUS"] == bytes.fromhex("50525053010800000002ff01")
    assert constants["CLOSED_CLASSIFY"] == bytes.fromhex("50525053010300000002ff02")
    native = (REPO / "privilege/native/broker_wire.cpp").read_text()
    assert "case BrokerOperation::status:\n        return std::byte{8};" in native
    assert "case BrokerOperation::classify:\n        return std::byte{3};" in native
