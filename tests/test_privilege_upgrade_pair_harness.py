"""Preparation and refusal tests only; no QEMU guest or authority is created."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

import pytest

if TYPE_CHECKING:
    from types import ModuleType
    from typing import TypeGuard

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "privilege/lab"


class Decoder(Protocol):
    def decode_facts(
        self, encoded: bytes, *, role: Literal["main", "laptop"], nonce: str
    ) -> object: ...


class SeedFixture(Protocol):
    def copy_candidate(self, current: Path, expected: str, output: Path) -> None: ...
    def legacy_candidate(
        self, current: Path, expected: str, fixture: Path, output: Path
    ) -> str: ...
    def approval_bundle(
        self, root: Path, expected: str, candidate: str
    ) -> dict[str, bytes]: ...


class Harness(Protocol):
    HarnessError: type[Exception]

    def load_verified_source(self, path: Path, name: str) -> ModuleType: ...

    def stage_blocker_seed(
        self,
        config: dict[str, object],
        snapshot: Path,
        seed: Path,
        fixture: SeedFixture,
    ) -> str: ...
    def validate_blocker_report(
        self,
        serial: Path,
        *,
        expected: str | None,
        nonce: str,
        network: str,
        candidate: str,
        source: str,
    ) -> dict[str, object] | None: ...

    def revalidate_phase1(
        self, collection: Path, expected: str, nonce: str, enrollment: Decoder
    ) -> dict[str, object]: ...

    def initial_candidate_kind(
        self, role: Literal["main", "laptop"], phase: int
    ) -> str: ...

    def validate_config(self, config: dict[str, object]) -> None: ...
    def validate_guest_boundary(
        self,
        serial: Path,
        role: Literal["main", "laptop"],
        phase: int,
        nonce: str,
        enrollment: Decoder,
    ) -> None: ...
    def extract_public(
        self,
        serial: Path,
        role: Literal["main", "laptop"],
        nonce: str,
        enrollment: Decoder,
    ) -> bytes: ...
    def verify_source(self, snapshot: Path, expected: str) -> bytes: ...
    def stage_verified_source(
        self, source: Path, manifest: bytes, expected: str, destination: Path
    ) -> Path: ...
    def build_seed_iso(self, seed: Path, iso: Path) -> None: ...
    def minimal_environment(self) -> dict[str, str]: ...
    def prepare(self, config_path: Path, config_sha: str, attempts: Path) -> Path: ...
    def run(self, preparation: Path, expected: str) -> Path: ...


def _harness(module: ModuleType) -> TypeGuard[Harness]:
    return callable(getattr(module, "validate_config", None))


def _decoder(module: ModuleType) -> TypeGuard[Decoder]:
    return callable(getattr(module, "decode_facts", None))


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), LAB / (name + ".py")
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _module() -> Harness:
    module = _load("upgrade-pair-harness")
    assert _harness(module)
    return module


def _config(tmp_path: Path) -> dict[str, object]:
    reference: dict[str, object] = {"path": str(tmp_path / "input"), "sha256": "a" * 64}
    image: dict[str, object] = {
        "root": str(tmp_path / "root.qcow2"),
        "root_sha256": "a" * 64,
        "data": str(tmp_path / "data.raw"),
        "data_sha256": "b" * 64,
        "data_format": "raw",
    }
    return {
        "version": 1,
        "phase": 1,
        "nonce": "a" * 64,
        "source": reference,
        "prepared": reference,
        "candidate": reference,
        "legacy_fixture": reference,
        "main": image,
        "laptop": image,
        "previous": None,
        "graphics": {
            "module_directory": str(tmp_path / "modules"),
            "provenance": str(tmp_path / "provenance.json"),
        },
        "qemu_img_sha256": "c" * 64,
    }


def test_explicit_two_role_config_has_no_other_network_or_private_key_inputs(
    tmp_path: Path,
) -> None:
    module = _module()
    config = _config(tmp_path)
    module.validate_config(config)
    for name in (
        "third_guest",
        "host_bridge",
        "owner_private_key",
        "nat",
        "host_directory",
    ):
        with pytest.raises(module.HarnessError):
            module.validate_config({**config, name: "forbidden"})


@pytest.mark.parametrize(
    "mutation", ["nonce", "phase", "previous", "graphics", "format"]
)
def test_invalid_phase_or_graphics_records_refuse(
    tmp_path: Path, mutation: str
) -> None:
    module = _module()
    config = _config(tmp_path)
    if mutation == "nonce":
        config["nonce"] = "short"
    elif mutation == "phase":
        config["phase"] = True
    elif mutation == "previous":
        config["phase"] = 2
    elif mutation == "graphics":
        config["graphics"] = None
    else:
        config["main"] = {
            "root": str(tmp_path / "r"),
            "root_sha256": "a" * 64,
            "data": str(tmp_path / "d"),
            "data_sha256": "b" * 64,
            "data_format": [],
        }
    with pytest.raises(module.HarnessError):
        module.validate_config(config)


def _public() -> bytes:
    def key(seed: int) -> str:
        wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([seed]) * 32
        return "ssh-ed25519 " + base64.b64encode(wire).decode()

    return (
        json.dumps(
            {
                "version": 1,
                "kind": "upgrade-pair-public-facts",
                "accepted": False,
                "role": "main",
                "nonce": "a" * 64,
                "broker_public_key": key(1),
                "ssh_host_public_key": key(2),
                "transport_public_key": key(3),
                "owner_keys": [],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode()


def _serial() -> bytes:
    return (
        b"OMARCHY_UPGRADE_PAIR_PUBLIC "
        + base64.b64encode(_public())
        + b"\nOMARCHY_UPGRADE_PAIR phase=1 role=main complete=1 accepted=false\nOMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false\n"
    )


def test_extracts_unique_bounded_public_facts_through_real_decoder(
    tmp_path: Path,
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    serial.write_bytes(_serial())
    assert module.extract_public(serial, "main", "a" * 64, decoder) == _public()
    with pytest.raises(ValueError):
        module.extract_public(serial, "main", "b" * 64, decoder)


@pytest.mark.parametrize(
    "mutation", ["duplicate", "failure", "no-boundary", "oversized", "fifo"]
)
def test_incomplete_or_forged_phase_one_record_refuses(
    tmp_path: Path, mutation: str
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    raw = _serial()
    if mutation == "duplicate":
        raw += raw
    elif mutation == "failure":
        raw = raw.replace(b"guest_exit=0", b"guest_exit=1")
    elif mutation == "no-boundary":
        raw = raw.split(b"\n", 1)[0]
    elif mutation == "oversized":
        raw = b"x" * (16 * 1024 * 1024 + 1)
    if mutation == "fifo":
        os.mkfifo(serial)
    else:
        serial.write_bytes(raw)
    with pytest.raises(module.HarnessError):
        module.extract_public(serial, "main", "a" * 64, decoder)


def test_prepare_and_run_need_explicit_lab_optin_before_any_filesystem_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    monkeypatch.delenv("OMARCHY_PRIVILEGE_LAB", raising=False)
    with pytest.raises(module.HarnessError, match="explicit unprivileged lab"):
        module.prepare(tmp_path / "missing", "a" * 64, tmp_path / "attempts")
    with pytest.raises(module.HarnessError, match="explicit unprivileged lab"):
        module.run(tmp_path / "missing", "a" * 64)
    assert not (tmp_path / "attempts").exists()


def test_source_digest_failure_cannot_execute_snapshot_code(tmp_path: Path) -> None:
    module = _module()
    subprocess.run(
        ("git", "init", "-q", str(tmp_path)), check=True, capture_output=True
    )
    lab = tmp_path / "privilege/lab"
    lab.mkdir(parents=True)
    for name in (
        "upgrade-run.sh",
        "direct-queued-run.sh",
        "upgrade-guest.sh",
        "upgrade-fixture.py",
        "upgrade-source-order.py",
        "install-enroll-guest.sh",
        "install-enroll-fixture.py",
        "install-image-fixture.py",
        "activation-handoff-log.py",
    ):
        (lab / name).write_text("unverified content\n")
    marker = tmp_path / "executed"
    (lab / "upgrade-pair.py").write_text(
        "from pathlib import Path;Path(" + repr(str(marker)) + ").touch()\n"
    )
    with pytest.raises(subprocess.CalledProcessError):
        module.verify_source(tmp_path, "a" * 64)
    assert not marker.exists()


def test_shell_entries_refuse_host_execution_before_root_or_qemu_work() -> None:
    result = subprocess.run(
        ("bash", str(LAB / "upgrade-pair-run.sh"), "prepare"),
        check=False,
        capture_output=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    assert result.returncode == 69
    guest = subprocess.run(
        ("bash", str(LAB / "upgrade-pair-guest.sh")),
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert guest.returncode != 0
    assert b"OMARCHY_UPGRADE_PAIR guest_exit" not in guest.stdout


def _verified_source_fixture(tmp_path: Path) -> tuple[Path, bytes, str]:
    source = tmp_path / "source"
    source.mkdir()
    subprocess.run(("git", "init", "-q", str(source)), check=True, capture_output=True)
    lab = source / "privilege/lab"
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
        "upgrade-pair.py",
        "upgrade-pair-enrollment.py",
        "upgrade-pair-harness.py",
        "upgrade-pair-guest.sh",
        "upgrade-pair-run.sh",
    )
    for name in names:
        (lab / name).write_text("VALUE = 'pinned'\n")
    subprocess.run(
        ("git", "-C", str(source), "add", "--", "."), check=True, capture_output=True
    )
    subprocess.run(
        (
            "git",
            "-C",
            str(source),
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-q",
            "-m",
            "Pinned source fixture",
        ),
        check=True,
        capture_output=True,
    )
    manifest = b"".join(
        hashlib.sha256((lab / name).read_bytes()).hexdigest().encode()
        + b"  privilege/lab/"
        + name.encode()
        + b"\n"
        for name in sorted(names)
    )
    return source, manifest, hashlib.sha256(manifest).hexdigest()


def test_post_verification_source_replacement_refuses_before_loading(
    tmp_path: Path,
) -> None:
    module = _module()
    source, expected, digest = _verified_source_fixture(tmp_path)
    manifest = module.verify_source(source, digest)
    assert manifest == expected
    marker = tmp_path / "unverified-executed"
    (source / "privilege/lab/upgrade-pair.py").write_text(
        "from pathlib import Path;Path(" + repr(str(marker)) + ").touch()\n"
    )
    with pytest.raises(module.HarnessError, match="source changed after verification"):
        module.stage_verified_source(
            source, manifest, digest, tmp_path / "private-copy"
        )
    assert not marker.exists()


def test_staged_copy_retains_pinned_bytes_after_original_is_replaced(
    tmp_path: Path,
) -> None:
    module = _module()
    source, _, digest = _verified_source_fixture(tmp_path)
    manifest = module.verify_source(source, digest)
    staged = module.stage_verified_source(
        source, manifest, digest, tmp_path / "private-copy"
    )
    marker = tmp_path / "unverified-executed"
    (source / "privilege/lab/upgrade-pair.py").write_text(
        "from pathlib import Path;Path(" + repr(str(marker)) + ").touch()\n"
    )
    path = staged / "privilege/lab/upgrade-pair.py"
    spec = importlib.util.spec_from_file_location("pinned_copy_fixture", path)
    assert spec is not None
    assert spec.loader is not None
    imported = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(imported)
    assert imported.VALUE == "pinned"
    assert not marker.exists()
    assert (staged / ".nobackup").is_file()


def test_iso_tool_receives_only_minimal_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "record").write_bytes(b"public fixture")
    real_run = subprocess.run
    observed: list[dict[str, str]] = []

    def controlled(
        arguments: tuple[str, ...],
        *,
        check: bool,
        capture_output: bool,
        timeout: int,
        env: dict[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        observed.append(env)
        assert set(env) == {"PATH", "LANG", "LC_ALL", "HOME"}
        assert env["PATH"] == "/usr/bin:/bin"
        return real_run(
            arguments,
            check=check,
            capture_output=capture_output,
            timeout=timeout,
            env=env,
        )

    monkeypatch.setenv("LD_PRELOAD", "/not-a-real-loader.so")
    monkeypatch.setenv("BASH_ENV", "/host-script")
    monkeypatch.setenv("PYTHONPATH", "/host-python")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/host-agent")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/host-bus")
    monkeypatch.setenv("QEMU_MODULE_DIR", "/host-module")
    monkeypatch.setattr(subprocess, "run", controlled)
    module.build_seed_iso(seed, tmp_path / "seed.iso")
    assert observed == [module.minimal_environment()]
    assert (tmp_path / "seed.iso").stat().st_size > 0


def test_seed_iso_records_root_ownership_without_changing_host_files(
    tmp_path: Path,
) -> None:
    module = _module()
    seed = tmp_path / "seed"
    seed.mkdir(mode=0o700)
    helper = seed / "guard.py"
    helper.write_bytes(b"# actual guest guard input\n")
    helper.chmod(0o600)
    original = helper.stat()
    iso = tmp_path / "seed.iso"
    module.build_seed_iso(seed, iso)
    listing = subprocess.run(
        (
            "/usr/bin/bsdtar",
            "--numeric-owner",
            "-tvf",
            str(iso),
            "guard.py",
        ),
        check=True,
        capture_output=True,
        timeout=30,
        env=module.minimal_environment(),
    ).stdout.split()
    assert listing[2:4] == [b"0", b"0"]
    assert (helper.stat().st_uid, helper.stat().st_gid) == (
        original.st_uid,
        original.st_gid,
    )
    assert helper.read_bytes() == b"# actual guest guard input\n"


def test_transport_success_without_guest_public_boundary_is_not_phase_success(
    tmp_path: Path,
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    serial.write_bytes(
        b"collection=complete\nOMARCHY_UPGRADE_PAIR guest_exit=65 accepted=false\n"
    )
    with pytest.raises(module.HarnessError, match="phase one lacks"):
        module.validate_guest_boundary(serial, "main", 1, "a" * 64, decoder)
    serial.write_bytes(
        b"OMARCHY_UPGRADE_PAIR phase=2 role=main boundary=initial-enrollment-maintenance accepted=false\nOMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false\n"
    )
    with pytest.raises(module.HarnessError, match="paired protocol record"):
        module.validate_guest_boundary(serial, "main", 2, "a" * 64, decoder)


def test_guest_masks_loaded_network_managers_before_stopping_them(
    tmp_path: Path,
) -> None:
    """Execute only the helper with an ordinary fake systemctl; no host service call."""
    tool = tmp_path / "systemctl"
    tool.write_text(
        '#!/usr/bin/env bash\nset -eu\nprintf \'%s\\n\' "$*" >>"$CALLS"\nif [[ $1 == show && $* == *LoadState* ]]; then\n case $2 in systemd-networkd.service|systemd-networkd.socket|cloud-init.service|sshd.service|sshd.socket) echo loaded;; *) echo not-found;; esac\nelif [[ $1 == show && $* == *ActiveState* ]]; then echo inactive; fi\n'
    )
    tool.chmod(0o700)
    original = (LAB / "upgrade-pair-guest.sh").read_text()
    prefix, separator, _ = original.rpartition('\npair_main "$@"')
    assert separator
    script = tmp_path / "network-helper.sh"
    script.write_text(prefix + "\npair_stop_guest_network_managers\n")
    calls = tmp_path / "calls"
    subprocess.run(
        ("/usr/bin/bash", str(script)),
        check=True,
        capture_output=True,
        env={"PATH": str(tmp_path) + ":/usr/bin:/bin", "CALLS": str(calls)},
        timeout=5,
    )
    observed = calls.read_text().splitlines()
    stop = next(
        index for index, line in enumerate(observed) if line.startswith("stop ")
    )
    for unit in (
        "systemd-networkd.service",
        "systemd-networkd.socket",
        "cloud-init.service",
        "sshd.socket",
        "sshd.service",
    ):
        assert observed.index("mask --runtime " + unit) < stop
        assert unit in observed[stop].split()[1:]
    assert original.index("\tpair_stop_guest_network_managers\n") < original.index(
        '\tip address add "$address" dev "$iface"'
    )


def test_phase_two_requires_explicit_full_user_release(tmp_path: Path) -> None:
    module = _module()
    config = _config(tmp_path)
    config["phase"] = 2
    config["previous"] = {"path": str(tmp_path / "previous"), "sha256": "a" * 64}
    with pytest.raises(module.HarnessError):
        module.validate_config(config)
    config["user_release"] = {"path": str(tmp_path / "release"), "sha256": "b" * 64}
    module.validate_config(config)
    config["phase"] = 1
    config["previous"] = None
    with pytest.raises(module.HarnessError):
        module.validate_config(config)


def test_current_phase_two_guest_and_validator_share_actual_activation_boundary(
    tmp_path: Path,
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    guest = (LAB / "upgrade-pair-guest.sh").read_text()
    marker = "OMARCHY_UPGRADE_PAIR phase=2 role=%s boundary=interactive-native-activation accepted=false"
    assert marker in guest
    assert guest.index("lifecycle.py initial-activate") < guest.index(marker)
    assert guest.index("policy-image-preparer status") < guest.index(marker)
    serial = tmp_path / "serial.log"
    serial.write_text(
        marker.replace("%s", "laptop")
        + "\nOMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false\n"
    )
    module.validate_guest_boundary(serial, "laptop", 2, "a" * 64, decoder)
    serial.write_text(serial.read_text().replace("guest_exit=0", "guest_exit=65"))
    with pytest.raises(module.HarnessError, match="native activation boundary"):
        module.validate_guest_boundary(serial, "laptop", 2, "a" * 64, decoder)


@pytest.mark.parametrize(
    "extra",
    [
        b"OMARCHY_UPGRADE_PAIR guest_exit=65 accepted=false\n",
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false\n",
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false trailing\n",
        b"OMARCHY_UPGRADE_PAIR unexpected=true\n",
    ],
)
def test_refuses_extra_or_forged_terminal_records(tmp_path: Path, extra: bytes) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    for contents in (
        _serial() + extra,
        extra + _serial(),
        _serial().replace(
            b"OMARCHY_UPGRADE_PAIR phase=1", extra + b"OMARCHY_UPGRADE_PAIR phase=1"
        ),
    ):
        serial.write_bytes(contents)
        with pytest.raises(module.HarnessError):
            module.extract_public(serial, "main", "a" * 64, decoder)


def test_retained_source_executes_original_bytes_after_staged_path_replacement(
    tmp_path: Path,
) -> None:
    raw_module = _load("upgrade-pair-harness")
    source, manifest, digest = _verified_source_fixture(tmp_path)
    assert _harness(raw_module)
    stage = raw_module.stage_verified_source(
        source, manifest, digest, tmp_path / "stage"
    )
    path = stage / "privilege/lab/upgrade-pair-enrollment.py"
    path.chmod(0o600)
    path.write_text("raise RuntimeError('unvetted replacement executed')\n")
    # The production loader is deliberately exercised: its verified byte cache
    # belongs to this module instance and must survive a pathname replacement.
    loaded = raw_module.load_verified_source(path, "retained_source_regression")
    assert loaded.__dict__["VALUE"] == "pinned"


def test_optional_blocker_is_strictly_phase_two_and_explicitly_pinned(
    tmp_path: Path,
) -> None:
    module = _module()
    config = _config(tmp_path)
    blocker = {
        "candidate": config["candidate"],
        "approval": {"path": str(tmp_path / "approval"), "sha256": "b" * 64},
        "installer_sha256": "c" * 64,
    }
    with pytest.raises(module.HarnessError):
        module.validate_config({**config, "blocker": blocker})
    config["phase"] = 2
    config["previous"] = {"path": str(tmp_path / "previous"), "sha256": "a" * 64}
    config["user_release"] = {"path": str(tmp_path / "release"), "sha256": "b" * 64}
    module.validate_config(config)
    module.validate_config({**config, "blocker": blocker})
    for extra in (
        {"count": 1},
        {"test_root": "/tmp/fake"},
        {"installer_sha256": "invalid"},
    ):
        with pytest.raises(module.HarnessError):
            module.validate_config({**config, "blocker": {**blocker, **extra}})


def _blocker_report() -> dict[str, object]:
    # Parser-only fixture. Never presented as actual guest acceptance evidence.
    request, plan = "1" * 32, "2" * 64
    return {
        "version": 1,
        "kind": "actual-paired-positive-blocker",
        "accepted": False,
        "config_sha256": "a" * 64,
        "source_sha256": "b" * 64,
        "nonce": "c" * 64,
        "network_sha256": "d" * 64,
        "candidate_sha256": "e" * 64,
        "plan_sha256": plan,
        "request_id": request,
        "inventory": {
            "kind": "exact-current-37-role-catalogue",
            "inventory_sha256": "6" * 64,
            "roles": 37,
            "compatibility_approval": "verified-unused-non-authorizing",
        },
        "policy_preparation": {
            "source": "reused-after-fresh-live-native-measurement",
            "review": "reused-byte-identical",
            "image": "reused-identical-content-addressed-profile",
        },
        "refusal": {
            "accepted": False,
            "request_id": request,
            "plan_sha256": plan,
            "pmnt_closes_admission": True,
            "actual_positive_count": {
                "active_committed_jobs": 1,
                "admission_closed": True,
                "scopes_closed": True,
            },
            "upgrade_exit": 2,
            "actual_journal": {
                "phase": "prepared",
                "journal_sha256": "f" * 64,
                "verified_native_receipts": [
                    {"operation": "inspect", "sha256": "4" * 64},
                    {"operation": "reconcile", "sha256": "5" * 64},
                ],
            },
        },
        "terminal": {
            "accepted": False,
            "request_id": request,
            "state": "exited",
            "code": 0,
            "actual_outcome_sha256": "3" * 64,
            "laptop_cli_exit_confirmation": "root-controller-must-match-real-laptop-log",
        },
    }


def _blocker_frame(report: dict[str, object]) -> bytes:
    encoded = (
        json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    return b"OMARCHY_UPGRADE_BLOCKER_REPORT " + base64.b64encode(encoded) + b"\n"


def test_blocker_reports_are_optional_only_when_not_requested(tmp_path: Path) -> None:
    module = _module()
    serial = tmp_path / "serial.log"
    serial.write_bytes(b"ordinary actual diagnostic\n")
    arguments = {
        "nonce": "c" * 64,
        "network": "d" * 64,
        "candidate": "e" * 64,
        "source": "b" * 64,
    }
    assert module.validate_blocker_report(serial, expected=None, **arguments) is None
    with pytest.raises(module.HarnessError, match="lacks one actual"):
        module.validate_blocker_report(serial, expected="a" * 64, **arguments)
    report = _blocker_report()
    serial.write_bytes(_blocker_frame(report))
    assert (
        module.validate_blocker_report(serial, expected="a" * 64, **arguments) == report
    )
    with pytest.raises(module.HarnessError, match="unrequested"):
        module.validate_blocker_report(serial, expected=None, **arguments)
    serial.write_bytes(_blocker_frame(report) * 2)
    with pytest.raises(module.HarnessError, match="lacks one actual"):
        module.validate_blocker_report(serial, expected="a" * 64, **arguments)


@pytest.mark.parametrize(
    "mutation",
    [
        "config",
        "candidate",
        "nonce",
        "source",
        "count",
        "exit",
        "terminal",
        "claimed-cli",
        "extra",
    ],
)
def test_blocker_report_rejects_wrong_binding_or_incomplete_boundaries(
    tmp_path: Path, mutation: str
) -> None:
    module = _module()
    report = _blocker_report()
    if mutation in {"config", "candidate", "source"}:
        report[mutation + "_sha256"] = "0" * 64
    elif mutation == "nonce":
        report["nonce"] = "0" * 64
    elif mutation == "extra":
        report["fake_acceptance"] = True
    else:
        refusal, terminal = report["refusal"], report["terminal"]
        assert isinstance(refusal, dict)
        assert isinstance(terminal, dict)
        if mutation == "count":
            refusal["actual_positive_count"] = {
                "active_committed_jobs": 0,
                "admission_closed": True,
                "scopes_closed": True,
            }
        elif mutation == "exit":
            refusal["upgrade_exit"] = 0
        elif mutation == "terminal":
            terminal["code"] = 1
        else:
            terminal["laptop_cli_exit_confirmation"] = "claimed-without-real-cli-log"
    serial = tmp_path / "serial.log"
    serial.write_bytes(_blocker_frame(report))
    with pytest.raises(module.HarnessError):
        module.validate_blocker_report(
            serial,
            expected="a" * 64,
            nonce="c" * 64,
            network="d" * 64,
            candidate="e" * 64,
            source="b" * 64,
        )


def _json_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _seed_fixture(module: ModuleType) -> TypeGuard[SeedFixture]:
    return all(
        callable(getattr(module, name, None))
        for name in ("copy_candidate", "legacy_candidate", "approval_bundle")
    )


def test_blocker_seed_stages_actual_pinned_candidate_and_approval_from_verified_bytes(
    tmp_path: Path,
) -> None:
    matrix = (
        ROOT
        / ".privilege-build/root-upgrade-runtime-source-20261103-modern-retire-lock-controlled/matrix-inputs.json"
    )
    if not matrix.is_file():
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") == "1":
            pytest.fail("mandatory lab actual current candidate/approval inputs absent")
        pytest.skip("optional private authenticated candidate/approval inputs absent")
    values: object = json.loads(matrix.read_bytes())
    assert _json_object(values)
    current_value, candidate_value, approval_value, approval_pin_value = (
        values["candidate"],
        values["candidate_sha256"],
        values["approval"],
        values["approval_sha256"],
    )
    assert isinstance(current_value, str)
    assert isinstance(candidate_value, str)
    assert isinstance(approval_value, str)
    assert isinstance(approval_pin_value, str)
    current = Path(current_value)
    catalogue: object = json.loads((current / "manifest.json").read_bytes())
    assert _json_object(catalogue)
    artifacts = catalogue["artifacts"]
    assert _json_object(artifacts)
    installer = artifacts["root_lifecycle_executor"]
    assert _json_object(installer)
    installer_pin = installer["sha256"]
    assert isinstance(installer_pin, str)
    module = _module()
    fixture = _load("upgrade-fixture")
    assert _seed_fixture(fixture)
    source = tmp_path / "source"
    source.mkdir()
    rows: list[bytes] = []
    for name in (
        "privilege/lab/upgrade-pair-blocker.py",
        "privilege/packaging/bootstrap-upgrade.py",
    ):
        contents = (ROOT / name).read_bytes()
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents)
        rows.append(
            hashlib.sha256(contents).hexdigest().encode()
            + b"  "
            + name.encode()
            + b"\n"
        )
    manifest = b"".join(rows)
    source_pin = hashlib.sha256(manifest).hexdigest()
    staged = module.stage_verified_source(
        source, manifest, source_pin, tmp_path / "staged"
    )
    original_bootstrap = (
        staged / "privilege/packaging/bootstrap-upgrade.py"
    ).read_bytes()
    # Replacement after staging must never become the seed's executed bootstrap.
    changed = staged / "privilege/packaging/bootstrap-upgrade.py"
    changed.chmod(0o600)
    changed.write_text("raise RuntimeError('unverified replacement')\n")
    config = _config(tmp_path)
    config["phase"] = 2
    config["source"] = {"path": str(source), "sha256": source_pin}
    config["user_release"] = {
        "path": "/home/ntw/.local/share/omarchy-auth-prompts/releases/fb2b2dd",
        "sha256": "0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4",
    }
    config["blocker"] = {
        "candidate": {"path": str(current), "sha256": candidate_value},
        "approval": {"path": approval_value, "sha256": approval_pin_value},
        "installer_sha256": installer_pin,
    }
    seed = tmp_path / "seed"
    seed.mkdir(mode=0o700)
    emitted = module.stage_blocker_seed(config, staged, seed, fixture)
    assert (
        hashlib.sha256((seed / "blocker-inputs.json").read_bytes()).hexdigest()
        == emitted
    )
    assert (seed / "bootstrap-upgrade.py").read_bytes() == original_bootstrap
    assert (
        hashlib.sha256(
            (seed / "current-candidate/manifest.json").read_bytes()
        ).hexdigest()
        == candidate_value
    )
    assert (
        hashlib.sha256(
            (seed / "current-candidate/root/install-root.py").read_bytes()
        ).hexdigest()
        == installer_pin
    )
    copied_approval = fixture.approval_bundle(
        seed / "approval", approval_pin_value, candidate_value
    )
    assert len(copied_approval) == 3
    assert (seed / "source-manifest-sha256").read_text().strip() == source_pin


def _journal_record(
    record: bytes,
    *,
    prefix: bytes = b"[   11.911579] omarchy-privilege-lab-guest[379]: ",
) -> bytes:
    return prefix + record


def test_exact_actual_journal_prefix_normalizes_phase_one_control(
    tmp_path: Path,
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    serial.write_bytes(
        b"\n".join(_journal_record(line) for line in _serial().splitlines()) + b"\n"
    )
    assert module.extract_public(serial, "main", "a" * 64, decoder) == _public()


@pytest.mark.parametrize(
    "prefix",
    [
        b"kernel-prefix ",
        b"[   11.911579] another-service[379]: ",
        b"[   11.911579] omarchy-privilege-lab-guest[0]: ",
        b"[   11.911579] omarchy-privilege-lab-guest[2147483648]: ",
        b"[   11.9115790000] omarchy-privilege-lab-guest[379]: ",
        b"[   11111111111.911579] omarchy-privilege-lab-guest[379]: ",
        b"[   11.911579] omarchy-privilege-lab-guest[379]: forged-prefix ",
    ],
)
def test_unknown_or_unbounded_journal_prefix_refuses(
    tmp_path: Path, prefix: bytes
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    serial.write_bytes(
        b"\n".join(
            _journal_record(line, prefix=prefix) for line in _serial().splitlines()
        )
        + b"\n"
    )
    with pytest.raises(module.HarnessError, match="journal prefix"):
        module.extract_public(serial, "main", "a" * 64, decoder)


@pytest.mark.parametrize(
    "failure",
    [
        b"OMARCHY_UPGRADE_PAIR guest_exit=65 accepted=false",
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false",
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false forged_suffix",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP unknown=true accepted=false",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP actual_gui_ready=1 accepted=false trailing",
    ],
)
def test_journal_wrapping_does_not_hide_duplicate_failure_or_forged_suffix(
    tmp_path: Path, failure: bytes
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    serial.write_bytes(
        b"\n".join(_journal_record(line) for line in (*_serial().splitlines(), failure))
        + b"\n"
    )
    with pytest.raises(module.HarnessError):
        module.extract_public(serial, "main", "a" * 64, decoder)


def test_only_three_exact_desktop_diagnostics_are_ignored_as_nonproof(
    tmp_path: Path,
) -> None:
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    serial = tmp_path / "serial.log"
    records = [
        b"OMARCHY_UPGRADE_PAIR_DESKTOP actual_gui_ready=1 accepted=false",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP software_token_started=1 retained_backend=true accepted=false",
        b"OMARCHY_UPGRADE_PAIR phase=2 role=laptop boundary=interactive-native-activation accepted=false",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP software_token_stopped=1 original_acl_restored=true accepted=false",
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false",
    ]
    serial.write_bytes(b"\n".join(_journal_record(line) for line in records) + b"\n")
    module.validate_guest_boundary(serial, "laptop", 2, "a" * 64, decoder)
    serial.write_bytes(
        b"\n".join(
            _journal_record(line)
            for line in (records[0], records[1], records[3], records[4])
        )
        + b"\n"
    )
    with pytest.raises(module.HarnessError, match="native activation boundary"):
        module.validate_guest_boundary(serial, "laptop", 2, "a" * 64, decoder)


def test_blocker_report_uses_the_same_strict_actual_journal_normalization(
    tmp_path: Path,
) -> None:
    module = _module()
    serial = tmp_path / "serial.log"
    serial.write_bytes(_journal_record(_blocker_frame(_blocker_report())))
    assert (
        module.validate_blocker_report(
            serial,
            expected="a" * 64,
            nonce="c" * 64,
            network="d" * 64,
            candidate="e" * 64,
            source="b" * 64,
        )
        is not None
    )
    serial.write_bytes(b"other-process: " + _blocker_frame(_blocker_report()))
    with pytest.raises(module.HarnessError, match="journal prefix"):
        module.validate_blocker_report(
            serial,
            expected="a" * 64,
            nonce="c" * 64,
            network="d" * 64,
            candidate="e" * 64,
            source="b" * 64,
        )


def test_actual_completed_guest_collection_can_be_revalidated_without_rewriting_failed_artifacts() -> (
    None
):
    collection = (
        ROOT
        / ".privilege-build/root-upgrade-paired-lab-source-20261103-single-record/source/.privilege-build/phase1-attempts/pair-preparation.7n2te1ne/collections/pair.28_cmnmm"
    )
    if not (collection / "collection.json").is_file():
        if os.environ.get("OMARCHY_PRIVILEGE_LAB") == "1":
            pytest.fail(
                "mandatory actual journal-prefixed paired phase-one evidence absent"
            )
        pytest.skip("optional private actual paired phase-one evidence absent")
    paths = [
        collection / "collection.json",
        collection / "guest-validation.json",
        collection / "main/serial.log",
        collection / "laptop/serial.log",
    ]
    before = {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths
    }
    status: object = json.loads((collection / "collection.json").read_bytes())
    assert _json_object(status)
    nonce = status["nonce"]
    assert isinstance(nonce, str)
    module = _module()
    decoder = _load("upgrade-pair-enrollment")
    assert _decoder(decoder)
    report = module.revalidate_phase1(
        collection, before[str(collection / "collection.json")], nonce, decoder
    )
    assert report["accepted"] is False
    assert report["revalidation"] == "actual-phase1-public-facts"
    assert report["main_serial_sha256"] == before[str(collection / "main/serial.log")]
    assert (
        report["laptop_serial_sha256"] == before[str(collection / "laptop/serial.log")]
    )
    assert {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths
    } == before


def test_phase_one_keeps_captured_main_but_phase_two_enrolls_both_current() -> None:
    module = _module()
    assert module.initial_candidate_kind("main", 1) == "captured-legacy"
    assert module.initial_candidate_kind("laptop", 1) == "current"
    assert module.initial_candidate_kind("main", 2) == "current"
    assert module.initial_candidate_kind("laptop", 2) == "current"
    for phase in (0, 3, True):
        with pytest.raises(module.HarnessError):
            module.initial_candidate_kind("main", phase)
    guest = (LAB / "upgrade-pair-guest.sh").read_text()
    assert "profile=legacy-enroll" not in guest
    assert "collect_mode=collect-preview" in guest
    assert "image_extra=(--source-preview)" in guest


@pytest.mark.parametrize(("phase", "expected"), [(1, "resize /dev/vdb\n"), (2, "")])
def test_reused_main_phase_two_data_is_not_resized_again(
    tmp_path: Path, phase: int, expected: str
) -> None:
    guest = (LAB / "upgrade-pair-guest.sh").read_text()
    start = guest.index(
        "\tif [[ $role == main ]]; then\n\t\t[[ $(blockdev --getsize64 /dev/vdb)"
    )
    end = guest.index('\n\tinstall --directory --mode 0700 "$data"', start)
    actual_block = guest[start:end]
    # Execute the actual sizing block with ordinary shell functions. No device,
    # guest, filesystem resize, root command or native authority is touched.
    script = (
        'set -euo pipefail\nrole=main\nphase=$1\nblockdev() { [[ $* == "--getsize64 /dev/vdb" ]]; printf "4294967296\\n"; }\nresize2fs() { printf "resize %s\\n" "$*"; }\n'
        + actual_block
    )
    result = subprocess.run(
        ("/usr/bin/bash", "-c", script, "main-data-sizing", str(phase)),
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.stdout == expected


def test_reused_main_data_still_requires_exact_four_gib_size(tmp_path: Path) -> None:
    guest = (LAB / "upgrade-pair-guest.sh").read_text()
    start = guest.index(
        "\tif [[ $role == main ]]; then\n\t\t[[ $(blockdev --getsize64 /dev/vdb)"
    )
    end = guest.index('\n\tinstall --directory --mode 0700 "$data"', start)
    script = (
        'set -euo pipefail\nrole=main\nphase=2\nblockdev() { printf "268435456\\n"; }\nresize2fs() { exit 99; }\n'
        + guest[start:end]
    )
    result = subprocess.run(
        ("/usr/bin/bash", "-c", script), check=False, capture_output=True, timeout=5
    )
    assert result.returncode != 0
    assert result.returncode != 99
