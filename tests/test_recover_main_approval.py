"""Tests for the fixed epoch-2 policy recovery state machine."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import sys
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, override

import pytest
import recover_main_approval as recovery_tool

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType


class _Module(Protocol):
    RecoveryError: type[Exception]
    Backend: type
    Paths: type
    Plan: type
    Recovery: type

    def digest_loaded_executable(self, path: Path, *, required_uid: int) -> str: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(
        hasattr(value, name)
        for name in (
            "RecoveryError",
            "Backend",
            "Paths",
            "Plan",
            "Recovery",
            "_inspect_line",
            "_active_line",
        )
    )


def _module() -> _Module:
    path = Path(__file__).resolve().parent.parent / "tools/recover_main_approval.py"
    loader = SourceFileLoader("recover_main_approval", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("recovery module has an invalid test interface")
    return module


@dataclass
class _Backend:
    module: _Module
    files: dict[Path, bytes]
    digests: dict[Path, str]
    active_services: set[str] = field(default_factory=set)
    calls: list[tuple[str, ...]] = field(default_factory=list)
    scopes_are_empty: bool = True
    context_checked: bool = False
    backups: list[tuple[Path, tuple[Path, ...]]] = field(default_factory=list)
    cgroup_is_settled: bool = True
    bad_loaded_digest: bool = False
    raise_activate: bool = False

    def clean_stopped_sockets(self) -> None:
        if self.active_services:
            raise AssertionError("socket cleanup preceded service stop")

    def wait_ready(self) -> None:
        if len(self.active_services) != 2:
            raise AssertionError("readiness preceded service startup")

    def require_apply_context(self) -> None:
        self.context_checked = True

    def read(self, path: Path) -> bytes:
        return self.files[path]

    def replace(self, path: Path, contents: bytes) -> None:
        self.files[path] = contents

    def link_replace(self, destination: Path, source: Path) -> None:
        self.files[destination] = self.files[source]

    def backup(self, destination: Path, sources: tuple[Path, ...]) -> None:
        self.backups.append((destination, sources))

    def digest(self, path: Path) -> str:
        return self.digests[path]

    def run(self, argv: Sequence[str]) -> str:
        command = tuple(argv)
        self.calls.append(command)
        if command == ("/usr/libexec/omarchy-privilege/broker-control.py",):
            return json.dumps(
                {
                    "admission_closed": True,
                    "scopes_closed": True,
                    "active_committed_jobs": 0,
                }
            )
        if command[-2:] == ("stop", "omarchy-privilege-seat.service"):
            self.active_services.discard("omarchy-privilege-seat.service")
            return ""
        if command[-2:] == ("stop", "omarchy-privilege-broker.service"):
            self.active_services.discard("omarchy-privilege-broker.service")
            return ""
        if command[-2:] == ("start", "omarchy-privilege-broker.service"):
            self.active_services.add("omarchy-privilege-broker.service")
            return ""
        if command[-2:] == ("start", "omarchy-privilege-seat.service"):
            self.active_services.add("omarchy-privilege-seat.service")
            return ""
        if (
            command[0] == "/usr/libexec/omarchy-privilege/policy-image-preparer"
            and command[1] == "inspect"
        ):
            return _inspect_line()
        if (
            command[0] == "/usr/libexec/omarchy-privilege/policy-image-preparer"
            and command[1] == "activate"
        ):
            if self.raise_activate:
                raise RuntimeError("native activation transport failed")
            paths = self.module.Paths()
            self.files[paths.mode] = b"enabled\n"
            return _active_line()
        if command == (
            "/usr/libexec/omarchy-privilege/policy-image-preparer",
            "status",
        ):
            return _active_line()
        if command == (
            "/usr/libexec/omarchy-privilege/policy-image-preparer",
            "maintenance",
        ):
            return "maintenance=entered\n"
        raise AssertionError(command)

    def active(self, unit: str) -> bool:
        return unit in self.active_services

    def loaded_digest(self, unit: str) -> str:
        if self.bad_loaded_digest:
            return "0" * 64
        return {
            "omarchy-privilege-broker.service": "0fa500ae35c76661b3c76867e26a6dd6db7b126fc21cb92e7d59a458d9be1091",
            "omarchy-privilege-seat.service": "d029d70f780abfe550a36fd0ebc1f761850a517ef5637e4eb5062187ed0cffa4",
        }[unit]

    def scopes_empty(self, path: Path) -> bool:
        return self.scopes_are_empty

    def cgroup_settled(self, path: Path) -> bool:
        return self.cgroup_is_settled


def _plan(module: _Module) -> object:
    return module.Plan(
        source_sha256="a" * 64,
        review_sha256="b" * 64,
        profile_id="c" * 128,
        image_sha256="c" * 64,
        enrollment_sha256="d" * 64,
        review_evidence_sha256="e" * 64,
        manifest_sha256="f" * 64,
    )


def _inspect_line() -> str:
    return f"profile=verified profile_id={'c' * 128} source_tree_sha256={'a' * 64} image_sha256={'c' * 64} verity_sha256={'c' * 64}\n"


def _active_line() -> str:
    return f"profile=active profile_id={'c' * 128}\n"


def _backend(module: _Module) -> _Backend:
    paths = module.Paths()
    plan = _plan(module)
    staged = paths.staged_profile(plan)
    policy = {
        "version": 1,
        "profile": "28619fa3da6a2facb6c3048351d3af38cb3e897f8352cc9730fe6be317d5de068f887aeb9c42a5ea58aca92383b7c3ee2734175152f3f4e64b72e5899131c0e1",
        "policy_generation": 1,
    }
    digests = {
        Path(
            "/usr/libexec/omarchy-privilege/privilege-broker"
        ): "0fa500ae35c76661b3c76867e26a6dd6db7b126fc21cb92e7d59a458d9be1091",
        Path(
            "/usr/libexec/omarchy-privilege/privilege-seat-popup-service"
        ): "d029d70f780abfe550a36fd0ebc1f761850a517ef5637e4eb5062187ed0cffa4",
        Path(
            "/usr/libexec/omarchy-privilege/policy-image-preparer"
        ): "f4d4b876a11d9306c0f8f07a16fb611165f626e9e5d5cd40662154a952fbb12a",
        Path(
            "/usr/libexec/omarchy-privilege/broker-control.py"
        ): "9551fb76dac3274c4d8e9229b5b8ee5be5d2e235fa8f6da44f06b0a8cddea9c8",
    }
    digests[paths.policy] = (
        "4f82584ee5f95c78c049b470320b0aec464ff601af5dd31f4fbad69cdcf4c887"
    )
    digests.update(
        {
            staged / "policy.squashfs": "c" * 64,
            staged / "policy.enrollment": "d" * 64,
            staged / "policy.review": "e" * 64,
            staged / "manifest.json": "f" * 64,
        }
    )
    return _Backend(
        module,
        files={
            paths.mode: b"disabled\n",
            paths.epoch: b"2\n",
            paths.policy: json.dumps(policy).encode(),
            paths.image: b"old image",
            paths.enrollment: b"old enrollment",
            paths.review: b"old review",
            paths.manifest: b"old manifest",
            staged / "policy.squashfs": b"new image",
            staged / "policy.enrollment": b"new enrollment",
            staged / "policy.review": b"new review",
            staged / "manifest.json": b"new manifest",
        },
        digests=digests,
    )


def test_check_accepts_a_completed_injected_plan() -> None:
    module = _module()

    module.Recovery(_backend(module), plan=_plan(module)).check()


def test_apply_replaces_only_profile_bound_files_and_preserves_epoch() -> None:
    module = _module()
    backend = _backend(module)
    paths = module.Paths()
    recovery = module.Recovery(backend, plan=_plan(module))

    recovery.apply()

    policy = json.loads(backend.files[paths.policy])
    assert backend.context_checked
    assert backend.files[paths.epoch] == b"2\n"
    assert backend.files[paths.mode] == b"enabled\n"
    assert policy["profile"] == "c" * 128
    assert policy["policy_generation"] == 2
    assert backend.active_services == {
        "omarchy-privilege-broker.service",
        "omarchy-privilege-seat.service",
    }
    assert backend.backups
    assert backend.backups[0][0] == paths.backup


def test_apply_refuses_live_scopes_before_stopping_services() -> None:
    module = _module()
    backend = _backend(module)
    backend.scopes_are_empty = False

    with pytest.raises(module.RecoveryError, match="scope"):
        module.Recovery(backend, plan=_plan(module)).apply()

    assert backend.calls == []


def test_check_refuses_a_changed_installed_artifact() -> None:
    module = _module()
    backend = _backend(module)
    artifact = Path("/usr/libexec/omarchy-privilege/privilege-broker")
    backend.digests[artifact] = "0" * 64

    with pytest.raises(module.RecoveryError, match="artifact"):
        module.Recovery(backend, plan=_plan(module)).check()


def test_apply_refuses_a_populated_scope_cgroup_before_pm_nt() -> None:
    module = _module()
    backend = _backend(module)
    backend.cgroup_is_settled = False

    with pytest.raises(module.RecoveryError, match="cgroup"):
        module.Recovery(backend, plan=_plan(module)).apply()

    assert backend.calls == []


def test_loaded_binary_mismatch_fails_closed_after_activation() -> None:
    module = _module()
    backend = _backend(module)
    backend.bad_loaded_digest = True

    with pytest.raises(module.RecoveryError, match="unexpected executable"):
        module.Recovery(backend, plan=_plan(module)).apply()

    assert (
        "/usr/libexec/omarchy-privilege/policy-image-preparer",
        "maintenance",
    ) in backend.calls


def test_partial_activation_failure_enters_native_maintenance() -> None:
    module = _module()
    backend = _backend(module)
    backend.raise_activate = True

    with pytest.raises(RuntimeError, match="native activation transport failed"):
        module.Recovery(backend, plan=_plan(module)).apply()

    assert (
        "/usr/libexec/omarchy-privilege/policy-image-preparer",
        "maintenance",
    ) in backend.calls


def test_hashes_a_proc_exe_kernel_link_after_opening_it() -> None:
    module = _module()

    digest = module.digest_loaded_executable(
        Path("/proc/self/exe"), required_uid=Path("/proc/self/exe").stat().st_uid
    )

    assert len(digest) == 64


def _socket_test_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    def stopped_pid(unit: str, *, active: bool) -> int:
        assert not active
        return 0

    def details(spec: recovery_tool.ServiceSocket) -> os.stat_result:
        return spec.path.lstat()

    monkeypatch.setattr(recovery_tool, "_service_pid", stopped_pid)
    monkeypatch.setattr(recovery_tool, "_socket_details", details)


def test_cleanup_removes_a_confirmed_dead_listener(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _socket_test_guards(monkeypatch)
    path = tmp_path / "dead.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
    spec = recovery_tool.ServiceSocket(path, "test.service", 0, 0o700, 0, 0o600)

    recovery_tool.remove_dead_service_socket(spec)

    assert not path.exists()


def test_cleanup_preserves_a_listener_even_if_systemd_reports_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _socket_test_guards(monkeypatch)
    path = tmp_path / "live.sock"
    spec = recovery_tool.ServiceSocket(path, "test.service", 0, 0o700, 0, 0o600)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
        listener.listen(1)

        with pytest.raises(recovery_tool.RecoveryError, match="still has a listener"):
            recovery_tool.remove_dead_service_socket(spec)

        assert path.exists()


def test_backup_hashes_saved_bytes_and_flushes_checksum_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "root-policy-v1.json"
    source.write_bytes(b"original")
    destination = tmp_path / "staging/backups/saved"
    flushed: list[str] = []
    real_fsync = os.fsync

    def secure_file(path: Path) -> None:
        assert path.is_file()

    def secure_directory(path: Path, *, create: bool) -> None:
        if create:
            path.mkdir(parents=True, exist_ok=True)
        assert path.is_dir()

    def fsync(descriptor: int) -> None:
        flushed.append(str(Path(f"/proc/self/fd/{descriptor}").readlink()))
        real_fsync(descriptor)

    class ChangingBackend(recovery_tool.Backend):
        @override
        def read(self, path: Path) -> bytes:
            contents = super().read(path)
            if path == source:
                source.write_bytes(b"replacement")
            return contents

    monkeypatch.setattr(recovery_tool, "_secure_regular", secure_file)
    monkeypatch.setattr(recovery_tool, "_secure_directory", secure_directory)
    monkeypatch.setattr(recovery_tool.os, "fsync", fsync)

    ChangingBackend().backup(destination, (source,))

    saved = (destination / source.name).read_bytes()
    assert saved == b"original"
    assert source.read_bytes() == b"replacement"
    assert json.loads((destination / "sha256.json").read_bytes()) == {
        source.name: hashlib.sha256(saved).hexdigest()
    }
    assert any(path.endswith("/sha256.json") for path in flushed)
