"""Contracts for the fixed root-only remote privilege lifecycle executor."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import privilege_root_lifecycle
import privilege_router
import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import ModuleType


class _Lifecycle(Protocol):
    def initial_activate(self) -> None: ...

    def maintenance(self) -> int: ...

    def disable(self) -> int: ...


class _SystemBackend(Protocol):
    def write_disabled(self, path: Path) -> None: ...

    def run(self, argv: Sequence[str]) -> str: ...


class _Module(Protocol):
    LifecycleError: type[Exception]
    Paths: type
    BrokerStatus: type
    SystemBackend: Callable[[], _SystemBackend]

    def Lifecycle(self, backend: object, paths: object = ...) -> _Lifecycle: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(
        hasattr(value, name)
        for name in ("Lifecycle", "LifecycleError", "Paths", "BrokerStatus")
    )


def _module() -> _Module:
    path = Path(__file__).resolve().parent.parent / "privilege/packaging/lifecycle.py"
    loader = SourceFileLoader("privilege_lifecycle_executor", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("lifecycle executor has an invalid test interface")
    return module


@dataclass
class _Backend:
    module: _Module
    profile: str = "3" * 128
    image: str = "1" * 64
    verity: str = "2" * 64
    boot: str = "4" * 64
    context_ok: bool = True
    runtime_absent: bool = True
    services_active: bool = True
    broker: object | None = None
    fail: str | None = None
    mode: bytes = b"maintenance\n"
    epoch: bytes = b"1\n"
    events: list[str] = field(default_factory=list)

    def require_execution_context(self) -> None:
        self.events.append("context")
        if not self.context_ok:
            raise self.module.LifecycleError("not pid 1 namespaces")

    def secure_regular(self, path: Path) -> None:
        self.events.append(f"secure:{path.name}")

    def read(self, path: Path) -> bytes:
        names = {
            "installed": b"installed\n",
            "mode": self.mode,
            "profile-epoch": self.epoch,
            "root-policy-v1.json": json.dumps(
                {
                    "version": 1,
                    "boot_identity": self.boot,
                    "profile": self.profile,
                    "policy_generation": 1,
                },
                sort_keys=True,
            ).encode(),
            "profile-manifest.json": json.dumps(
                {
                    "state": "pending-activation",
                    "profile": {
                        "profile": "verified",
                        "profile_id": self.profile,
                        "image_sha256": self.image,
                        "verity_sha256": self.verity,
                    },
                },
                sort_keys=True,
            ).encode(),
            "public-enrollment-v2.json": json.dumps(
                {
                    "version": 2,
                    "local_machine": "laptop",
                    "routes": [{"seat": "laptop"}],
                },
                sort_keys=True,
            ).encode(),
        }
        self.events.append(f"read:{path.name}")
        return names[path.name]

    def boot_sha256(self) -> str:
        self.events.append("boot")
        return self.boot

    def fresh_runtime_absent(self, _paths: object) -> bool:
        self.events.append("fresh-runtime")
        return self.runtime_absent

    def prepare_scope_runtime(self, _path: Path) -> None:
        self.events.append("prepare-scope-runtime")

    def write_maintenance(self, _path: Path) -> None:
        self.events.append("write-maintenance")
        self.mode = b"maintenance\n"

    def write_disabled(self, _path: Path) -> None:
        self.events.append("write-disabled")
        self.mode = b"disabled\n"

    def run(self, argv: Sequence[str]) -> str:
        command = tuple(argv)
        self.events.append("run:" + " ".join(command))
        if self.fail is not None and self.fail in " ".join(command):
            raise self.module.LifecycleError(f"failed: {self.fail}")
        if command[0].endswith("policy-image-preparer"):
            if command[1] in {"activate", "status"}:
                return f"profile=active profile_id={self.profile}\n"
            if command[1] == "maintenance":
                self.epoch = b"2\n"
                return "maintenance=entered\n"
        return ""

    def daemon_reload(self) -> None:
        self.events.append("daemon-reload")

    def start(self, unit: str) -> None:
        self.events.append(f"start:{unit}")
        if self.fail == unit:
            raise self.module.LifecycleError(f"failed: {unit}")

    def stop(self, unit: str) -> None:
        self.events.append(f"stop:{unit}")

    def active(self, unit: str) -> bool:
        self.events.append(f"active:{unit}")
        return self.services_active

    def enable_boot_guard(self) -> None:
        self.events.append("enable:omarchy-privilege-boot-disable.service")
        if self.fail == "omarchy-privilege-boot-disable.service":
            raise self.module.LifecycleError("failed: boot guard")

    def broker_status(self) -> object | None:
        self.events.append("broker-status")
        return self.broker


def _lifecycle(module: _Module, backend: _Backend) -> _Lifecycle:
    return module.Lifecycle(backend, module.Paths())


def test_initial_activation_refuses_outside_pid_one_mount_and_cgroup_namespaces() -> (
    None
):
    module = _module()
    backend = _Backend(module, context_ok=False)

    with pytest.raises(module.LifecycleError, match="pid 1 namespaces"):
        _lifecycle(module, backend).initial_activate()

    assert backend.events == ["context"]


def test_initial_activation_orders_the_verified_profile_before_manual_services() -> (
    None
):
    module = _module()
    backend = _Backend(module)

    _lifecycle(module, backend).initial_activate()

    activate = next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer activate"
        )
    )
    broker = backend.events.index("start:omarchy-privilege-broker.service")
    seat = backend.events.index("start:omarchy-privilege-seat.service")
    assert activate < broker < seat
    assert backend.events.count("daemon-reload") == 1
    assert backend.events.count("enable:omarchy-privilege-boot-disable.service") == 1
    assert not any(
        event.startswith("run:") and "policy-transition" in event
        for event in backend.events
    )


def test_initial_activation_prepares_the_scope_runtime_before_the_broker() -> None:
    module = _module()
    backend = _Backend(module)

    _lifecycle(module, backend).initial_activate()

    activated = next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer activate"
        )
    )
    runtime = backend.events.index("prepare-scope-runtime")
    broker = backend.events.index("start:omarchy-privilege-broker.service")
    assert activated < runtime < broker


def test_initial_activation_refuses_a_current_profile_mismatch_before_commands() -> (
    None
):
    module = _module()
    backend = _Backend(module, profile="x" * 128)

    with pytest.raises(module.LifecycleError, match="profile"):
        _lifecycle(module, backend).initial_activate()

    assert not any(event.startswith("run:") for event in backend.events)


def test_initial_activation_preserves_the_primary_failure_after_reentering_maintenance() -> (
    None
):
    module = _module()
    backend = _Backend(module, fail="omarchy-privilege-seat.service")

    with pytest.raises(module.LifecycleError, match=r"omarchy-privilege-seat\.service"):
        _lifecycle(module, backend).initial_activate()

    failure = backend.events.index("start:omarchy-privilege-seat.service")
    maintenance = backend.events.index("write-maintenance", failure)
    assert (
        failure
        < maintenance
        < backend.events.index("stop:omarchy-privilege-seat.service", failure)
    )


def test_initial_activation_quiesces_after_a_failing_native_activation_attempt() -> (
    None
):
    module = _module()
    backend = _Backend(module, fail="policy-image-preparer activate")

    with pytest.raises(module.LifecycleError, match="policy-image-preparer activate"):
        _lifecycle(module, backend).initial_activate()

    assert backend.events.index("write-maintenance") > next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer activate"
        )
    )
    assert "stop:omarchy-privilege-seat.service" in backend.events


def test_maintenance_reports_committed_jobs_without_killing_the_broker() -> None:
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        broker=module.BrokerStatus(
            admission_closed=True, scopes_closed=True, active_committed_jobs=2
        ),
    )

    result = _lifecycle(module, backend).maintenance()

    assert result == 2
    assert (
        backend.events.index("write-maintenance")
        < backend.events.index("stop:omarchy-privilege-seat.service")
        < backend.events.index("broker-status")
    )
    assert not any("kill" in event or "wait" in event for event in backend.events)
    assert any(
        event == "run:/usr/libexec/omarchy-privilege/policy-image-preparer maintenance"
        for event in backend.events
    )


def test_maintenance_denies_a_missing_broker_after_the_feature_started() -> None:
    module = _module()
    backend = _Backend(module, runtime_absent=False, broker=None)

    with pytest.raises(module.LifecycleError, match="broker"):
        _lifecycle(module, backend).maintenance()

    assert "write-maintenance" in backend.events
    assert "stop:omarchy-privilege-seat.service" in backend.events
    assert not any(
        event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer maintenance"
        )
        for event in backend.events
    )


def test_disable_publishes_disabled_only_after_native_maintenance_advances_epoch() -> (
    None
):
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        broker=module.BrokerStatus(
            admission_closed=True, scopes_closed=True, active_committed_jobs=2
        ),
    )

    result = _lifecycle(module, backend).disable()

    maintenance = backend.events.index(
        "run:/usr/libexec/omarchy-privilege/policy-image-preparer maintenance"
    )
    disabled = backend.events.index("write-disabled")
    assert result == 2
    assert maintenance < disabled
    assert backend.mode == b"disabled\n"
    assert "stop:omarchy-privilege-broker.service" not in backend.events


@pytest.mark.parametrize(
    "broker",
    [
        None,
        (False, True),
        (True, False),
    ],
)
def test_disable_leaves_maintenance_when_settlement_does_not_complete(
    broker: tuple[bool, bool] | None,
) -> None:
    module = _module()
    backend = _Backend(module, runtime_absent=False)
    if broker is not None:
        admission, scopes = broker
        backend.broker = module.BrokerStatus(
            admission_closed=admission, scopes_closed=scopes, active_committed_jobs=0
        )

    with pytest.raises(module.LifecycleError):
        _lifecycle(module, backend).disable()

    assert backend.mode == b"maintenance\n"
    assert "write-disabled" not in backend.events


def test_disable_leaves_maintenance_when_native_settlement_fails() -> None:
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        broker=module.BrokerStatus(
            admission_closed=True, scopes_closed=True, active_committed_jobs=0
        ),
        fail="policy-image-preparer maintenance",
    )

    with pytest.raises(
        module.LifecycleError, match="policy-image-preparer maintenance"
    ):
        _lifecycle(module, backend).disable()

    assert backend.mode == b"maintenance\n"
    assert "write-disabled" not in backend.events


def test_initial_activation_enables_only_the_boot_cleanup_guard() -> None:
    module = _module()
    backend = _Backend(module)

    _lifecycle(module, backend).initial_activate()

    assert backend.events.count("enable:omarchy-privilege-boot-disable.service") == 1
    assert not any(
        event.startswith("enable:")
        and event != "enable:omarchy-privilege-boot-disable.service"
        for event in backend.events
    )


def test_boot_guard_failure_reenters_maintenance_without_disabling() -> None:
    module = _module()
    backend = _Backend(module, fail="omarchy-privilege-boot-disable.service")

    with pytest.raises(module.LifecycleError, match="boot guard"):
        _lifecycle(module, backend).initial_activate()

    assert backend.mode == b"maintenance\n"
    assert "write-disabled" not in backend.events
    assert "stop:omarchy-privilege-seat.service" in backend.events


def test_system_backend_rejects_an_arbitrary_systemctl_enable_unit() -> None:
    module = _module()
    backend = module.SystemBackend()

    with pytest.raises(module.LifecycleError, match="not approved"):
        backend.run(
            ("/usr/bin/systemctl", "enable", "omarchy-privilege-broker.service")
        )


def test_system_backend_writes_disabled_mode_0644_with_a_restrictive_umask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    mode = tmp_path / "mode"

    def allow_ancestors(_path: Path) -> bool:
        return True

    monkeypatch.setattr(module, "_secure_ancestors", allow_ancestors)
    previous = os.umask(0o077)
    try:
        backend.write_disabled(mode)
    finally:
        os.umask(previous)

    assert mode.read_bytes() == b"disabled\n"
    assert mode.stat().st_mode & 0o777 == 0o644


def test_fresh_postboot_disable_leaves_the_local_router_without_a_broker(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend(module, runtime_absent=True, broker=None)

    assert _lifecycle(module, backend).disable() == 0
    assert "fresh-runtime" in backend.events
    etc = tmp_path / "etc/omarchy-privilege"
    state = tmp_path / "var/lib/omarchy-privilege"
    etc.mkdir(parents=True, mode=0o700)
    state.mkdir(parents=True, mode=0o700)
    etc.chmod(0o700)
    state.chmod(0o700)
    (etc / "installed").write_bytes(b"installed\n")
    (state / "mode").write_bytes(backend.mode)
    (etc / "installed").chmod(0o600)
    (state / "mode").chmod(0o644)
    proof = privilege_root_lifecycle.RootPathProof(
        root=tmp_path, required_uid=os.getuid()
    )

    assert privilege_router.classify_with_broker(tmp_path, proof, None) is (
        privilege_root_lifecycle.RoutingDecision.LOCAL
    )


def test_boot_cleanup_unit_starts_only_the_fixed_disable_command() -> None:
    unit = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/omarchy-privilege-boot-disable.service"
    ).read_text(encoding="ascii")

    assert "ConditionPathExists=/etc/omarchy-privilege/installed\n" in unit
    assert "Wants=polkit.service\nAfter=polkit.service\n" in unit
    assert "Before=graphical.target\n" in unit
    assert "ExecStart=/usr/libexec/omarchy-privilege/install-root.py disable\n" in unit
    assert "WantedBy=multi-user.target\n" in unit
    assert "Private" not in unit
