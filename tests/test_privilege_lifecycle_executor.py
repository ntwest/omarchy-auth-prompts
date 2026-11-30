"""Contracts for the fixed root-only remote privilege lifecycle executor."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, final, override

import privilege_root_lifecycle
import privilege_router
import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from types import ModuleType


class _Lifecycle(Protocol):
    def initial_activate(self) -> None: ...

    def maintenance(self) -> int: ...

    def disable(self) -> int: ...

    def rollback(self) -> int: ...

    def recover_to_disabled(self) -> int: ...

    def boot_guard(self) -> int: ...

    def reactivate(self) -> None: ...

    def rebind(self) -> None: ...

    def quiesce(self) -> int: ...

    def sync_target_generations(self, generations: Mapping[str, int]) -> int: ...

    def restart(self) -> int: ...


class _BrokerStatus(Protocol):
    admission_closed: bool
    scopes_closed: bool
    active_committed_jobs: int


class _BrokerSettlement(Protocol):
    admission_closed: bool
    scopes_closed: bool
    authentication_settled: bool
    outcomes_settled: bool
    active_committed_jobs: int
    native_maintenance_complete: bool


class _ReactivationQuiescence(Protocol):
    replacement_ready: bool
    active_committed_jobs: int


class _CurrentPolicyWitness(Protocol):
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


class _ActivationTransaction(Protocol):
    state: str
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    root_policy_generation: int
    boot_sha256: str
    root_policy_sha256: str
    public_enrollment_sha256: str
    authority_instance_sha256: str


class _PreparedActivation(Protocol):
    profile_id: str
    profile_epoch: int
    active_instance_generation: int
    authority_instance_sha256: str


class _BrokerStatusFactory(Protocol):
    def __call__(
        self, admission_closed: bool, scopes_closed: bool, active_committed_jobs: int
    ) -> _BrokerStatus: ...


class _BrokerSettlementFactory(Protocol):
    def __call__(
        self,
        admission_closed: bool,
        scopes_closed: bool,
        authentication_settled: bool,
        outcomes_settled: bool,
        active_committed_jobs: int,
        native_maintenance_complete: bool = False,
    ) -> _BrokerSettlement: ...


class _ReactivationQuiescenceFactory(Protocol):
    def __call__(
        self, replacement_ready: bool, active_committed_jobs: int
    ) -> _ReactivationQuiescence: ...


class _CurrentPolicyWitnessFactory(Protocol):
    def __call__(
        self,
        profile_id: str,
        profile_epoch: int,
        active_instance_generation: int,
        root_policy_generation: int,
        boot_sha256: str,
        root_policy_sha256: str,
        public_enrollment_sha256: str,
        authority_instance_sha256: str,
    ) -> _CurrentPolicyWitness: ...


class _ActivationTransactionFactory(Protocol):
    def __call__(
        self,
        state: str,
        profile_id: str,
        profile_epoch: int,
        active_instance_generation: int,
        root_policy_generation: int,
        boot_sha256: str,
        root_policy_sha256: str,
        public_enrollment_sha256: str,
        authority_instance_sha256: str,
    ) -> _ActivationTransaction: ...


class _PreparedActivationParser(Protocol):
    def __call__(self, output: str) -> _PreparedActivation: ...


class _SystemBackend(Protocol):
    def ensure_authentication_lock(
        self, path: Path = ..., *, required_uid: int = ...
    ) -> None: ...

    def write_disabled(self, path: Path) -> None: ...

    def write_boot_guard_marker(
        self,
        boot: str,
        path: Path = ...,
        *,
        required_uid: int = ...,
        mode_path: Path | None = ...,
    ) -> None: ...

    def remove_boot_guard_marker(self, path: Path = ...) -> None: ...

    def closed_by_boot_guard(self, path: Path = ...) -> bool: ...

    def write_closed_by_boot_guard(
        self, path: Path = ..., *, required_uid: int = ...
    ) -> None: ...

    def run(self, argv: Sequence[str]) -> str: ...

    def start(self, unit: str) -> None: ...

    def broker_status(self) -> _BrokerStatus | None: ...

    def settle_broker(self) -> _BrokerSettlement: ...

    def prepare_restart(self) -> _ReactivationQuiescence: ...

    def quiesce_for_reactivation(self) -> _ReactivationQuiescence: ...


class _SubprocessModule(Protocol):
    def run(
        self, args: Sequence[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]: ...


class _TimeModule(Protocol):
    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...


class _Module(Protocol):
    LifecycleError: type[Exception]
    Paths: type
    BrokerStatus: _BrokerStatusFactory
    BrokerSettlement: _BrokerSettlementFactory
    ReactivationQuiescence: _ReactivationQuiescenceFactory
    CurrentPolicyWitness: _CurrentPolicyWitnessFactory
    ActivationTransaction: _ActivationTransactionFactory
    parse_prepared_activation: _PreparedActivationParser
    SystemBackend: Callable[[], _SystemBackend]
    subprocess: _SubprocessModule
    time: _TimeModule

    def Lifecycle(self, backend: object, paths: object = ...) -> _Lifecycle: ...

    def main(self, arguments: Sequence[str] | None = None) -> int: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return all(
        hasattr(value, name)
        for name in (
            "Lifecycle",
            "LifecycleError",
            "Paths",
            "BrokerStatus",
            "parse_prepared_activation",
            "subprocess",
            "time",
        )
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
    root_policy_generation: int = 1
    public_version: object = 2
    public_generation: object | None = None
    prepared_authority_sha: str = "7" * 64
    prepare_output: str | None = None
    context_ok: bool = True
    runtime_absent: bool = True
    services_active: bool = True
    broker: _BrokerStatus | None = None
    native_maintenance_complete: bool = False
    quiescence: _ReactivationQuiescence | None = None
    fail_quiesce: bool = False
    quiesce_failure_reason: str | None = None
    transaction_state: str = "pending"
    witness_profile: str | None = None
    fail: str | None = None
    mode: bytes = b"maintenance\n"
    epoch: bytes = b"1\n"
    marker: str | None = None
    flag: bool = False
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
                    "policy_generation": self.root_policy_generation,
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
            "public-enrollment-v2.json": self._public_enrollment(),
        }
        self.events.append(f"read:{path.name}")
        return names[path.name]

    def _public_enrollment(self) -> bytes:
        public: dict[str, object] = {
            "version": self.public_version,
            "local_machine": "laptop",
            "routes": [{"seat": "laptop"}],
        }
        if self.public_version == 3:
            public["policy_generation"] = (
                self.root_policy_generation
                if self.public_generation is None
                else self.public_generation
            )
        return json.dumps(public, sort_keys=True).encode()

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
        self.marker = None
        self.flag = False

    def write_disabled(self, _path: Path) -> None:
        self.events.append("write-disabled")
        self.mode = b"disabled\n"
        self.marker = None
        self.flag = False

    def write_enabled(self, _path: Path) -> None:
        self.events.append("write-enabled")
        self.mode = b"enabled\n"
        self.marker = None
        self.flag = False

    def run(self, argv: Sequence[str]) -> str:
        command = tuple(argv)
        self.events.append("run:" + " ".join(command))
        if self.fail is not None and self.fail in " ".join(command):
            raise self.module.LifecycleError(f"failed: {self.fail}")
        if command == (
            "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",
            "--release-owned-masks",
        ):
            return "replacement=masks-released\n"
        if command[0].endswith("policy-image-preparer"):
            if command[1] in {"prepare", "prepare-reactivation"}:
                if self.prepare_output is not None:
                    return self.prepare_output
                return (
                    f"prepared profile_id={self.profile} profile_epoch={self.epoch[:-1].decode()} "
                    f"active_instance_generation={self.epoch[:-1].decode()} "
                    f"authority_instance_sha256={self.prepared_authority_sha}\n"
                )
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

    def broker_status(self) -> _BrokerStatus | None:
        self.events.append("broker-status")
        return self.broker

    def settle_broker(self) -> _BrokerSettlement:
        self.events.append("settle-broker")
        if self.broker is None:
            raise self.module.LifecycleError("broker settlement is unavailable")
        status = self.broker
        return self.module.BrokerSettlement(
            admission_closed=status.admission_closed,
            scopes_closed=status.scopes_closed,
            authentication_settled=True,
            outcomes_settled=True,
            active_committed_jobs=status.active_committed_jobs,
            native_maintenance_complete=self.native_maintenance_complete,
        )

    def remove_installed(self, _path: Path) -> None:
        self.events.append("remove:installed")

    def prepare_restart(self) -> _ReactivationQuiescence:
        self.events.append("prepare-restart")
        return self.quiescence or self.module.ReactivationQuiescence(True, 0)

    def quiesce_for_reactivation(self) -> _ReactivationQuiescence:
        self.events.append("reactivation-quiesce")
        if self.quiesce_failure_reason is not None:
            raise self.module.LifecycleError(self.quiesce_failure_reason)
        if self.fail_quiesce:
            raise self.module.LifecycleError("quiesce refused")
        if self.quiescence is not None:
            return self.quiescence
        return self.module.ReactivationQuiescence(
            replacement_ready=True,
            active_committed_jobs=0,
        )

    def current_policy_witness(self) -> _CurrentPolicyWitness:
        self.events.append("current-policy-witness")
        return self.module.CurrentPolicyWitness(
            profile_id=self.profile
            if self.witness_profile is None
            else self.witness_profile,
            profile_epoch=int(self.epoch[:-1]),
            active_instance_generation=int(self.epoch[:-1]),
            root_policy_generation=self.root_policy_generation,
            boot_sha256=self.boot,
            root_policy_sha256="5" * 64,
            public_enrollment_sha256="6" * 64,
            authority_instance_sha256="7" * 64,
        )

    def begin_activation_transaction(self) -> _ActivationTransaction:
        self.events.append("activation-transaction-begin")
        return self.activation_transaction()

    def activation_transaction(self) -> _ActivationTransaction:
        self.events.append("activation-transaction-ack")
        return self.module.ActivationTransaction(
            state=self.transaction_state,
            profile_id=self.profile,
            profile_epoch=int(self.epoch[:-1]),
            active_instance_generation=int(self.epoch[:-1]),
            root_policy_generation=self.root_policy_generation,
            boot_sha256=self.boot,
            root_policy_sha256="5" * 64,
            public_enrollment_sha256="6" * 64,
            authority_instance_sha256="7" * 64,
        )

    def ensure_runtime_mask_root(self) -> None:
        self.events.append("ensure-runtime-mask-root")

    def write_boot_guard_marker(self, boot: str) -> None:
        self.events.append("write-boot-guard-marker")
        self.marker = boot

    def closed_by_boot_guard(self) -> bool:
        return self.flag

    def write_closed_by_boot_guard(self) -> None:
        self.flag = True

    def admission_handoff(self) -> None:
        self.events.append("admission-handoff")
        if self.fail == "admission-handoff":
            raise self.module.LifecycleError("failed: admission-handoff")
        self.transaction_state = "acknowledged"


def _lifecycle(module: _Module, backend: _Backend) -> _Lifecycle:
    return module.Lifecycle(backend, module.Paths())


def test_prepared_activation_parser_requires_the_exact_native_receipt() -> None:
    """A partial receipt must not select a prepared authority for publication."""
    module = _module()
    prepared = module.parse_prepared_activation(
        "prepared "
        + "profile_id="
        + "3" * 128
        + " profile_epoch=2 active_instance_generation=2 "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n"
    )
    assert prepared.profile_id == "3" * 128
    assert prepared.profile_epoch == 2
    assert prepared.active_instance_generation == 2
    assert prepared.authority_instance_sha256 == "7" * 64

    with pytest.raises(module.LifecycleError, match="prepared activation"):
        module.parse_prepared_activation(
            "prepared profile_id="
            + "3" * 128
            + " profile_epoch=02 active_instance_generation=2 "
            + "authority_instance_sha256="
            + "7" * 64
            + "\n"
        )


@pytest.mark.parametrize(
    "receipt",
    [
        "",
        "prepared\n",
        "prepared profile_id=" + "3" * 128 + " profile_epoch=2\n",
        "prepared "
        + "profile_id="
        + "3" * 128
        + " active_instance_generation=2 profile_epoch=2 "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n",
        "prepared "
        + "profile_id="
        + "3" * 128
        + " profile_epoch=2 active_instance_generation=2 "
        + "authority_instance_sha256="
        + "7" * 64
        + " extra=1\n",
        "prepared "
        + "profile_id="
        + "3" * 128
        + " profile_epoch=2 profile_epoch=2 "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n",
        "prepared "
        + "profile_id="
        + "3" * 128
        + " profile_epoch=2 active_instance_generation=3 "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n",
        "prepared "
        + "profile_id="
        + "3" * 128
        + " profile_epoch=2 active_instance_generation=2 "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n"
        + "x" * 4_097,
    ],
)
def test_prepared_activation_parser_refuses_noncanonical_receipts(receipt: str) -> None:
    module = _module()
    with pytest.raises(module.LifecycleError, match="prepared activation"):
        module.parse_prepared_activation(receipt)


@pytest.mark.parametrize("decimal", ["\u0662", "\uff12", "2\u0662"])
def test_prepared_activation_parser_refuses_nonascii_decimal(decimal: str) -> None:
    module = _module()
    receipt = (
        "prepared profile_id="
        + "3" * 128
        + f" profile_epoch={decimal} active_instance_generation={decimal} "
        + "authority_instance_sha256="
        + "7" * 64
        + "\n"
    )
    with pytest.raises(module.LifecycleError, match="prepared activation"):
        module.parse_prepared_activation(receipt)


def test_initial_activation_prepares_before_it_starts_closed_services() -> None:
    """A legacy active preparer could expose authority before the pending transaction exists."""
    module = _module()
    backend = _Backend(module, broker=module.BrokerStatus(True, True, 0))

    _lifecycle(module, backend).initial_activate()

    prepare = backend.events.index(
        "run:/usr/libexec/omarchy-privilege/policy-image-preparer prepare "
        "/var/lib/omarchy-privilege/policy/profile.squashfs "
        "/var/lib/omarchy-privilege/policy/policy.enrollment "
        "/var/lib/omarchy-privilege/policy/policy.review"
    )
    broker = backend.events.index("start:omarchy-privilege-broker.service")
    pending = backend.events.index("activation-transaction-begin")
    enabled = backend.events.index("write-enabled")
    handoff = backend.events.index("admission-handoff")
    assert prepare < broker < pending < enabled < handoff
    assert not any(
        "policy-image-preparer activate" in event for event in backend.events
    )


def test_initial_activation_accepts_v3_public_enrollment_bound_to_root_policy() -> None:
    """Reverting the v3 reader compatibility would reject the current renderer output."""
    module = _module()
    backend = _Backend(
        module,
        public_version=3,
        broker=module.BrokerStatus(True, True, 0),
    )

    _lifecycle(module, backend).initial_activate()

    assert "write-enabled" in backend.events


def test_initial_activation_accepts_a_fresh_matching_generation_two_policy() -> None:
    module = _module()
    backend = _Backend(
        module,
        root_policy_generation=2,
        public_version=3,
        public_generation=2,
        epoch=b"2\n",
        broker=module.BrokerStatus(True, True, 0),
    )

    _lifecycle(module, backend).initial_activate()

    assert "write-enabled" in backend.events


def test_initial_activation_refuses_generation_two_without_v3_public_binding() -> None:
    module = _module()
    backend = _Backend(
        module,
        root_policy_generation=2,
        epoch=b"2\n",
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="public enrollment"):
        _lifecycle(module, backend).initial_activate()

    assert "write-enabled" not in backend.events


@pytest.mark.parametrize("generation", [True, 0, 1 << 64, 2])
def test_initial_activation_refuses_unbound_v3_public_enrollment_generation(
    generation: object,
) -> None:
    """A v3 generation must be the positive u64 rooted in the active policy."""
    module = _module()
    backend = _Backend(
        module,
        public_version=3,
        public_generation=generation,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="public enrollment"):
        _lifecycle(module, backend).initial_activate()

    assert "write-enabled" not in backend.events


@pytest.mark.parametrize("version", [2.0, 3.0, True])
def test_initial_activation_refuses_noninteger_public_enrollment_versions(
    version: object,
) -> None:
    """A float that equals a supported version is not a valid enrollment version."""
    module = _module()
    backend = _Backend(
        module,
        public_version=version,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="public enrollment"):
        _lifecycle(module, backend).initial_activate()

    assert "write-enabled" not in backend.events


def test_reactivate_refuses_unequal_epoch_and_root_policy_generation() -> None:
    """The parser can retain fields separately, but production cannot publish 2/41."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=41,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="root policy"):
        _lifecycle(module, backend).reactivate()

    assert "write-enabled" not in backend.events
    assert "admission-handoff" not in backend.events
    assert not any("policy-image-preparer prepare" in event for event in backend.events)


def test_reactivate_refuses_a_prepared_receipt_that_does_not_match_the_witness() -> (
    None
):
    """A receipt from another prepared authority cannot reach pending or publication."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        prepared_authority_sha="8" * 64,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="prepared activation"):
        _lifecycle(module, backend).reactivate()

    assert "activation-transaction-begin" not in backend.events
    assert "write-enabled" not in backend.events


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

    prepare = next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer prepare"
        )
    )
    broker = backend.events.index("start:omarchy-privilege-broker.service")
    seat = backend.events.index("start:omarchy-privilege-seat.service")
    assert prepare < broker < seat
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

    prepared = next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer prepare"
        )
    )
    runtime = backend.events.index("prepare-scope-runtime")
    broker = backend.events.index("start:omarchy-privilege-broker.service")
    assert prepared < runtime < broker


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
    backend = _Backend(module, fail="policy-image-preparer prepare")

    with pytest.raises(module.LifecycleError, match="policy-image-preparer prepare"):
        _lifecycle(module, backend).initial_activate()

    assert backend.events.index("write-maintenance") > next(
        index
        for index, event in enumerate(backend.events)
        if event.startswith(
            "run:/usr/libexec/omarchy-privilege/policy-image-preparer prepare"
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
        < backend.events.index("settle-broker")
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


def test_disable_uses_a_completed_native_maintenance_settlement_without_reentering_it() -> (
    None
):
    """A fixed native recovery result already closed maintenance and must not advance again."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        broker=module.BrokerStatus(
            admission_closed=True, scopes_closed=True, active_committed_jobs=0
        ),
        native_maintenance_complete=True,
    )

    result = _lifecycle(module, backend).disable()

    assert result == 0
    assert backend.mode == b"disabled\n"
    assert "write-disabled" in backend.events
    assert (
        "run:/usr/libexec/omarchy-privilege/policy-image-preparer maintenance"
        not in backend.events
    )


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


@pytest.mark.parametrize("operation", ["restart", "reactivate", "rebind", "boot-guard"])
@pytest.mark.parametrize("dangling", [False, True])
def test_lifecycle_dispatch_refuses_pending_offline_recovery(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    operation: str,
    dangling: bool,
) -> None:
    module = _module()
    journal = tmp_path / "interrupted-authentication-recovery-v1"
    if dangling:
        journal.symlink_to("missing")
    else:
        journal.write_bytes(b"pending")
    monkeypatch.setattr(module, "_INTERRUPTED_AUTHENTICATION_RECOVERY", journal)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def refuse_root_file_access(_backend: _SystemBackend, _path: Path) -> None:
        pytest.fail("lifecycle accessed installed controls despite the recovery fence")

    monkeypatch.setattr(module.SystemBackend, "secure_regular", refuse_root_file_access)
    assert module.main([operation]) == 1
    assert "offline authentication recovery is pending" in capsys.readouterr().err


def test_system_backend_decodes_only_zero_job_native_maintenance_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The recovery-only native receipt must not claim a completed committed job."""
    module = _module()
    backend = module.SystemBackend()

    def run(_self: _SystemBackend, argv: Sequence[str]) -> str:
        assert tuple(argv) == (
            "/usr/libexec/omarchy-privilege/privilege-maintenance-settle",
        )
        return "settlement=maintenance-complete active_committed_jobs=0\n"

    monkeypatch.setattr(module.SystemBackend, "_run", run)

    settlement = backend.settle_broker()

    assert settlement.native_maintenance_complete is True
    assert settlement.active_committed_jobs == 0


def test_system_backend_rejects_a_native_maintenance_completion_with_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A completed job cannot be hidden behind the recovery-only receipt."""
    module = _module()
    backend = module.SystemBackend()

    def run(_self: _SystemBackend, _argv: Sequence[str]) -> str:
        return "settlement=maintenance-complete active_committed_jobs=1\n"

    monkeypatch.setattr(module.SystemBackend, "_run", run)

    with pytest.raises(module.LifecycleError, match="broker settlement"):
        backend.settle_broker()


@pytest.mark.parametrize(
    "output",
    [
        "settlement=complete active_committed_jobs=10",
        "settlement=maintenance-complete active_committed_jobs=0",
        "settlement=complete active_committed_jobs=0\nextra",
        "settlement=maintenance-complete active_committed_jobs=0\nextra",
    ],
)
def test_system_backend_rejects_unterminated_or_trailing_settlement_output(
    monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """A missing newline must not truncate a count into a different settlement."""
    module = _module()
    backend = module.SystemBackend()

    def run(_self: _SystemBackend, _argv: Sequence[str]) -> str:
        return output

    monkeypatch.setattr(module.SystemBackend, "_run", run)

    with pytest.raises(module.LifecycleError, match="broker settlement output"):
        backend.settle_broker()


def test_system_backend_waits_for_closed_broker_before_returning_from_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    calls: list[tuple[tuple[str, ...], float]] = []
    clock_values = iter((0.0, 0.0, 0.0, 0.1, 0.1))
    pauses: list[float] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def monotonic() -> float:
        return next(clock_values)

    def sleep(seconds: float) -> None:
        pauses.append(seconds)

    def run(argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        timeout = kwargs["timeout"]
        assert isinstance(timeout, float | int)
        command = tuple(argv)
        calls.append((command, float(timeout)))
        if command == (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
        ):
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command == ("/usr/libexec/omarchy-privilege/broker-control.py",)
        if len(calls) == 2:
            return subprocess.CompletedProcess(
                command,
                1,
                "",
                "broker-control: broker socket is unavailable\n",
            )
        return subprocess.CompletedProcess(
            command,
            0,
            '{"admission_closed":true,"scopes_closed":false,"active_committed_jobs":0}',
            "",
        )

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.time, "monotonic", monotonic)
    monkeypatch.setattr(module.time, "sleep", sleep)

    backend.start("omarchy-privilege-broker.service")

    assert calls == [
        (("/usr/bin/systemctl", "start", "omarchy-privilege-broker.service"), 240.0),
        (("/usr/libexec/omarchy-privilege/broker-control.py",), 1.0),
        (("/usr/libexec/omarchy-privilege/broker-control.py",), 1.0),
    ]
    assert pauses == [0.1]


def test_system_backend_refuses_when_broker_startup_never_becomes_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    clock = [0.0]
    calls: list[tuple[str, ...]] = []
    pauses: list[float] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def monotonic() -> float:
        return clock[0]

    def sleep(seconds: float) -> None:
        pauses.append(seconds)
        clock[0] = 9.5 if len(pauses) == 1 else 10.0

    def run(argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        command = tuple(argv)
        timeout = kwargs["timeout"]
        assert isinstance(timeout, float | int)
        calls.append((*command, str(float(timeout))))
        if command == (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
        ):
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command == ("/usr/libexec/omarchy-privilege/broker-control.py",)
        return subprocess.CompletedProcess(
            command,
            1,
            "",
            "broker-control: broker socket is unavailable\n",
        )

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.time, "monotonic", monotonic)
    monkeypatch.setattr(module.time, "sleep", sleep)

    with pytest.raises(module.LifecycleError, match="did not become ready"):
        backend.start("omarchy-privilege-broker.service")

    assert calls == [
        (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
            "240.0",
        ),
        ("/usr/libexec/omarchy-privilege/broker-control.py", "1.0"),
        ("/usr/libexec/omarchy-privilege/broker-control.py", "0.5"),
    ]
    assert pauses == [0.1, 0.1]


def test_system_backend_retries_a_bounded_broker_status_timeout_during_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    calls: list[tuple[str, ...]] = []
    clock_values = iter((0.0, 0.0, 0.0, 0.1, 0.1))
    pauses: list[float] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def monotonic() -> float:
        return next(clock_values)

    def sleep(seconds: float) -> None:
        pauses.append(seconds)

    def run(argv: Sequence[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        command = tuple(argv)
        calls.append(command)
        if command == (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
        ):
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command == ("/usr/libexec/omarchy-privilege/broker-control.py",)
        if len(calls) == 2:
            raise subprocess.TimeoutExpired(command, 1.0)
        return subprocess.CompletedProcess(
            command,
            0,
            '{"admission_closed":true,"scopes_closed":false,"active_committed_jobs":0}',
            "",
        )

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.time, "monotonic", monotonic)
    monkeypatch.setattr(module.time, "sleep", sleep)

    backend.start("omarchy-privilege-broker.service")

    assert calls == [
        ("/usr/bin/systemctl", "start", "omarchy-privilege-broker.service"),
        ("/usr/libexec/omarchy-privilege/broker-control.py",),
        ("/usr/libexec/omarchy-privilege/broker-control.py",),
    ]
    assert pauses == [0.1]


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        (
            '{"admission_closed":false,"scopes_closed":false,"active_committed_jobs":0}',
            "admission is open",
        ),
        ("{", "broker control output is invalid"),
    ],
)
def test_system_backend_refuses_open_or_malformed_broker_startup_status(
    monkeypatch: pytest.MonkeyPatch, stdout: str, message: str
) -> None:
    module = _module()
    backend = module.SystemBackend()
    calls: list[tuple[str, ...]] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def run(argv: Sequence[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        command = tuple(argv)
        calls.append(command)
        if command == (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
        ):
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command == ("/usr/libexec/omarchy-privilege/broker-control.py",)
        return subprocess.CompletedProcess(command, 0, stdout, "")

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)

    with pytest.raises(module.LifecycleError, match=message):
        backend.start("omarchy-privilege-broker.service")

    assert calls == [
        ("/usr/bin/systemctl", "start", "omarchy-privilege-broker.service"),
        ("/usr/libexec/omarchy-privilege/broker-control.py",),
    ]


def test_system_backend_propagates_unsafe_broker_status_during_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    calls: list[tuple[str, ...]] = []

    def secure_regular(_self: _SystemBackend, path: Path) -> None:
        if path.name == "broker-control.py":
            raise module.LifecycleError("root-owned runtime file is unsafe")

    def run(argv: Sequence[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        command = tuple(argv)
        calls.append(command)
        assert command == (
            "/usr/bin/systemctl",
            "start",
            "omarchy-privilege-broker.service",
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)

    with pytest.raises(module.LifecycleError, match="unsafe"):
        backend.start("omarchy-privilege-broker.service")

    assert calls == [
        ("/usr/bin/systemctl", "start", "omarchy-privilege-broker.service"),
    ]


def test_system_backend_does_not_probe_broker_when_starting_seat_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    calls: list[tuple[str, ...]] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def run(argv: Sequence[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        command = tuple(argv)
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)

    backend.start("omarchy-privilege-seat.service")

    assert calls == [("/usr/bin/systemctl", "start", "omarchy-privilege-seat.service")]


def test_system_backend_keeps_ordinary_broker_status_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    timeouts: list[float] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def run(argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert tuple(argv) == ("/usr/libexec/omarchy-privilege/broker-control.py",)
        timeout = kwargs["timeout"]
        assert isinstance(timeout, float | int)
        timeouts.append(float(timeout))
        return subprocess.CompletedProcess(
            tuple(argv),
            0,
            '{"admission_closed":true,"scopes_closed":false,"active_committed_jobs":0}',
            "",
        )

    monkeypatch.setattr(module.SystemBackend, "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)

    assert backend.broker_status() is not None
    assert timeouts == [240.0]


def test_system_backend_writes_disabled_mode_0644_with_a_restrictive_umask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    mode = tmp_path / "mode"

    def allow_ancestors(_path: Path) -> bool:
        return True

    monkeypatch.setattr(module, "secure_ancestors", allow_ancestors)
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
    backend = _Backend(module, runtime_absent=True, broker=None, mode=b"disabled\n")

    assert _lifecycle(module, backend).disable() == 0
    assert "settle-broker" not in backend.events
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


def test_boot_guard_unit_starts_only_the_fixed_boot_guard_command() -> None:
    unit = (
        Path(__file__).resolve().parent.parent
        / "privilege/packaging/omarchy-privilege-boot-disable.service"
    ).read_text(encoding="ascii")

    assert "ConditionPathExists=/etc/omarchy-privilege/installed\n" in unit
    assert "Wants=polkit.service\nAfter=polkit.service\n" in unit
    assert "Before=graphical.target\n" in unit
    assert (
        "ExecStart=/usr/libexec/omarchy-privilege/install-root.py boot-guard\n" in unit
    )
    assert "WantedBy=multi-user.target\n" in unit
    assert "Private" not in unit


def test_rollback_writes_disabled_before_removing_the_installed_marker() -> None:
    """Removing the marker earlier would expose ordinary local routing after a failed rollback."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        broker=module.BrokerStatus(
            admission_closed=True,
            scopes_closed=True,
            active_committed_jobs=0,
        ),
    )

    _lifecycle(module, backend).rollback()

    assert backend.events.index("write-disabled") < backend.events.index(
        "remove:installed"
    )


def test_restart_preserves_policy_and_enrollment() -> None:
    module = _module()
    backend = _Backend(module, mode=b"enabled\n", runtime_absent=False)
    paths = (
        Path("profile-epoch"),
        Path("root-policy-v1.json"),
        Path("public-enrollment-v2.json"),
    )
    before = tuple(backend.read(path) for path in paths)

    assert _lifecycle(module, backend).restart() == 0

    assert tuple(backend.read(path) for path in paths) == before
    assert backend.mode == b"enabled\n"
    assert backend.events.index("prepare-restart") < backend.events.index(
        "write-maintenance"
    )
    assert backend.events.index("reactivation-quiesce") < backend.events.index(
        "start:omarchy-privilege-broker.service"
    )
    assert backend.events.index("write-enabled") < backend.events.index(
        "admission-handoff"
    )
    assert not any(
        event.endswith("policy-image-preparer maintenance") for event in backend.events
    )


def test_restart_refuses_committed_jobs() -> None:
    module = _module()
    backend = _Backend(
        module,
        mode=b"enabled\n",
        quiescence=module.ReactivationQuiescence(False, 2),
    )

    assert _lifecycle(module, backend).restart() == 2

    assert backend.mode == b"enabled\n"
    assert "prepare-restart" in backend.events
    assert "write-maintenance" not in backend.events
    assert "reactivation-quiesce" not in backend.events
    assert backend.epoch == b"1\n"
    assert not any(
        event.startswith(("start:", "stop:", "run:")) for event in backend.events
    )


@pytest.mark.parametrize("failure", ["prepare-reactivation", "admission-handoff"])
def test_restart_failure_keeps_admission_closed(failure: str) -> None:
    module = _module()
    backend = _Backend(
        module,
        mode=b"enabled\n",
        fail=failure,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError):
        _lifecycle(module, backend).restart()

    assert backend.mode == b"maintenance\n"
    assert backend.epoch == b"1\n"
    assert "settle-broker" in backend.events


def test_restart_does_not_enable_a_disabled_installation() -> None:
    module = _module()
    backend = _Backend(module, mode=b"disabled\n")

    with pytest.raises(module.LifecycleError, match="mode"):
        _lifecycle(module, backend).restart()

    assert backend.mode == b"disabled\n"
    assert "reactivation-quiesce" not in backend.events


def test_reactivate_epoch_two_publishes_only_after_pending_transaction() -> None:
    """Moving publication before the pending record would admit a crash window."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        broker=module.BrokerStatus(True, True, 0),
    )

    _lifecycle(module, backend).reactivate()

    assert backend.mode == b"enabled\n"
    assert backend.events.index("reactivation-quiesce") < backend.events.index(
        "start:omarchy-privilege-broker.service"
    )
    assert (
        backend.events.index("current-policy-witness")
        < backend.events.index("activation-transaction-begin")
        < backend.events.index("write-enabled")
        < backend.events.index("admission-handoff")
    )


def test_reactivate_with_a_committed_job_leaves_maintenance_without_replacement() -> (
    None
):
    """Treating a blocked quiescer as ready would replace an authority with a live root job."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        broker=module.BrokerStatus(True, True, 1),
        quiescence=module.ReactivationQuiescence(
            replacement_ready=False,
            active_committed_jobs=1,
        ),
    )

    _lifecycle(module, backend).reactivate()

    assert backend.mode == b"maintenance\n"
    assert backend.epoch == b"2\n"
    assert "start:omarchy-privilege-broker.service" not in backend.events
    assert not any(
        "policy-image-preparer prepare-reactivation" in event
        for event in backend.events
    )
    assert not any("kill" in event or "cancel" in event for event in backend.events)


def test_reactivate_reenters_maintenance_when_witness_does_not_match_profile() -> None:
    """Accepting a stale witness would bind a new route to a different policy profile."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        broker=module.BrokerStatus(True, True, 0),
        witness_profile="8" * 128,
    )

    with pytest.raises(module.LifecycleError, match="witness"):
        _lifecycle(module, backend).reactivate()

    assert backend.mode == b"maintenance\n"
    assert "settle-broker" in backend.events


def test_reactivate_settles_after_quiescer_failure() -> None:
    """Letting a quiescer error escape would leave broker records unsettled in maintenance."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        broker=module.BrokerStatus(True, True, 0),
        fail_quiesce=True,
    )

    with pytest.raises(module.LifecycleError, match="quiesce refused"):
        _lifecycle(module, backend).reactivate()

    assert backend.mode == b"maintenance\n"
    assert backend.events.index("reactivation-quiesce") < backend.events.index(
        "settle-broker"
    )


@pytest.mark.parametrize(
    "failure",
    [
        "owned runtime masks are missing",
        "owned runtime masks do not match the current authority",
        "pending lifecycle ledger is not terminal",
    ],
)
def test_reactivate_never_runs_reprepare_after_a_native_cold_proof_failure(
    failure: str,
) -> None:
    """A missing cold proof keeps the existing image mounted and mode closed."""
    module = _module()
    backend = _Backend(
        module,
        runtime_absent=False,
        epoch=b"2\n",
        root_policy_generation=2,
        broker=module.BrokerStatus(True, True, 0),
        quiesce_failure_reason=failure,
    )

    with pytest.raises(module.LifecycleError, match=failure):
        _lifecycle(module, backend).reactivate()

    assert backend.mode == b"maintenance\n"
    assert backend.epoch == b"2\n"
    assert not any(
        "policy-image-preparer prepare-reactivation" in event
        for event in backend.events
    )


@dataclass
class _CliLifecycle:
    calls: list[str] = field(default_factory=list)
    restart_jobs: int = 0

    def initial_activate(self) -> None:
        self.calls.append("initial-activate")

    def reactivate(self) -> None:
        self.calls.append("reactivate")

    def restart(self) -> int:
        self.calls.append("restart")
        return self.restart_jobs

    def boot_guard(self) -> int:
        self.calls.append("boot-guard")
        return 1

    def maintenance(self) -> int:
        self.calls.append("maintenance")
        return 2

    def disable(self) -> int:
        self.calls.append("disable")
        return 3

    def rollback(self) -> int:
        self.calls.append("rollback")
        return 4

    def recover_to_disabled(self) -> int:
        self.calls.append("recover-to-disabled")
        return 5


def test_main_dispatches_each_fixed_lifecycle_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Omitting a fixed operation would leave its installed root-helper spelling inert."""
    module = _module()
    lifecycle = _CliLifecycle()

    def build_lifecycle(_backend: object) -> _CliLifecycle:
        return lifecycle

    monkeypatch.setattr(module, "SystemBackend", lambda: object())
    monkeypatch.setattr(module, "Lifecycle", build_lifecycle)

    for operation in (
        "initial-activate",
        "reactivate",
        "restart",
        "boot-guard",
        "maintenance",
        "disable",
        "rollback",
        "recover-to-disabled",
    ):
        assert module.main([operation]) == 0

    assert lifecycle.calls == [
        "initial-activate",
        "reactivate",
        "restart",
        "boot-guard",
        "maintenance",
        "disable",
        "rollback",
        "recover-to-disabled",
    ]


def test_restart_cli_reports_a_blocked_restart_as_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    lifecycle = _CliLifecycle(restart_jobs=2)
    monkeypatch.setattr(module, "SystemBackend", lambda: object())

    def build_lifecycle(_backend: object) -> _CliLifecycle:
        return lifecycle

    monkeypatch.setattr(module, "Lifecycle", build_lifecycle)

    assert module.main(["restart"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "active_committed_jobs": 2,
        "restarted": False,
    }


@pytest.mark.parametrize(
    ("output", "ready", "count"),
    [
        ("replacement=ready active_committed_jobs=0\n", True, 0),
        ("replacement=blocked active_committed_jobs=2\n", False, 2),
    ],
)
@pytest.mark.parametrize("preparing_restart", [False, True])
def test_native_quiesce_output_contract(
    output: str,
    ready: bool,
    count: int,
    preparing_restart: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()

    def run(_self: object, argv: Sequence[str]) -> str:
        expected = ("/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",)
        assert tuple(argv) == (
            (*expected, "--prepare-restart") if preparing_restart else expected
        )
        return output

    monkeypatch.setattr(type(backend), "_run", run)
    result = (
        backend.prepare_restart()
        if preparing_restart
        else backend.quiesce_for_reactivation()
    )
    assert result.replacement_ready is ready
    assert result.active_committed_jobs == count


def test_initial_activation_does_not_release_nonexistent_runtime_masks() -> None:
    module = _module()
    backend = _Backend(module, fail="--release-owned-masks")
    _lifecycle(module, backend).initial_activate()

    assert backend.mode == b"enabled\n"
    assert not any("--release-owned-masks" in event for event in backend.events)


def test_restart_mask_release_failure_keeps_closed_runtime() -> None:
    module = _module()
    backend = _Backend(
        module,
        fail="--release-owned-masks",
        mode=b"enabled\n",
        runtime_absent=False,
        broker=module.BrokerStatus(True, True, 0),
    )

    with pytest.raises(module.LifecycleError, match="--release-owned-masks"):
        _lifecycle(module, backend).restart()

    assert backend.mode == b"maintenance\n"
    assert any("--release-owned-masks" in event for event in backend.events)
    assert not any(event.startswith("start:") for event in backend.events)


def test_restart_preparation_runs_through_the_fixed_command_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    commands: list[tuple[str, ...]] = []

    def secure_regular(_self: _SystemBackend, _path: Path) -> None:
        return None

    def run(argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["env"] == {}
        commands.append(tuple(argv))
        return subprocess.CompletedProcess(
            tuple(argv), 0, "replacement=blocked active_committed_jobs=1\n", ""
        )

    monkeypatch.setattr(type(backend), "secure_regular", secure_regular)
    monkeypatch.setattr(module.subprocess, "run", run)
    result = backend.prepare_restart()
    assert not result.replacement_ready
    assert result.active_committed_jobs == 1
    assert commands == [
        (
            "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",
            "--prepare-restart",
        )
    ]


_OLD_BOOT = "9" * 64
_ROUTE_MAIN = "a" * 32
_ROUTE_OTHER = "b" * 32


def _compact(value: object, *, newline: bool) -> bytes:
    rendered = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()
    return rendered + b"\n" if newline else rendered


class _RebindDocument(Protocol):
    @property
    def path(self) -> Path: ...

    @property
    def original(self) -> bytes: ...

    @property
    def proposed(self) -> bytes: ...


@final
@dataclass
class _RebindBackend(_Backend):
    """Holds real enrollment bytes so rebind's exact rewrite can be observed."""

    files: dict[str, bytes] = field(default_factory=dict)
    checked: list[bytes] = field(default_factory=list)
    published: list[str] = field(default_factory=list)
    checker_ok: bool = True
    publish_fails: bool = False

    @override
    def read(self, path: Path) -> bytes:
        if path.name in self.files:
            self.events.append(f"read:{path.name}")
            return self.files[path.name]
        return super().read(path)

    def check_root_policy(self, contents: bytes) -> None:
        self.events.append("check-root-policy")
        self.checked.append(contents)
        if not self.checker_ok:
            raise self.module.LifecycleError("native root-policy check did not verify")

    def publish_rebound(self, documents: Sequence[_RebindDocument]) -> Path:
        self.events.append("publish-rebound")
        if self.publish_fails:
            raise self.module.LifecycleError("rebound enrollment cannot be persisted")
        for document in documents:
            assert self.files[document.path.name] == document.original
            self.files[document.path.name] = document.proposed
            self.published.append(document.path.name)
        generation: object = json.loads(self.files["root-policy-v1.json"])[
            "policy_generation"
        ]
        assert isinstance(generation, int)
        self.root_policy_generation = generation
        return Path("/var/lib/omarchy-privilege-staging/rebind-test")


def _rebind_backend(
    module: _Module,
    *,
    mode: bytes,
    epoch: int,
    generation: int,
    boot: str = _OLD_BOOT,
    public_version: int = 3,
    other_route_generation: int = 2,
) -> _RebindBackend:
    backend = _RebindBackend(
        module,
        mode=mode,
        epoch=f"{epoch}\n".encode(),
        root_policy_generation=generation,
        runtime_absent=False,
        broker=module.BrokerStatus(True, True, 0),
    )
    policy: dict[str, object] = {
        "boot_identity": boot,
        "displayed_keys": [],
        "limits": {"x": 1},
        "policy_generation": generation,
        "profile": backend.profile,
        "routes": [],
        "version": 1,
    }
    public: dict[str, object] = {
        "local_machine": "main",
        "routes": [
            {"route_id": _ROUTE_MAIN, "seat": "main", "target": "main"},
            {"route_id": _ROUTE_OTHER, "seat": "main", "target": "laptop"},
        ],
        "version": public_version,
    }
    if public_version == 3:
        public["policy_generation"] = generation
    inbox = {
        "version": 1,
        "runtime_base": "/run/user/1000/x",
        "routes": [
            {"route_id": _ROUTE_MAIN, "generation": generation},
            {"route_id": _ROUTE_OTHER, "generation": other_route_generation},
        ],
    }
    backend.files = {
        "root-policy-v1.json": _compact(policy, newline=True),
        "public-enrollment-v2.json": _compact(public, newline=True),
        "seat-inbox-v1.json": _compact(inbox, newline=False),
    }
    return backend


def test_rebind_after_reboot_changes_only_the_boot_identity_then_reactivates() -> None:
    """A reboot keeps the epoch; only the stale boot hash blocks reactivation."""
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    before = json.loads(backend.files["root-policy-v1.json"])

    _lifecycle(module, backend).rebind()

    assert backend.published == ["root-policy-v1.json"]
    after = json.loads(backend.files["root-policy-v1.json"])
    assert after == {**before, "boot_identity": backend.boot}
    assert backend.files["root-policy-v1.json"].endswith(b"\n")
    assert backend.mode == b"enabled\n"
    events = backend.events
    assert events.index("check-root-policy") < events.index("publish-rebound")
    assert events.index("publish-rebound") < events.index("ensure-runtime-mask-root")
    assert events.index("ensure-runtime-mask-root") < events.index(
        "reactivation-quiesce"
    )
    assert events.index("write-enabled") < events.index("admission-handoff")


def test_rebind_from_disabled_after_maintenance_moves_every_local_generation() -> None:
    """Completed maintenance advanced the epoch; local route generations follow it."""
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    inbox_before = json.loads(backend.files["seat-inbox-v1.json"])
    public_before = json.loads(backend.files["public-enrollment-v2.json"])

    _lifecycle(module, backend).rebind()

    assert backend.published == [
        "root-policy-v1.json",
        "public-enrollment-v2.json",
        "seat-inbox-v1.json",
    ]
    policy = json.loads(backend.files["root-policy-v1.json"])
    assert (policy["policy_generation"], policy["boot_identity"]) == (4, backend.boot)
    assert json.loads(backend.files["public-enrollment-v2.json"]) == {
        **public_before,
        "policy_generation": 4,
    }
    inbox = json.loads(backend.files["seat-inbox-v1.json"])
    assert inbox["routes"] == [
        {"route_id": _ROUTE_MAIN, "generation": 4},
        inbox_before["routes"][1],
    ]
    assert not backend.files["seat-inbox-v1.json"].endswith(b"\n")
    events = backend.events
    assert events.index("check-root-policy") < events.index("publish-rebound")
    assert events.index("publish-rebound") < events.index("write-maintenance")
    assert backend.mode == b"enabled\n"
    assert not any(
        " maintenance" in event for event in events if event.startswith("run:")
    )


@pytest.mark.parametrize("mode", [b"enabled\n", b"bogus\n"])
def test_rebind_refuses_other_modes_without_writing(mode: bytes) -> None:
    module = _module()
    backend = _rebind_backend(module, mode=mode, epoch=4, generation=3)

    with pytest.raises(module.LifecycleError, match="maintenance or disabled"):
        _lifecycle(module, backend).rebind()

    assert "publish-rebound" not in backend.events
    assert "write-maintenance" not in backend.events


def test_rebind_refuses_a_noncanonical_document_before_any_write() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    policy = json.loads(backend.files["root-policy-v1.json"])
    backend.files["root-policy-v1.json"] = json.dumps(policy, indent=1).encode()

    with pytest.raises(module.LifecycleError, match="canonical"):
        _lifecycle(module, backend).rebind()

    assert backend.mode == b"disabled\n"
    assert "publish-rebound" not in backend.events
    assert "write-maintenance" not in backend.events


@pytest.mark.parametrize(
    ("generation", "other"),
    [(5, 2), (0, 2)],
)
def test_rebind_refuses_generations_outside_the_current_epoch(
    generation: int, other: int
) -> None:
    module = _module()
    backend = _rebind_backend(
        module,
        mode=b"maintenance\n",
        epoch=4,
        generation=generation,
        other_route_generation=other,
    )

    with pytest.raises(module.LifecycleError, match="cannot be rebound"):
        _lifecycle(module, backend).rebind()

    assert "publish-rebound" not in backend.events


def test_rebind_leaves_everything_unchanged_when_the_native_checker_refuses() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    backend.checker_ok = False
    files = dict(backend.files)

    with pytest.raises(module.LifecycleError, match="did not verify"):
        _lifecycle(module, backend).rebind()

    assert backend.files == files
    assert backend.mode == b"disabled\n"
    assert "write-maintenance" not in backend.events


def test_rebind_reactivation_failure_returns_to_maintenance() -> None:
    """A refused handoff after rebinding leaves admission closed in maintenance."""
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.fail = "admission-handoff"

    with pytest.raises(module.LifecycleError, match="admission-handoff"):
        _lifecycle(module, backend).rebind()

    assert backend.mode == b"maintenance\n"
    assert backend.published == ["root-policy-v1.json"]


def test_rebind_without_a_local_seat_leaves_the_inbox_unread() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=3)
    public = json.loads(backend.files["public-enrollment-v2.json"])
    public["routes"] = [
        {"route_id": _ROUTE_MAIN, "seat": "laptop", "target": "main"},
    ]
    backend.files["public-enrollment-v2.json"] = _compact(public, newline=True)

    _lifecycle(module, backend).rebind()

    assert "read:seat-inbox-v1.json" not in backend.events
    assert "seat-inbox-v1.json" not in backend.published


def test_rebind_writes_exact_canonical_bytes() -> None:
    """Key order, separators and the trailing newline must survive byte for byte."""
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    expected_policy = (
        backend.files["root-policy-v1.json"]
        .replace(_OLD_BOOT.encode(), backend.boot.encode())
        .replace(b'"policy_generation":3', b'"policy_generation":4')
    )
    expected_public = backend.files["public-enrollment-v2.json"].replace(
        b'"policy_generation":3', b'"policy_generation":4'
    )
    expected_inbox = backend.files["seat-inbox-v1.json"].replace(
        f'{{"route_id":"{_ROUTE_MAIN}","generation":3}}'.encode(),
        f'{{"route_id":"{_ROUTE_MAIN}","generation":4}}'.encode(),
    )

    _lifecycle(module, backend).rebind()

    assert backend.files["root-policy-v1.json"] == expected_policy
    assert backend.files["public-enrollment-v2.json"] == expected_public
    assert backend.files["seat-inbox-v1.json"] == expected_inbox


def test_rebind_leaves_a_version_two_public_enrollment_alone() -> None:
    module = _module()
    backend = _rebind_backend(
        module, mode=b"maintenance\n", epoch=4, generation=3, public_version=2
    )
    public = backend.files["public-enrollment-v2.json"]

    _lifecycle(module, backend).rebind()

    assert backend.files["public-enrollment-v2.json"] == public
    assert "public-enrollment-v2.json" not in backend.published
    assert backend.mode == b"enabled\n"


def test_rebind_with_current_files_publishes_nothing_and_reactivates() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.boot = _OLD_BOOT

    _lifecycle(module, backend).rebind()

    assert "publish-rebound" not in backend.events
    assert "check-root-policy" not in backend.events
    assert backend.mode == b"enabled\n"


def test_rebind_follows_the_installed_profile_manifest() -> None:
    """A refreshed profile changes the manifest; the root policy follows it and nothing else."""
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.boot = _OLD_BOOT
    policy = json.loads(backend.files["root-policy-v1.json"])
    policy["profile"] = "e" * 128
    backend.files["root-policy-v1.json"] = _compact(policy, newline=True)

    _lifecycle(module, backend).rebind()

    assert backend.published == ["root-policy-v1.json"]
    assert json.loads(backend.files["root-policy-v1.json"]) == {
        **policy,
        "profile": backend.profile,
    }
    assert backend.files["root-policy-v1.json"] == _compact(
        {**policy, "profile": backend.profile}, newline=True
    )
    assert backend.mode == b"enabled\n"


def test_rebind_refuses_an_unreviewed_manifest_before_any_write() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    backend.files["profile-manifest.json"] = b'{"state":"active","profile":{}}'

    with pytest.raises(module.LifecycleError, match="reviewed pending profile"):
        _lifecycle(module, backend).rebind()

    assert "check-root-policy" not in backend.events
    assert "publish-rebound" not in backend.events
    assert backend.mode == b"disabled\n"


def test_rebind_publish_failure_keeps_disabled() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"disabled\n", epoch=4, generation=3)
    backend.publish_fails = True

    with pytest.raises(module.LifecycleError, match="cannot be persisted"):
        _lifecycle(module, backend).rebind()

    assert backend.mode == b"disabled\n"
    assert "write-maintenance" not in backend.events


def test_authentication_lock_is_created_reused_and_repaired(tmp_path: Path) -> None:
    module = _module()
    ensure = module.SystemBackend().ensure_authentication_lock
    lock = tmp_path / "authentication.lock"

    ensure(lock, required_uid=os.getuid())
    ensure(lock, required_uid=os.getuid())
    assert (lock.stat().st_mode & 0o777, lock.stat().st_size) == (0o600, 0)

    lock.chmod(0o640)
    ensure(lock, required_uid=os.getuid())
    assert lock.stat().st_mode & 0o777 == 0o600


def test_authentication_lock_refuses_unsafe_files(tmp_path: Path) -> None:
    module = _module()
    ensure = module.SystemBackend().ensure_authentication_lock
    target = tmp_path / "target"
    target.write_bytes(b"")
    target.chmod(0o600)

    linked = tmp_path / "symlink.lock"
    linked.symlink_to(target)
    with pytest.raises(module.LifecycleError):
        ensure(linked, required_uid=os.getuid())

    hardlinked = tmp_path / "hardlink.lock"
    os.link(target, hardlinked)
    with pytest.raises(module.LifecycleError, match="unsafe"):
        ensure(hardlinked, required_uid=os.getuid())

    nonempty = tmp_path / "nonempty.lock"
    nonempty.write_bytes(b"x")
    nonempty.chmod(0o644)
    with pytest.raises(module.LifecycleError, match="unsafe"):
        ensure(nonempty, required_uid=os.getuid())
    assert nonempty.stat().st_mode & 0o777 == 0o644

    owned = tmp_path / "owned.lock"
    owned.write_bytes(b"")
    owned.chmod(0o600)
    with pytest.raises(module.LifecycleError, match="unsafe"):
        ensure(owned, required_uid=os.getuid() + 1)


def test_quiesce_closes_an_enabled_runtime_without_advancing_the_epoch() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"enabled\n", epoch=4, generation=4)

    assert _lifecycle(module, backend).quiesce() == 0

    assert backend.mode == b"maintenance\n"
    assert backend.epoch == b"4\n"
    events = backend.events
    assert events.index("prepare-restart") < events.index("write-maintenance")
    assert events.index("write-maintenance") < events.index("reactivation-quiesce")
    teardown = "run:/usr/lib/omarchy-privilege/policy-transition teardown"
    assert events.index("reactivation-quiesce") < events.index(teardown)
    assert "stop:omarchy-privilege-seat.service" in events
    assert not any(
        event.endswith("policy-image-preparer maintenance") for event in events
    )
    assert "publish-rebound" not in events


def test_quiesce_changes_nothing_while_committed_jobs_are_running() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"enabled\n", epoch=4, generation=4)
    backend.quiescence = module.ReactivationQuiescence(False, 2)

    assert _lifecycle(module, backend).quiesce() == 2

    assert backend.mode == b"enabled\n"
    assert "write-maintenance" not in backend.events
    assert "reactivation-quiesce" not in backend.events
    assert not any("policy-transition" in event for event in backend.events)


def test_quiesce_retry_in_maintenance_reports_blocking_jobs_before_teardown() -> None:
    """A retry after a blocked attempt must not tear polkit down under live jobs."""
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.quiescence = module.ReactivationQuiescence(False, 3)

    assert _lifecycle(module, backend).quiesce() == 3

    assert "reactivation-quiesce" in backend.events
    assert not any("policy-transition" in event for event in backend.events)


@pytest.mark.parametrize(
    ("mode", "teardown"), [(b"maintenance\n", True), (b"disabled\n", False)]
)
def test_quiesce_leaves_a_closed_installation_closed(
    mode: bytes, teardown: bool
) -> None:
    """Maintenance may still serve the managed view; disabled always runs stock polkit."""
    module = _module()
    backend = _rebind_backend(module, mode=mode, epoch=4, generation=4)

    assert _lifecycle(module, backend).quiesce() == 0

    assert backend.mode == mode
    assert backend.epoch == b"4\n"
    assert "prepare-restart" not in backend.events
    assert "write-maintenance" not in backend.events
    assert (
        "run:/usr/lib/omarchy-privilege/policy-transition teardown" in backend.events
    ) is teardown


def test_quiesce_refuses_an_unknown_mode() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"bogus\n", epoch=4, generation=4)

    with pytest.raises(module.LifecycleError, match="mode is invalid"):
        _lifecycle(module, backend).quiesce()

    assert "write-maintenance" not in backend.events


def test_sync_raises_only_routes_seated_here_for_other_targets_and_only_upward() -> (
    None
):
    module = _module()
    backend = _rebind_backend(
        module, mode=b"enabled\n", epoch=4, generation=4, other_route_generation=2
    )
    before_inbox = backend.files["seat-inbox-v1.json"]

    raised = _lifecycle(module, backend).sync_target_generations(
        {"laptop": 4, "main": 9}
    )

    assert raised == 1
    assert backend.published == ["seat-inbox-v1.json"]
    assert backend.files["seat-inbox-v1.json"] == before_inbox.replace(
        f'{{"route_id":"{_ROUTE_OTHER}","generation":2}}'.encode(),
        f'{{"route_id":"{_ROUTE_OTHER}","generation":4}}'.encode(),
    )
    events = backend.events
    assert events.index("publish-rebound") < events.index(
        "start:omarchy-privilege-seat.service"
    )
    assert events.index("stop:omarchy-privilege-seat.service") < events.index(
        "start:omarchy-privilege-seat.service"
    )
    assert backend.mode == b"enabled\n"


@pytest.mark.parametrize("wanted", [1, 2])
def test_sync_never_lowers_or_rewrites_an_equal_generation(wanted: int) -> None:
    module = _module()
    backend = _rebind_backend(
        module, mode=b"enabled\n", epoch=4, generation=4, other_route_generation=2
    )

    assert _lifecycle(module, backend).sync_target_generations({"laptop": wanted}) == 0

    assert backend.published == []
    assert "stop:omarchy-privilege-seat.service" not in backend.events


def test_sync_leaves_a_stopped_seat_stopped() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.services_active = False

    assert _lifecycle(module, backend).sync_target_generations({"laptop": 7}) == 1

    assert "start:omarchy-privilege-seat.service" not in backend.events


@pytest.mark.parametrize(
    "generations",
    [{"laptop": 0}, {"laptop": -1}, {"": 3}, {"laptop": 1 << 64}],
)
def test_sync_refuses_invalid_generations_before_reading_the_inbox(
    generations: dict[str, int],
) -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"enabled\n", epoch=4, generation=4)

    with pytest.raises(module.LifecycleError, match="invalid"):
        _lifecycle(module, backend).sync_target_generations(generations)

    assert "read:seat-inbox-v1.json" not in backend.events
    assert backend.published == []


def test_sync_without_a_local_seat_does_nothing() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"enabled\n", epoch=4, generation=4)
    public = json.loads(backend.files["public-enrollment-v2.json"])
    public["routes"] = [{"route_id": _ROUTE_OTHER, "seat": "laptop", "target": "main"}]
    backend.files["public-enrollment-v2.json"] = _compact(public, newline=True)

    assert _lifecycle(module, backend).sync_target_generations({"main": 9}) == 0

    assert "read:seat-inbox-v1.json" not in backend.events


@pytest.mark.parametrize("mode", [b"enabled\n", b"bogus\n"])
def test_boot_guard_marks_a_close_it_made_itself(mode: bytes) -> None:
    module = _module()
    backend = _Backend(module, mode=mode)

    _lifecycle(module, backend).boot_guard()

    assert backend.mode == b"maintenance\n"
    assert backend.marker == backend.boot
    assert backend.events.index("write-maintenance") < backend.events.index(
        "write-boot-guard-marker"
    )


@pytest.mark.parametrize("mode", [b"maintenance\n", b"disabled\n"])
def test_boot_guard_leaves_a_deliberate_close_unmarked(mode: bytes) -> None:
    module = _module()
    backend = _Backend(module, mode=mode)

    _lifecycle(module, backend).boot_guard()

    assert backend.mode == mode
    assert backend.marker is None


def test_reactivation_and_other_mode_writes_remove_the_marker() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"maintenance\n", epoch=4, generation=4)
    backend.marker = backend.boot

    _lifecycle(module, backend).rebind()

    assert backend.mode == b"enabled\n"
    assert backend.marker is None


def test_boot_guard_marker_is_private_replaced_and_removed(tmp_path: Path) -> None:
    module = _module()
    backend = module.SystemBackend()
    marker = tmp_path / "omarchy-privilege" / "boot-guard-maintenance"

    mode_file = tmp_path / "mode"
    mode_file.write_bytes(b"maintenance\n")
    covered = mode_file.stat()
    for boot in ("a" * 64, "b" * 64):
        backend.write_boot_guard_marker(
            boot, marker, required_uid=os.getuid(), mode_path=mode_file
        )

    assert (
        marker.read_bytes()
        == (
            f"{'b' * 64} {covered.st_dev} {covered.st_ino} {covered.st_mtime_ns}\n"
        ).encode()
    )
    assert (marker.stat().st_mode & 0o777, marker.parent.stat().st_mode & 0o777) == (
        0o600,
        0o700,
    )
    assert [path.name for path in marker.parent.iterdir()] == [marker.name]
    backend.remove_boot_guard_marker(marker)
    backend.remove_boot_guard_marker(marker)
    assert not marker.exists()


def test_boot_guard_marker_refuses_an_unsafe_parent_and_a_bad_hash(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = module.SystemBackend()
    parent = tmp_path / "omarchy-privilege"
    parent.mkdir(mode=0o755)
    parent.chmod(0o755)
    mode_file = tmp_path / "mode"
    mode_file.write_bytes(b"maintenance\n")

    with pytest.raises(module.LifecycleError, match="parent is unsafe"):
        backend.write_boot_guard_marker(
            "a" * 64, parent / "marker", required_uid=os.getuid(), mode_path=mode_file
        )
    parent.chmod(0o700)
    with pytest.raises(module.LifecycleError, match="invalid"):
        backend.write_boot_guard_marker(
            "zz", parent / "marker", required_uid=os.getuid(), mode_path=mode_file
        )
    with pytest.raises(module.LifecycleError, match="mode file is unavailable"):
        backend.write_boot_guard_marker(
            "a" * 64,
            parent / "marker",
            required_uid=os.getuid(),
            mode_path=tmp_path / "absent",
        )


def test_a_second_reboot_before_any_refresh_is_still_the_boot_guards_close() -> None:
    module = _module()
    backend = _Backend(module, mode=b"enabled\n")
    _lifecycle(module, backend).boot_guard()
    assert backend.flag is True
    backend.marker = None  # /run is empty after the next reboot

    _lifecycle(module, backend).boot_guard()

    assert backend.mode == b"maintenance\n"
    assert backend.marker == backend.boot
    assert backend.flag is True


def test_a_manual_maintenance_followed_by_a_reboot_stays_unmarked() -> None:
    module = _module()
    backend = _rebind_backend(module, mode=b"enabled\n", epoch=4, generation=4)
    backend.native_maintenance_complete = True
    _lifecycle(module, backend).boot_guard()
    assert backend.flag is True
    _lifecycle(module, backend).maintenance()
    assert backend.flag is False
    backend.marker = None

    _lifecycle(module, backend).boot_guard()

    assert backend.mode == b"maintenance\n"
    assert backend.marker is None
    assert backend.flag is False


def test_the_persisted_boot_guard_flag_is_private_and_checked(tmp_path: Path) -> None:
    module = _module()
    backend = module.SystemBackend()
    flag = tmp_path / "closed-by-boot-guard"

    assert not backend.closed_by_boot_guard(flag)
    backend.write_closed_by_boot_guard(flag, required_uid=os.getuid())

    assert flag.stat().st_mode & 0o777 == 0o600
    assert not backend.closed_by_boot_guard(flag)  # owned by a non-root test user
    backend.remove_boot_guard_marker(flag)
    assert not flag.exists()


def test_system_backend_approves_the_fixed_policy_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The refresh quiesce runs this exact command through the production allowlist."""
    module = _module()
    calls: list[tuple[str, ...]] = []

    checked_paths: list[Path] = []

    def record_check(_self: _SystemBackend, path: Path) -> None:
        checked_paths.append(path)

    def fake_run(
        args: Sequence[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        del kwargs
        calls.append(tuple(args))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(module.SystemBackend, "secure_regular", record_check)
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    backend = module.SystemBackend()

    assert backend.run(("/usr/lib/omarchy-privilege/policy-transition", "teardown")) == ""
    assert calls == [("/usr/lib/omarchy-privilege/policy-transition", "teardown")]
    with pytest.raises(module.LifecycleError, match="not approved"):
        backend.run(("/usr/lib/omarchy-privilege/policy-transition", "maintenance"))
    assert checked_paths == [Path("/usr/lib/omarchy-privilege/policy-transition")]
