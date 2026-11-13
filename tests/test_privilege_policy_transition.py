"""Production policy-transition helper contracts without host mutations."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import importlib.util
import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import privilege_root_lifecycle
import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence
    from contextlib import AbstractContextManager
    from types import ModuleType


@dataclass(frozen=True)
class _ImageMeasurement:
    sha256: str
    verity_sha256: str
    device: int
    inode: int


@dataclass(frozen=True)
class _Authority:
    owner: str
    pid: int
    start: int
    mount_namespace: int


class _Paths(Protocol):
    image: Path
    image_root: Path
    state_root: Path
    runtime_root: Path
    dropin: Path

    @property
    def mode(self) -> Path: ...

    @property
    def epoch(self) -> Path: ...

    @property
    def instance(self) -> Path: ...

    @property
    def authentication_lock(self) -> Path: ...


class _BackendContract(Protocol):
    def ensure_directory(self, path: Path, mode: int) -> None: ...

    def secure_regular(self, path: Path) -> None: ...

    def image_measurement(self, path: Path) -> _ImageMeasurement: ...

    def boot_sha256(self) -> str: ...

    def read_epoch(self, path: Path) -> int: ...

    def polkit_package(self) -> str: ...

    def write_atomic(
        self, path: Path, contents: bytes, *, mode: int = 0o600
    ) -> None: ...

    def remove(self, path: Path) -> None: ...

    def run(self, argv: Sequence[str]) -> str: ...

    def mount(self, image: Path, root: Path) -> None: ...

    def is_mounted(self, root: Path) -> bool: ...

    def unmount(self, root: Path) -> None: ...

    def authority(self) -> _Authority: ...

    def lock(self, path: Path) -> AbstractContextManager[None]: ...


class _Transition(Protocol):
    def activate(self, arguments: Sequence[str]) -> None: ...

    def prepare_activate(self, arguments: Sequence[str]) -> _PreparedActivation: ...

    def reprepare_activate(self, arguments: Sequence[str]) -> _PreparedActivation: ...

    def publish_enabled(self, prepared: _PreparedActivation) -> None: ...

    def maintenance(self) -> None: ...

    def teardown(self) -> None: ...


class _PreparedActivation(Protocol):
    profile_epoch: int
    active_instance_generation: int


class _SystemBackend(Protocol):
    def _require_root(self) -> None: ...

    def ensure_directory(self, path: Path, mode: int) -> None: ...

    def polkit_package(self) -> str: ...

    def run(self, argv: Sequence[str]) -> str: ...

    def lock(self, path: Path) -> AbstractContextManager[None]: ...

    def write_atomic(
        self, path: Path, contents: bytes, *, mode: int = 0o600
    ) -> None: ...


class _HelperModule(Protocol):
    main: Callable[[Sequence[str]], int]
    Paths: Callable[..., _Paths]
    Transition: Callable[[_BackendContract, _Paths], _Transition]
    SystemBackend: Callable[[], _SystemBackend]
    TransitionError: type[Exception]
    _secure_ancestors: Callable[[Path], bool]


def _is_helper_module(module: ModuleType) -> TypeGuard[_HelperModule]:
    return all(
        callable(getattr(module, name, None))
        for name in ("main", "Paths", "Transition", "SystemBackend", "TransitionError")
    )


def _module() -> _HelperModule:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/policy-transition"
    )
    loader = SourceFileLoader("privilege_policy_transition", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_helper_module(module):
        raise RuntimeError("policy-transition helper has an invalid test interface")
    return module


def test_main_refuses_nonroot_before_any_production_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    monkeypatch.setattr(os, "geteuid", lambda: 1_000)

    assert module.main(["maintenance"]) == 1


@pytest.mark.parametrize("version", ["127-3", "128-1"])
def test_system_backend_queries_the_fixed_polkit_package(
    version: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()
    commands: list[tuple[str, ...]] = []

    def fixed_run(_backend: _SystemBackend, argv: Sequence[str]) -> str:
        commands.append(tuple(argv))
        return f"polkit {version}\n"

    monkeypatch.setattr(type(backend), "run", fixed_run)

    assert backend.polkit_package() == version
    assert commands == [("/usr/bin/pacman", "-Q", "polkit")]


@pytest.mark.parametrize(
    "output", ["polkit 127-2\n", "polkit 128-1", "polkit 128-1\nextra\n"]
)
def test_system_backend_refuses_noncanonical_polkit_query_output(
    output: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()

    def fixed_run(_backend: _SystemBackend, _argv: Sequence[str]) -> str:
        return output

    monkeypatch.setattr(type(backend), "run", fixed_run)

    with pytest.raises(module.TransitionError, match="package query"):
        backend.polkit_package()


def test_system_backend_writes_public_mode_and_private_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()
    state_root = tmp_path / "var/lib/omarchy-privilege"
    state_root.mkdir(parents=True)
    state_root.chmod(0o755)

    def ignore_root(_backend: _SystemBackend) -> None:
        return None

    def allow_ancestors(_path: Path) -> bool:
        return True

    monkeypatch.setattr(type(backend), "_require_root", ignore_root)
    monkeypatch.setattr(module, "_secure_ancestors", allow_ancestors)

    mode = state_root / "mode"
    epoch = state_root / "epoch"
    backend.write_atomic(mode, b"maintenance\n", mode=0o644)
    backend.write_atomic(epoch, b"8\n")

    assert mode.read_bytes() == b"maintenance\n"
    assert mode.stat().st_mode & 0o777 == 0o644
    assert epoch.stat().st_mode & 0o777 == 0o600


def test_system_backend_reports_mode_change_errno_without_a_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()
    directory = tmp_path / "runtime"
    directory.mkdir(mode=0o700)

    def ignore_root(_backend: _SystemBackend) -> None:
        return None

    def allow_ancestors(_path: Path) -> bool:
        return True

    def refuse_mode_change(_path: Path, _mode: int) -> None:
        raise OSError(errno.EROFS, "read-only filesystem")

    original_lstat = os.lstat

    def root_owned_lstat(path: str | Path) -> os.stat_result:
        observed = original_lstat(path)
        return os.stat_result(
            (
                observed.st_mode,
                observed.st_ino,
                observed.st_dev,
                observed.st_nlink,
                0,
                observed.st_gid,
                observed.st_size,
                observed.st_atime,
                observed.st_mtime,
                observed.st_ctime,
            )
        )

    monkeypatch.setattr(type(backend), "_require_root", ignore_root)
    monkeypatch.setattr(module, "_secure_ancestors", allow_ancestors)
    monkeypatch.setattr(os, "lstat", root_owned_lstat)
    monkeypatch.setattr(Path, "chmod", refuse_mode_change)

    with pytest.raises(
        module.TransitionError,
        match=r"required directory mode cannot be set role=other errno=30$",
    ):
        backend.ensure_directory(directory, 0o700)


def test_runtime_authentication_lock_is_created_reused_and_recreated_after_boot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()
    def ignore_root(_backend: _SystemBackend) -> None:
        return None

    def allow_ancestors(_path: Path) -> bool:
        return True

    monkeypatch.setattr(type(backend), "_require_root", ignore_root)
    monkeypatch.setattr(module, "_secure_ancestors", allow_ancestors)
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    lock = runtime / "authentication.lock"
    with backend.lock(lock):
        first_inode = lock.stat().st_ino
        assert lock.stat().st_mode & 0o777 == 0o600
        with lock.open("rb") as observer, pytest.raises(BlockingIOError):
            fcntl.flock(observer.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
    with backend.lock(lock):
        assert lock.stat().st_ino == first_inode
    lock.unlink()
    runtime.rmdir()
    runtime.mkdir(mode=0o700)
    with backend.lock(lock):
        assert lock.read_bytes() == b""
        assert lock.stat().st_mode & 0o777 == 0o600


def test_authentication_lock_refuses_effective_root_with_an_untrusted_real_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    backend = module.SystemBackend()
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    lock = tmp_path / "authentication.lock"
    with pytest.raises(module.TransitionError, match="requires root"), backend.lock(lock):
        pytest.fail("untrusted real UID acquired the root authentication lock")
    assert not lock.exists()


def test_reprepare_clears_a_cold_cover_without_remounting_it(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend(mounted=True)
    paths = _paths(module, tmp_path)

    prepared = module.Transition(backend, paths).reprepare_activate(
        _activate_arguments(paths, backend)
    )

    lock = f"lock:{paths.authentication_lock}"
    dropin = f"remove:{paths.dropin}"
    instance = f"remove:{paths.instance}"
    restart = "run:/usr/bin/systemctl restart polkit.service"
    unmount = f"unmount:{paths.image_root}"
    assert prepared.profile_epoch == backend.epoch
    assert backend.events.index(lock) < backend.events.index(instance)
    assert backend.events.index(instance) < backend.events.index(dropin)
    assert backend.events.index(dropin) < backend.events.index(restart)
    assert backend.events.index(restart) < backend.events.index(unmount)
    assert not any(event.startswith("mount:") for event in backend.events)
    assert paths.dropin not in backend.writes
    assert paths.instance in backend.writes


def test_prepare_records_stock_polkit_without_covering_its_directories(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend(mounted=True)
    paths = _paths(module, tmp_path)

    module.Transition(backend, paths).prepare_activate(_activate_arguments(paths, backend))

    restart = "run:/usr/bin/systemctl restart polkit.service"
    assert f"remove:{paths.dropin}" in backend.events
    assert f"remove:{paths.instance}" not in backend.events
    assert backend.events.index(restart) < backend.events.index(f"unmount:{paths.image_root}")
    assert not any(event.startswith("mount:") for event in backend.events)
    assert paths.dropin not in backend.writes


def test_router_reads_public_lifecycle_mode_but_rejects_writable_control(
    tmp_path: Path,
) -> None:
    installed = tmp_path / "etc/omarchy-privilege/installed"
    mode = tmp_path / "var/lib/omarchy-privilege/mode"
    installed.parent.mkdir(parents=True)
    mode.parent.mkdir(parents=True)
    installed.write_bytes(b"installed\n")
    installed.chmod(0o644)
    mode.write_bytes(b"maintenance\n")
    mode.chmod(0o644)
    proof = privilege_root_lifecycle.RootPathProof(
        root=tmp_path, required_uid=os.getuid()
    )

    readable = privilege_root_lifecycle.inspect_lifecycle(root=tmp_path, proof=proof)
    mode.chmod(0o664)
    writable = privilege_root_lifecycle.inspect_lifecycle(root=tmp_path, proof=proof)

    assert readable.state is privilege_root_lifecycle.LifecycleState.MAINTENANCE
    assert writable.state is privilege_root_lifecycle.LifecycleState.REFUSE


@dataclass
class _Backend:
    image_sha: str = "a" * 64
    verity_sha: str = "b" * 64
    boot: str = "c" * 64
    epoch: int = 7
    polkit_version: str = "128-1"
    polkit_versions: list[str] = field(default_factory=list)
    mounted: bool = True
    fail_restart: bool = False
    events: list[str] = field(default_factory=list)
    writes: dict[Path, bytes] = field(default_factory=dict)
    removed: list[Path] = field(default_factory=list)

    def ensure_directory(self, path: Path, mode: int) -> None:
        self.events.append(f"directory:{path}:{mode:o}")

    def secure_regular(self, path: Path) -> None:
        self.events.append(f"secure:{path}")

    def image_measurement(self, path: Path) -> _ImageMeasurement:
        self.events.append(f"measure:{path}")
        return _ImageMeasurement(self.image_sha, self.verity_sha, 12, 34)

    def boot_sha256(self) -> str:
        self.events.append("boot")
        return self.boot

    def read_epoch(self, path: Path) -> int:
        self.events.append(f"epoch:{path}")
        return self.epoch

    def polkit_package(self) -> str:
        version = (
            self.polkit_versions.pop(0) if self.polkit_versions else self.polkit_version
        )
        self.events.append(f"polkit-package:{version}")
        return version

    def write_atomic(self, path: Path, contents: bytes, *, mode: int = 0o600) -> None:
        self.events.append(
            f"write:{path}:{mode:o}:{contents.decode('ascii').splitlines()[0]}"
        )
        self.writes[path] = contents

    def remove(self, path: Path) -> None:
        self.events.append(f"remove:{path}")
        self.removed.append(path)

    def run(self, argv: Sequence[str]) -> str:
        command = " ".join(argv)
        self.events.append(f"run:{command}")
        if self.fail_restart and argv == (
            "/usr/bin/systemctl",
            "restart",
            "polkit.service",
        ):
            raise RuntimeError("restart refused")
        return ""

    def mount(self, image: Path, root: Path) -> None:
        self.events.append(f"mount:{image}:{root}")

    def is_mounted(self, root: Path) -> bool:
        self.events.append(f"mounted:{root}")
        return self.mounted

    def unmount(self, root: Path) -> None:
        self.events.append(f"unmount:{root}")

    def authority(self) -> _Authority:
        self.events.append("authority")
        return _Authority(":1.42", 99, 100, 101)

    @contextmanager
    def lock(self, path: Path) -> Generator[None]:
        self.events.append(f"lock:{path}")
        yield
        self.events.append(f"unlock:{path}")


def _paths(module: _HelperModule, tmp_path: Path) -> _Paths:
    return module.Paths(
        image=tmp_path / "profile.squashfs",
        image_root=tmp_path / "image-root",
        state_root=tmp_path / "state",
        runtime_root=tmp_path / "runtime",
        dropin=tmp_path / "dropin" / "policy.conf",
    )


def _activate_arguments(paths: _Paths, backend: _Backend) -> list[str]:
    return [
        str(paths.image),
        backend.image_sha,
        backend.verity_sha,
        backend.image_sha + backend.verity_sha,
        backend.boot,
        str(backend.epoch),
    ]


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("image_sha", "d" * 64),
        ("verity_sha", "d" * 64),
        ("boot", "d" * 64),
        ("epoch", 8),
    ],
)
def test_activate_refuses_mismatched_inputs_before_polkit_restart(
    tmp_path: Path,
    field: str,
    replacement: str | int,
) -> None:
    module = _module()
    backend = _Backend()
    paths = _paths(module, tmp_path)
    arguments = _activate_arguments(paths, backend)
    if field == "image_sha":
        assert isinstance(replacement, str)
        backend.image_sha = replacement
    elif field == "verity_sha":
        assert isinstance(replacement, str)
        backend.verity_sha = replacement
    elif field == "boot":
        assert isinstance(replacement, str)
        backend.boot = replacement
    else:
        assert field == "epoch"
        assert isinstance(replacement, int)
        backend.epoch = replacement

    with pytest.raises(module.TransitionError):
        module.Transition(backend, paths).prepare_activate(arguments)

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert not any("restart polkit.service" in event for event in backend.events)
    assert not any(event.startswith("lock:") for event in backend.events)


def test_activate_refuses_noncanonical_profile_before_polkit_restart(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend()
    paths = _paths(module, tmp_path)
    arguments = _activate_arguments(paths, backend)
    arguments[3] = "d" * 128

    with pytest.raises(module.TransitionError):
        module.Transition(backend, paths).prepare_activate(arguments)

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert not any("restart polkit.service" in event for event in backend.events)


@pytest.mark.parametrize("polkit_version", ["127-3", "128-1"])
def test_activate_records_an_approved_polkit_without_covering_its_directories(
    tmp_path: Path, polkit_version: str
) -> None:
    module = _module()
    backend = _Backend(polkit_version=polkit_version)
    paths = _paths(module, tmp_path)

    module.Transition(backend, paths).prepare_activate(_activate_arguments(paths, backend))

    lock_index = backend.events.index(f"lock:{paths.authentication_lock}")
    restart_index = backend.events.index(
        "run:/usr/bin/systemctl restart polkit.service"
    )
    assert lock_index < restart_index
    assert backend.writes[paths.mode] == b"maintenance\n"
    assert backend.events[-1] == f"unlock:{paths.authentication_lock}"
    assert paths.dropin not in backend.writes
    assert not any(event.startswith("mount:") for event in backend.events)
    record = backend.writes[paths.instance].decode("ascii")
    assert record.splitlines() == [
        "version=1",
        f"profile={backend.image_sha}{backend.verity_sha}",
        "pid=99",
        "start=100",
        "mount_namespace=101",
        "bus_owner=:1.42",
        f"snapshot_sha256={backend.image_sha}",
        f"snapshot_verity_sha256={backend.verity_sha}",
        "snapshot_device=12",
        "snapshot_inode=34",
        f"polkit_package={polkit_version}",
        "authority_executable=/usr/lib/polkit-1/polkitd",
        f"snapshot_image={paths.image}",
        f"boot_sha256={backend.boot}",
        "generation=7",
    ]


@pytest.mark.parametrize("polkit_version", ["127-2", "128-2", "128-1\n", "invalid"])
def test_activate_refuses_an_invalid_package_before_mount_or_restart(
    tmp_path: Path, polkit_version: str
) -> None:
    module = _module()
    backend = _Backend(polkit_version=polkit_version)
    paths = _paths(module, tmp_path)

    with pytest.raises(module.TransitionError, match="polkit package"):
        module.Transition(backend, paths).prepare_activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert not any(event.startswith("mount:") for event in backend.events)
    assert not any("restart polkit.service" in event for event in backend.events)
    assert paths.instance not in backend.writes


@pytest.mark.parametrize(
    ("polkit_versions", "message", "restarted"),
    [
        (["128-1", "127-3"], "before the polkit restart", False),
        (["128-1", "128-1", "127-3"], "restart", True),
    ],
)
def test_activate_refuses_a_package_change_without_enabling(
    tmp_path: Path,
    polkit_versions: list[str],
    message: str,
    restarted: bool,
) -> None:
    module = _module()
    backend = _Backend(polkit_versions=polkit_versions)
    paths = _paths(module, tmp_path)

    with pytest.raises(module.TransitionError, match=message):
        module.Transition(backend, paths).prepare_activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert paths.instance not in backend.writes
    assert (
        "run:/usr/bin/systemctl restart polkit.service" in backend.events
    ) is restarted
    if not restarted:
        assert backend.removed == []
        assert not any("daemon-reload" in event for event in backend.events)


def test_maintenance_disables_then_locks_and_removes_only_feature_state(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend()
    paths = _paths(module, tmp_path)

    module.Transition(backend, paths).maintenance()

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert backend.writes[paths.epoch] == b"8\n"
    assert backend.removed == [paths.dropin, paths.instance]
    lock_index = backend.events.index(f"lock:{paths.authentication_lock}")
    assert backend.events.index(f"write:{paths.epoch}:600:8") < lock_index
    assert lock_index < backend.events.index(f"remove:{paths.dropin}")
    assert backend.events.index(f"mounted:{paths.image_root}") < backend.events.index(
        f"unmount:{paths.image_root}"
    )


def test_teardown_restores_stock_polkit_without_advancing_the_epoch(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend()
    paths = _paths(module, tmp_path)

    module.Transition(backend, paths).teardown()

    reset = backend.events.index("run:/usr/bin/systemctl reset-failed polkit.service")
    assert reset < backend.events.index("run:/usr/bin/systemctl restart polkit.service")
    assert backend.writes[paths.mode] == b"maintenance\n"
    assert paths.epoch not in backend.writes
    assert backend.removed == [paths.dropin, paths.instance]
    lock_index = backend.events.index(f"lock:{paths.authentication_lock}")
    assert lock_index < backend.events.index(f"remove:{paths.dropin}")
    assert backend.events.index(f"mounted:{paths.image_root}") < backend.events.index(
        f"unmount:{paths.image_root}"
    )


def test_activate_restart_failure_leaves_persisted_maintenance_state(
    tmp_path: Path,
) -> None:
    module = _module()
    backend = _Backend(fail_restart=True)
    paths = _paths(module, tmp_path)

    with pytest.raises(RuntimeError, match="restart refused"):
        module.Transition(backend, paths).prepare_activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert paths.instance not in backend.writes


def test_prepare_activation_keeps_maintenance_until_explicit_publish(tmp_path: Path) -> None:
    """Publishing inside preparation would open the lifecycle before transaction acknowledgement."""
    module = _module()
    backend = _Backend(epoch=2)
    paths = _paths(module, tmp_path)
    arguments = _activate_arguments(paths, backend)

    transition = module.Transition(backend, paths)
    prepared = transition.prepare_activate(arguments)

    assert prepared.profile_epoch == 2
    assert prepared.active_instance_generation == 2
    assert backend.writes[paths.mode] == b"maintenance\n"
    transition.publish_enabled(prepared)
    assert backend.writes[paths.mode] == b"enabled\n"


def test_legacy_activate_refuses_without_publishing_enabled(tmp_path: Path) -> None:
    """Restoring direct activation would bypass the lifecycle transaction and acknowledgement."""
    module = _module()
    backend = _Backend(epoch=2)
    paths = _paths(module, tmp_path)

    with pytest.raises(module.TransitionError, match="lifecycle transaction"):
        module.Transition(backend, paths).activate(_activate_arguments(paths, backend))

    assert paths.mode not in backend.writes


def test_prepare_cli_returns_exact_inactive_authority_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The native preparer needs an exact receipt without publishing enabled mode."""
    module = _module()
    backend = _Backend(epoch=2)
    paths = _paths(module, tmp_path)
    transition = module.Transition(backend, paths)
    def fixed_transition(_backend: _BackendContract) -> _Transition:
        return transition

    monkeypatch.setattr(module, "Transition", fixed_transition)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert module.main(["prepare", *_activate_arguments(paths, backend)]) == 0

    digest = hashlib.sha256(backend.writes[paths.instance]).hexdigest()
    assert capsys.readouterr().out == (
        f"prepared profile_id={backend.image_sha + backend.verity_sha} "
        f"profile_epoch=2 active_instance_generation=2 "
        f"authority_instance_sha256={digest}\n"
    )
    assert backend.writes[paths.mode] == b"maintenance\n"


@pytest.mark.parametrize("operation", ["prepare", "activate", "publish", "publish-enabled"])
def test_prepare_cli_refuses_incomplete_or_publication_operations(
    operation: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _module()
    backend = _Backend(epoch=2)
    paths = _paths(module, tmp_path)
    transition = module.Transition(backend, paths)
    def fixed_transition(_backend: _BackendContract) -> _Transition:
        return transition

    monkeypatch.setattr(module, "Transition", fixed_transition)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    assert module.main([operation]) == 1
    assert capsys.readouterr().out == ""
    assert paths.mode not in backend.writes
