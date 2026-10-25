"""Production policy-transition helper contracts without host mutations."""

from __future__ import annotations

import importlib.util
import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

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

    def write_atomic(self, path: Path, contents: bytes) -> None: ...

    def remove(self, path: Path) -> None: ...

    def run(self, argv: Sequence[str]) -> str: ...

    def mount(self, image: Path, root: Path) -> None: ...

    def is_mounted(self, root: Path) -> bool: ...

    def unmount(self, root: Path) -> None: ...

    def authority(self) -> _Authority: ...

    def lock(self, path: Path) -> AbstractContextManager[None]: ...


class _Transition(Protocol):
    def activate(self, arguments: Sequence[str]) -> None: ...

    def maintenance(self) -> None: ...


class _SystemBackend(Protocol):
    def polkit_package(self) -> str: ...

    def run(self, argv: Sequence[str]) -> str: ...


class _HelperModule(Protocol):
    main: Callable[[Sequence[str]], int]
    Paths: Callable[..., _Paths]
    Transition: Callable[[_BackendContract, _Paths], _Transition]
    SystemBackend: Callable[[], _SystemBackend]
    TransitionError: type[Exception]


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

    def write_atomic(self, path: Path, contents: bytes) -> None:
        self.events.append(f"write:{path}:{contents.decode('ascii').splitlines()[0]}")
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
        module.Transition(backend, paths).activate(arguments)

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
        module.Transition(backend, paths).activate(arguments)

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert not any("restart polkit.service" in event for event in backend.events)


@pytest.mark.parametrize("polkit_version", ["127-3", "128-1"])
def test_activate_binds_an_approved_installed_polkit_version_into_the_record(
    tmp_path: Path, polkit_version: str
) -> None:
    module = _module()
    backend = _Backend(polkit_version=polkit_version)
    paths = _paths(module, tmp_path)

    module.Transition(backend, paths).activate(_activate_arguments(paths, backend))

    lock_index = backend.events.index(f"lock:{paths.authentication_lock}")
    mount_index = backend.events.index(f"mount:{paths.image}:{paths.image_root}")
    restart_index = backend.events.index(
        "run:/usr/bin/systemctl restart polkit.service"
    )
    assert lock_index < mount_index < restart_index
    assert backend.writes[paths.mode] == b"enabled\n"
    assert backend.events[-1] == f"unlock:{paths.authentication_lock}"
    dropin = backend.writes[paths.dropin].decode("ascii")
    assert dropin.count("BindReadOnlyPaths=") == 8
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
        module.Transition(backend, paths).activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert not any(event.startswith("mount:") for event in backend.events)
    assert not any("restart polkit.service" in event for event in backend.events)
    assert paths.instance not in backend.writes


@pytest.mark.parametrize(
    ("polkit_versions", "message", "restarted"),
    [
        (["128-1", "127-3"], "image transition", False),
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
        module.Transition(backend, paths).activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert paths.instance not in backend.writes
    assert (
        "run:/usr/bin/systemctl restart polkit.service" in backend.events
    ) is restarted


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
    assert backend.events.index(f"write:{paths.epoch}:8") < lock_index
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
        module.Transition(backend, paths).activate(_activate_arguments(paths, backend))

    assert backend.writes[paths.mode] == b"maintenance\n"
    assert paths.instance not in backend.writes
