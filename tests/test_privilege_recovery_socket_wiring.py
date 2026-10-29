"""Initial enrollment enables only the fixed recovery socket after publication."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType


class _Module(Protocol):
    RootPreparationError: type[Exception]
    os: _OS
    subprocess: _Subprocess

    def enroll(
        self,
        candidate_sha256: str,
        plan_sha256: str,
        *,
        staging_root: Path = Path("/var/lib/omarchy-privilege-staging"),
        destination_root: Path = Path("/"),
        required_uid: int = 0,
        effective_uid: int | None = None,
        ssh_public_key: Callable[[Path], str] | None = None,
        machine: str = "main",
        hostname: str | None = None,
    ) -> None: ...

    def main(self, argv: list[str] | None = None) -> int: ...

    def validate_recovery_socket_installation(self) -> None: ...

class _OS(Protocol):
    def getuid(self) -> int: ...

    def geteuid(self) -> int: ...

    def fstat(self, fd: int) -> os.stat_result: ...


class _Subprocess(Protocol):
    def run(
        self,
        argv: tuple[str, ...],
        *,
        check: bool,
        env: dict[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        timeout: int,
    ) -> subprocess.CompletedProcess[bytes]: ...


def _is_module(value: ModuleType) -> TypeGuard[_Module]:
    return callable(getattr(value, "enroll", None)) and callable(
        getattr(value, "main", None)
    )


def _module() -> _Module:
    path = (
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py"
    )
    loader = SourceFileLoader("privilege_recovery_socket_wiring", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    if not _is_module(module):
        raise RuntimeError("recovery socket wiring module has an invalid interface")
    return module


@dataclass(frozen=True, slots=True)
class _Call:
    argv: tuple[str, ...]
    environment: dict[str, str]
    stdin: int
    timeout: int


@dataclass(frozen=True, slots=True)
class _InstalledArtifact:
    constant: str
    relative: Path
    mode: int
    label: str
    contents: bytes


@dataclass(frozen=True, slots=True)
class _ValidationFixture:
    artifacts: tuple[tuple[_InstalledArtifact, Path], ...]
    marker: Path
    maintenance: Path


_ARTIFACTS = (
    _InstalledArtifact(
        "_INSTALLED_MARKER",
        Path("etc/omarchy-privilege/installed"),
        0o644,
        "installed marker",
        b"installed\n",
    ),
    _InstalledArtifact(
        "_SYSTEMCTL", Path("usr/bin/systemctl"), 0o755, "systemctl", b"systemctl"
    ),
    _InstalledArtifact(
        "_RECOVERY_SOCKET_UNIT_PATH",
        Path("usr/lib/systemd/system/omarchy-privilege-recovery.socket"),
        0o644,
        "recovery socket unit",
        b"socket",
    ),
    _InstalledArtifact(
        "_RECOVERY_SERVICE_UNIT_PATH",
        Path("usr/lib/systemd/system/omarchy-privilege-recovery.service"),
        0o644,
        "recovery service unit",
        b"service unit",
    ),
    _InstalledArtifact(
        "_RECOVERY_SERVICE_PATH",
        Path("usr/libexec/omarchy-privilege/privilege-recovery-service"),
        0o755,
        "recovery service",
        b"service",
    ),
    _InstalledArtifact(
        "_RECOVERY_POLICY_PATH",
        Path("usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy"),
        0o644,
        "recovery policy",
        b"policy",
    ),
)


def _completed(argv: tuple[str, ...], returncode: int) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(argv, returncode, stdout=b"")


def _published_enrollment(marker: Path, mode: Path) -> Callable[..., None]:
    def publish(*_arguments: object, **_keywords: object) -> None:
        marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        marker.write_bytes(b"installed\n")
        mode.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode.write_bytes(b"maintenance\n")

    return publish


def _root_metadata(
    details: os.stat_result,
    *,
    preserve_uid: bool,
    preserve_mode: bool,
) -> os.stat_result:
    mode = details.st_mode if preserve_mode else details.st_mode & ~0o022
    uid = 1 if preserve_uid else 0
    return os.stat_result(
        (
            mode,
            details.st_ino,
            details.st_dev,
            details.st_nlink,
            uid,
            details.st_gid,
            details.st_size,
            details.st_atime,
            details.st_mtime,
            details.st_ctime,
        )
    )


def _validation_fixture(
    module: _Module,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    preserve_uid: Path | None = None,
    preserve_mode: Path | None = None,
) -> _ValidationFixture:
    root = tmp_path / "installed"
    root.mkdir(mode=0o700)
    paths: list[tuple[_InstalledArtifact, Path]] = []
    for artifact in _ARTIFACTS:
        path = root / artifact.relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(artifact.contents)
        path.chmod(artifact.mode)
        monkeypatch.setattr(module, artifact.constant, path, raising=False)
        paths.append((artifact, path))
    marker = paths[0][1]
    maintenance = root / "var/lib/omarchy-privilege/mode"
    maintenance.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    maintenance.write_bytes(b"maintenance\n")
    original_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        details = original_fstat(fd)
        path = Path(f"/proc/self/fd/{fd}").readlink()
        return _root_metadata(
            details,
            preserve_uid=path == preserve_uid,
            preserve_mode=path == preserve_mode,
        )

    monkeypatch.setattr(module.os, "getuid", lambda: 0)
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(module.os, "fstat", fstat)
    return _ValidationFixture(tuple(paths), marker, maintenance)


def _reject_subprocess(monkeypatch: pytest.MonkeyPatch, module: _Module) -> None:
    def unexpected_run(*_arguments: object, **_keywords: object) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("recovery validation must reject before subprocess execution")

    monkeypatch.setattr(module.subprocess, "run", unexpected_run)


def _marker_state(marker: Path) -> tuple[int, bytes | None, Path | None]:
    details = marker.lstat()
    contents = marker.read_bytes() if stat.S_ISREG(details.st_mode) else None
    target = marker.readlink() if marker.is_symlink() else None
    return details.st_mode, contents, target


def test_validation_accepts_only_complete_fixed_root_owned_installation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Rejecting a valid fixed installation would leave recovery unavailable."""
    module = _module()
    _validation_fixture(module, monkeypatch, tmp_path)
    _reject_subprocess(monkeypatch, module)

    module.validate_recovery_socket_installation()


@pytest.mark.parametrize(
    ("uid", "effective_uid"), [(1, 0), (0, 1)], ids=("real", "effective")
)
def test_validation_requires_both_root_identities_before_subprocess(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, uid: int, effective_uid: int
) -> None:
    """A setuid or setgid invocation must not make a host systemd change."""
    module = _module()
    fixture = _validation_fixture(module, monkeypatch, tmp_path)
    monkeypatch.setattr(module.os, "getuid", lambda: uid)
    monkeypatch.setattr(module.os, "geteuid", lambda: effective_uid)
    _reject_subprocess(monkeypatch, module)
    before = _marker_state(fixture.marker)

    with pytest.raises(module.RootPreparationError, match="real and effective UID 0"):
        module.validate_recovery_socket_installation()

    assert _marker_state(fixture.marker) == before
    assert fixture.maintenance.read_bytes() == b"maintenance\n"


@pytest.mark.parametrize("artifact", _ARTIFACTS, ids=lambda item: item.constant)
@pytest.mark.parametrize("failure", ["uid", "mode", "directory", "symlink"])
def test_validation_rejects_each_invalid_fixed_artifact_before_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    artifact: _InstalledArtifact,
    failure: str,
) -> None:
    """Weakening a fixed artifact check could run a substituted privileged service."""
    module = _module()
    path = tmp_path / "installed" / artifact.relative
    fixture = _validation_fixture(
        module,
        monkeypatch,
        tmp_path,
        preserve_uid=path if failure == "uid" else None,
        preserve_mode=path if failure == "mode" else None,
    )
    if failure == "mode":
        path.chmod(0o600 if artifact.mode == 0o644 else 0o700)
    elif failure == "directory":
        path.unlink()
        path.mkdir(mode=0o700)
    elif failure == "symlink":
        outside = tmp_path / "outside"
        outside.write_bytes(b"untrusted")
        path.unlink()
        path.symlink_to(outside)
    _reject_subprocess(monkeypatch, module)
    before = _marker_state(fixture.marker)
    expected = f"{artifact.label} is {'unavailable' if failure == 'symlink' else 'unsafe'}"

    with pytest.raises(module.RootPreparationError, match=expected):
        module.validate_recovery_socket_installation()

    assert _marker_state(fixture.marker) == before
    assert fixture.maintenance.read_bytes() == b"maintenance\n"


def test_validation_rejects_an_invalid_marker_before_subprocess(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Accepting any marker contents could enable recovery for a partial installation."""
    module = _module()
    fixture = _validation_fixture(module, monkeypatch, tmp_path)
    fixture.marker.write_bytes(b"pending\n")
    _reject_subprocess(monkeypatch, module)
    before = _marker_state(fixture.marker)

    with pytest.raises(module.RootPreparationError, match="installed marker is unsafe"):
        module.validate_recovery_socket_installation()

    assert _marker_state(fixture.marker) == before
    assert fixture.maintenance.read_bytes() == b"maintenance\n"


def test_production_enrollment_enables_and_verifies_only_the_fixed_socket(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Replacing the socket with another unit or skipping verification breaks recovery."""
    module = _module()
    marker = tmp_path / "etc/omarchy-privilege/installed"
    mode = tmp_path / "var/lib/omarchy-privilege/mode"
    calls: list[_Call] = []
    validations: list[str] = []

    def run(
        argv: tuple[str, ...],
        *,
        env: dict[str, str],
        stdin: int,
        check: bool,
        timeout: int,
        **_unused: object,
    ) -> subprocess.CompletedProcess[bytes]:
        assert check is False
        calls.append(_Call(argv, env, stdin, timeout))
        return _completed(argv, 0)

    monkeypatch.setattr(module, "enroll", _published_enrollment(marker, mode))
    monkeypatch.setattr(
        module,
        "validate_recovery_socket_installation",
        lambda: validations.append("validated"),
        raising=False,
    )
    monkeypatch.setattr(module.subprocess, "run", run)

    assert (
        module.main(
            [
                "enroll",
                "--candidate-sha256",
                "1" * 64,
                "--plan-sha256",
                "2" * 64,
                "--machine",
                "main",
            ]
        )
        == 0
    )

    socket = "omarchy-privilege-recovery.socket"
    assert validations == ["validated"]
    assert [call.argv for call in calls] == [
        ("/usr/bin/systemctl", "daemon-reload"),
        ("/usr/bin/systemctl", "enable", "--now", socket),
        ("/usr/bin/systemctl", "is-enabled", "--quiet", socket),
        ("/usr/bin/systemctl", "is-active", "--quiet", socket),
    ]
    assert all(call.environment == {} for call in calls)
    assert all(call.stdin == subprocess.DEVNULL for call in calls)
    assert all(call.timeout == 30 for call in calls)


def test_recovery_socket_wiring_failure_preserves_maintenance_marker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Removing the marker on a systemctl failure could restore local admission fallback."""
    module = _module()
    marker = tmp_path / "etc/omarchy-privilege/installed"
    mode = tmp_path / "var/lib/omarchy-privilege/mode"
    calls: list[tuple[str, ...]] = []

    def run(
        argv: tuple[str, ...],
        **_unused: object,
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        return _completed(argv, 1)

    monkeypatch.setattr(module, "enroll", _published_enrollment(marker, mode))
    monkeypatch.setattr(module, "validate_recovery_socket_installation", lambda: None)
    monkeypatch.setattr(module.subprocess, "run", run)

    assert (
        module.main(
            [
                "enroll",
                "--candidate-sha256",
                "1" * 64,
                "--plan-sha256",
                "2" * 64,
                "--machine",
                "main",
            ]
        )
        == 2
    )

    assert calls == [("/usr/bin/systemctl", "daemon-reload")]
    assert marker.read_bytes() == b"installed\n"
    assert mode.read_bytes() == b"maintenance\n"
