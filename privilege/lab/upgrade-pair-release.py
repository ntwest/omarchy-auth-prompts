"""Copy the complete pinned production release and activate its official user API."""

from __future__ import annotations

import base64
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, override

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence
    from types import ModuleType
    from typing import TypeGuard

VERSION = "fb2b2dd"
MANIFEST_SHA256 = "0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4"
_HOME = Path("/home/ntw")
_RELEASE = _HOME / ".local/share/omarchy-auth-prompts/releases" / VERSION
_SEED = Path("/run/omarchy-privilege-lab-pair-seed")
_REQUIRED = {
    "install.py",
    "INSTALL.json",
    "VERSION",
    "lib/privilege_cli_runtime.py",
    "ssh-askpass/privilege-plugin/shell.qml",
    "ssh/seat-agent/production/run-seat-agent",
    "ssh/seat-agent/production/omarchy-seat-agent",
    "ssh/seat-agent/production/ssh-sk-helper",
    "ssh/seat-agent/production/manifest.json",
}


class ReleaseError(ValueError):
    """The complete release or the actual guest account cannot be established."""


class InstallerAPI(Protocol):
    def note_new_dirs(self, targets: list[Path]) -> None: ...
    def activate(self, version: str) -> None: ...
    def session_env(self) -> None: ...


class InstallerModule(Protocol):
    Layout: Callable[[Path], object]
    Installer: Callable[[object, object, Callable[[str], None]], InstallerAPI]
    HOME_TEMPLATES: Mapping[str, str]
    ENV_FILE: str

    def guard_home(self, home: Path) -> None: ...
    def check_safe_paths(self, layout: object) -> None: ...
    def refuse_while_auth_turn_runs(self) -> None: ...
    def load_manifest(self, layout: object) -> object | None: ...
    def new_manifest(self) -> object: ...
    def verify_release_hashes(self, release: Path) -> None: ...
    def shell_busy(self) -> list[str]: ...


class GuestGuard(Protocol):
    def require_guest(self, role: str, nonce: str, network_sha256: str) -> None: ...


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _installer(module: ModuleType) -> TypeGuard[InstallerModule]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "Layout",
            "Installer",
            "guard_home",
            "check_safe_paths",
            "refuse_while_auth_turn_runs",
            "load_manifest",
            "new_manifest",
            "verify_release_hashes",
            "shell_busy",
        )
    )


def _guard(module: ModuleType) -> TypeGuard[GuestGuard]:
    return callable(getattr(module, "require_guest", None))


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ReleaseError("duplicate release manifest field")
        result[key] = value
    return result


def _safe(path: Path) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(parent.is_symlink() for parent in (path, *path.parents))
    ):
        raise ReleaseError("unsafe release path")


def _relative(name: str) -> Path:
    relative = Path(name)
    if (
        relative.is_absolute()
        or not relative.parts
        or ".." in relative.parts
        or str(relative) != name
        or name == "RELEASE.json"
    ):
        raise ReleaseError("unsafe release member")
    return relative


def _open(root_fd: int, relative: Path) -> int:
    directory = os.dup(root_fd)
    try:
        for part in relative.parts[:-1]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=directory,
            )
            os.close(directory)
            directory = child
        return os.open(
            relative.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    finally:
        os.close(directory)


def _read_fd(descriptor: int, limit: int) -> tuple[bytes, os.stat_result]:
    before = os.fstat(descriptor)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_mode & 0o022
        or before.st_size > limit
    ):
        raise ReleaseError("release member metadata differs")
    with os.fdopen(os.dup(descriptor), "rb") as stream:
        encoded = stream.read(limit + 1)
    after = os.fstat(descriptor)
    if (
        len(encoded) != before.st_size
        or len(encoded) > limit
        or (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns)
        != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns)
    ):
        raise ReleaseError("release member changed during read")
    return encoded, before


def manifest_records(encoded: bytes, expected: str = MANIFEST_SHA256) -> dict[str, str]:
    if hashlib.sha256(encoded).hexdigest() != expected or expected != MANIFEST_SHA256:
        raise ReleaseError("production RELEASE.json pin differs")
    value: object = json.loads(encoded, object_pairs_hook=_unique)
    if not _object(value) or not _REQUIRED.issubset(value):
        raise ReleaseError("full production release contents are required")
    records: dict[str, str] = {}
    for name, digest in value.items():
        _relative(name)
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ReleaseError("invalid release digest")
        records[name] = digest
    return records


def copy_prebuilt_release(
    source: Path,
    destination: Path,
    expected: str = MANIFEST_SHA256,
    *,
    uid: int | None = None,
) -> None:
    """Copy every declared file from retained descriptors; no source code executes."""
    _safe(source)
    _safe(destination)
    root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        manifest_fd = _open(root, Path("RELEASE.json"))
        try:
            manifest, manifest_metadata = _read_fd(manifest_fd, 1024 * 1024)
        finally:
            os.close(manifest_fd)
        records = manifest_records(manifest, expected)
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        directories = {destination}
        (destination / ".nobackup").touch(mode=0o600)
        total = 0
        for name, digest in records.items():
            relative = _relative(name)
            descriptor = _open(root, relative)
            try:
                encoded, metadata = _read_fd(descriptor, 128 * 1024 * 1024)
            finally:
                os.close(descriptor)
            total += len(encoded)
            if (
                total > 512 * 1024 * 1024
                or hashlib.sha256(encoded).hexdigest() != digest
            ):
                raise ReleaseError("release bytes differ from the declared digest")
            target = destination / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directories.update(
                parent
                for parent in target.parents
                if parent == destination or parent.is_relative_to(destination)
            )
            if name == ".nobackup":
                if encoded != b"":
                    raise ReleaseError("release backup marker differs")
            else:
                with target.open("xb") as output:
                    output.write(encoded)
                    output.flush()
                    os.fsync(output.fileno())
            target.chmod(0o755 if metadata.st_mode & 0o111 else 0o644)
            if uid is not None:
                os.chown(target, uid, uid, follow_symlinks=False)
            # Use metadata from the same retained source FD that authenticated
            # the bytes; valid production bytecode caches depend on source mtime.
            os.utime(
                target,
                ns=(metadata.st_atime_ns, metadata.st_mtime_ns),
                follow_symlinks=False,
            )
        if (destination / "VERSION").read_bytes() != (VERSION + "\n").encode():
            raise ReleaseError("release version differs")
        manifest_target = destination / "RELEASE.json"
        with manifest_target.open("xb") as output:
            output.write(manifest)
            output.flush()
            os.fsync(output.fileno())
        manifest_target.chmod(0o644)
        os.utime(
            manifest_target,
            ns=(manifest_metadata.st_atime_ns, manifest_metadata.st_mtime_ns),
            follow_symlinks=False,
        )
        if uid is not None:
            os.chown(manifest_target, uid, uid, follow_symlinks=False)
            for directory in directories:
                os.chown(directory, uid, uid, follow_symlinks=False)
    finally:
        os.close(root)


class PinnedImportClosure(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Execute only retained authenticated Python bytes from the release namespace."""

    def __init__(self, release: Path, sources: dict[str, tuple[Path, bytes]]) -> None:
        self.release: Path = release
        self.sources: dict[str, tuple[Path, bytes]] = sources

    @override
    def find_spec(
        self, fullname: str, path: Sequence[str] | None = None, target: object = None
    ) -> importlib.machinery.ModuleSpec | None:
        del target
        if fullname in self.sources:
            return importlib.util.spec_from_loader(
                fullname, self, origin=str(self.sources[fullname][0])
            )
        # install.py adds these directories to sys.path. Never fall through to a
        # newly inserted or replaced release module, including stdlib shadows.
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if (
            spec is not None
            and spec.origin is not None
            and Path(spec.origin).is_relative_to(self.release)
        ):
            raise ReleaseError("release import lacks pinned execution bytes")
        return None

    @override
    def create_module(self, spec: importlib.machinery.ModuleSpec) -> ModuleType | None:
        del spec
        return None

    @override
    def exec_module(self, module: ModuleType) -> None:
        path, contents = self.sources[module.__name__]
        module.__file__ = str(path)
        exec(compile(contents, str(path), "exec"), module.__dict__)


@contextmanager
def verified_installer(release: Path) -> Generator[InstallerModule]:
    encoded = (release / "RELEASE.json").read_bytes()
    records = manifest_records(encoded)
    sources: dict[str, tuple[Path, bytes]] = {}
    installer_contents = b""
    root = os.open(release, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for name, expected in records.items():
            descriptor = _open(root, _relative(name))
            try:
                contents, _ = _read_fd(descriptor, 128 * 1024 * 1024)
            finally:
                os.close(descriptor)
            if hashlib.sha256(contents).hexdigest() != expected:
                raise ReleaseError("prebuilt release member bytes differ")
            if name == "install.py":
                installer_contents = contents
            relative = Path(name)
            if relative.suffix == ".py" and relative.parts[0] in {
                "lib",
                "polkit-dialog",
            }:
                module_name = ".".join(relative.with_suffix("").parts[1:])
                if not module_name or module_name in sources:
                    raise ReleaseError("ambiguous pinned release module")
                sources[module_name] = (release / name, contents)
    finally:
        os.close(root)
    finder = PinnedImportClosure(release, sources)
    previous_modules = {
        name: sys.modules.pop(name) for name in sources if name in sys.modules
    }
    previous_path = sys.path.copy()
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.meta_path.insert(0, finder)
    try:
        installer = release / "install.py"
        spec = importlib.util.spec_from_loader(
            "pair_prebuilt_installer", loader=None, origin=str(installer)
        )
        if spec is None:
            raise ReleaseError("prebuilt installer cannot load")
        module = importlib.util.module_from_spec(spec)
        module.__file__ = str(installer)
        sys.modules[spec.name] = module
        exec(compile(installer_contents, str(installer), "exec"), module.__dict__)
        if not _installer(module):
            raise ReleaseError("prebuilt installer interface differs")
        module.verify_release_hashes(release)
        yield module
    finally:
        sys.meta_path.remove(finder)
        sys.path[:] = previous_path
        sys.dont_write_bytecode = previous_bytecode
        for name in sources:
            sys.modules.pop(name, None)
        sys.modules.update(previous_modules)
        sys.modules.pop("pair_prebuilt_installer", None)


def activate_with_installer(module: InstallerModule, home: Path) -> None:
    """Use precisely the trusted prebuilt installation/rollback activation API."""
    module.guard_home(home)
    layout = module.Layout(home)
    module.check_safe_paths(layout)
    module.refuse_while_auth_turn_runs()
    instance = module.Installer(
        layout, module.load_manifest(layout) or module.new_manifest(), print
    )
    instance.note_new_dirs(
        [
            home / ".local/share/omarchy-auth-prompts/releases",
            home / ".local/bin",
            home / ".config/omarchy/plugins",
            *(home / name for name in module.HOME_TEMPLATES),
            (home / module.ENV_FILE).parent,
        ]
    )
    instance.activate(VERSION)
    instance.session_env()


def activate_user() -> None:
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or "OMARCHY_AUTH_PROMPTS_TEST" in os.environ
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
    ):
        raise ReleaseError("real disposable UID1000 activation is required")
    with verified_installer(_RELEASE) as module:
        activate_with_installer(module, _HOME)
        if (_HOME / ".local/share/omarchy-auth-prompts/current").read_bytes() != (
            VERSION + "\n"
        ).encode():
            raise ReleaseError("actual current pointer differs")
        module.verify_release_hashes(_RELEASE)
    print(
        "user-release=activated version="
        + VERSION
        + " manifest_sha256="
        + MANIFEST_SHA256
    )


def _require_guest(role: str, nonce: str, network: str) -> None:
    path = _SEED / "upgrade-pair-enrollment.py"
    spec = importlib.util.spec_from_file_location("release_pair_guard", path)
    if spec is None or spec.loader is None:
        raise ReleaseError("paired guard cannot load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if not _guard(module):
        raise ReleaseError("paired guard interface differs")
    module.require_guest(role, nonce, network)


def install_guest(role: str, nonce: str, network: str) -> None:
    _require_guest(role, nonce, network)
    for path in reversed(_RELEASE.parent.parents):
        if path == _HOME or path.is_relative_to(_HOME):
            _safe(path)
            if not path.exists():
                path.mkdir(mode=0o700)
                os.chown(path, 1000, 1000)
            elif path.stat().st_uid != 1000 or path.stat().st_mode & 0o022:
                raise ReleaseError("user release ancestor ownership differs")
    if not _RELEASE.parent.exists():
        _RELEASE.parent.mkdir(mode=0o700)
        os.chown(_RELEASE.parent, 1000, 1000)
    _safe(_RELEASE.parent)
    if _RELEASE.parent.stat().st_uid != 1000 or _RELEASE.parent.stat().st_mode & 0o022:
        raise ReleaseError("user releases directory ownership differs")
    copy_prebuilt_release(_SEED / "user-release", _RELEASE, uid=1000)
    # No system/PAM installer and no SSH config Include changes are invoked.
    result = subprocess.run(
        (
            "/usr/bin/setpriv",
            "--reuid=1000",
            "--regid=1000",
            "--init-groups",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/home/ntw/.local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8",
            "LC_ALL=C.UTF-8",
            "HOME=/home/ntw",
            "USER=ntw",
            "LOGNAME=ntw",
            "/usr/bin/python3",
            "-B",
            "-I",
            "/usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-release.py",
            "activate-user",
        ),
        check=False,
        timeout=120,
        stdin=subprocess.DEVNULL,
        env={
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": "/nonexistent",
        },
    )
    if result.returncode != 0:
        raise ReleaseError("official prebuilt user activation failed")


def stream_user_logs(directory: Path, offsets: dict[str, int]) -> list[str]:
    """Read bounded actual caller output without interpreting user-controlled text."""
    if not directory.exists():
        return []
    _safe(directory)
    entries = sorted(directory.iterdir())
    if len(entries) > 32:
        raise ReleaseError("too many actual desktop entry attempts")
    output: list[str] = []
    for attempt in entries:
        _safe(attempt)
        if not attempt.is_dir() or attempt.stat().st_uid != 1000:
            raise ReleaseError("desktop entry log directory metadata differs")
        for name in ("stdout", "stderr", "result.json"):
            path = attempt / name
            if not path.exists():
                continue
            _safe(path)
            descriptor = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            )
            try:
                metadata = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != 1000
                    or metadata.st_mode & 0o077
                    or metadata.st_size > 65536
                ):
                    raise ReleaseError(
                        "desktop entry log is not bounded private user data"
                    )
                key = attempt.name + "/" + name
                previous = offsets.get(key, 0)
                if previous > metadata.st_size:
                    raise ReleaseError("actual caller log was truncated")
                os.lseek(descriptor, previous, os.SEEK_SET)
                chunk = os.read(descriptor, min(4096, metadata.st_size - previous))
                offsets[key] = previous + len(chunk)
                if chunk:
                    output.append(
                        json.dumps(
                            {
                                "accepted": False,
                                "actual_user_log": key,
                                "offset": previous,
                                "base64": base64.b64encode(chunk).decode("ascii"),
                            },
                            sort_keys=True,
                        )
                    )
            finally:
                os.close(descriptor)
    return output


def hold_guest(role: str, nonce: str, network: str) -> None:
    _require_guest(role, nonce, network)
    deadline = time.monotonic() + 600
    offsets: dict[str, int] = {}
    next_status = 0.0
    while time.monotonic() < deadline:
        if role == "laptop":
            for record in stream_user_logs(
                _HOME / ".local/state/omarchy-privilege-lab-pair/desktop-entry", offsets
            ):
                print(record, flush=True)
        now = time.monotonic()
        if now >= next_status:
            result = subprocess.run(
                ("/usr/libexec/omarchy-privilege/policy-image-preparer", "status"),
                check=False,
                capture_output=True,
                timeout=10,
                env={},
            )
            print(
                json.dumps(
                    {
                        "accepted": False,
                        "observation": "actual-native-status",
                        "role": role,
                        "exit": result.returncode,
                        "stdout_base64": base64.b64encode(result.stdout[:4096]).decode(
                            "ascii"
                        ),
                        "stderr_base64": base64.b64encode(result.stderr[:4096]).decode(
                            "ascii"
                        ),
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            if result.returncode != 0:
                raise ReleaseError(
                    "actual native status failed during interactive hold"
                )
            next_status = now + 30
        time.sleep(1)


def main() -> int:
    try:
        match sys.argv[1:]:
            case ["hold-guest", role, nonce, network] if role in {"main", "laptop"}:
                hold_guest(role, nonce, network)
            case ["activate-user"]:
                activate_user()
            case ["install-guest", role, nonce, network] if role in {"main", "laptop"}:
                install_guest(role, nonce, network)
            case _:
                return 64
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("pair release: " + str(error), file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
