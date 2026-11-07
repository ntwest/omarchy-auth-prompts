"""Collect a closed, offline package plan for the disposable graphical guest."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

_MAXIMUM_MANIFEST_BYTES = 64 * 1024
_MAXIMUM_PACKAGES = 32
_MAXIMUM_CLOSURE_PACKAGES = 256
_MAXIMUM_SYNC_DATABASE_BYTES = 32 * 1024 * 1024
_MAXIMUM_REPOSITORY_OUTPUT_BYTES = 32 * 1024 * 1024
_MAXIMUM_GUEST_DATABASE_BYTES = 240 * 1024
_MAXIMUM_GUEST_DESCRIPTOR_BYTES = 16 * 1024
_MAXIMUM_GUEST_DATABASE_ENTRIES = 1024
_MAXIMUM_ALPM_DATABASE_VERSION_BYTES = 32
_MAXIMUM_SNAPSHOT_BYTES = 2 * 1024 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_PACKAGE_NAME = re.compile(r"[A-Za-z0-9@._+:-]+\Z")
_ARCHIVE_NAME = re.compile(r"[A-Za-z0-9@._+:-]+\.pkg\.tar\.(?:xz|zst)\Z")
_DEPENDENCY = re.compile(r"([A-Za-z0-9@._+:-]+)(?:(>=|<=|=|>|<)([^<>=]+))?\Z")
_ALPM_DATABASE_VERSION = re.compile(rb"(?:0|[1-9][0-9]*)\n\Z")
_REPOSITORY = re.compile(r"[a-z0-9-]+\Z")
_RUNTIME = {
    "compositor": "hyprland",
    "shell_command": ["quickshell", "-n", "-p", "/usr/share/omarchy/shell"],
    "session_command": [
        "uwsm",
        "start",
        "-g",
        "-1",
        "-e",
        "-D",
        "Hyprland",
        "hyprland.desktop",
    ],
}
_RUNTIME_SLICE_PATHS = {
    "omarchy": ("/usr/bin/omarchy-*", "/usr/share/omarchy"),
    "omarchy-settings": (
        "/etc/fonts/conf.d/50-omarchy.conf",
        "/etc/profile.d/omarchy.sh",
        "/etc/skel",
        "/usr/local/share/wayland-sessions/omarchy.desktop",
        "/usr/share/fontconfig/conf.avail/50-omarchy.conf",
        "/usr/share/fonts/omarchy",
        "/usr/share/omarchy/config/omarchy/shell.json",
    ),
    "omarchy-themes-intros": ("/usr/share/omarchy/themes",),
}
_NATIVE_RUNTIME_PAYLOADS = {
    "hyprland": ("usr/bin/Hyprland", "usr/share/wayland-sessions/hyprland.desktop"),
    "uwsm": ("usr/bin/uwsm", "usr/share/uwsm/plugins/hyprland.sh"),
}
_RUNTIME_SLICE_IGNORED_DEPENDENCIES = {
    "omarchy": (
        "limine",
        "limine-mkinitcpio-hook",
        "limine-snapper-sync",
        "sddm",
        "snapper",
    ),
    "omarchy-settings": ("plymouth",),
    "omarchy-themes-intros": (),
}
_EXPLICIT_ROOT_PROVIDERS = {"opengl-driver": "mesa"}


class DesktopPackageError(ValueError):
    """A candidate graphical-guest package plan is unsafe or incomplete."""


def _actual_identity() -> tuple[int, int]:
    return os.getuid(), os.geteuid()


def _safe_directory(
    root_path: Path,
    parts: tuple[str, ...],
    *,
    label: str,
    required_file_uid: int,
) -> int:
    if not root_path.is_absolute():
        raise DesktopPackageError(f"{label} root is not absolute")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(root_path, flags)
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    try:
        root_metadata = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(root_metadata.st_mode)
            or root_metadata.st_uid != required_file_uid
        ):
            raise DesktopPackageError(f"{label} is unsafe")
        for part in parts:
            if not part or "/" in part or part in {".", ".."}:
                raise DesktopPackageError(f"{label} path is invalid")
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != required_file_uid:
            raise DesktopPackageError(f"{label} is unsafe")
    except OSError as error:
        os.close(descriptor)
        raise DesktopPackageError(f"{label} is unavailable") from error
    except DesktopPackageError:
        os.close(descriptor)
        raise
    return descriptor


def _safe_child_directory(
    parent: int, name: str, *, label: str, required_file_uid: int
) -> int:
    if not _PACKAGE_NAME.fullmatch(name):
        raise DesktopPackageError(f"{label} has an unsafe entry")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor: int | None = None
    try:
        descriptor = os.open(name, flags, dir_fd=parent)
        metadata = os.fstat(descriptor)
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise DesktopPackageError(f"{label} is unavailable") from error
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != required_file_uid:
        os.close(descriptor)
        raise DesktopPackageError(f"{label} is unsafe")
    return descriptor


def _read_regular_at(
    directory: int,
    name: str,
    *,
    label: str,
    maximum: int,
    required_file_uid: int,
) -> bytes:
    if not name or "/" in name or name in {".", ".."}:
        raise DesktopPackageError(f"{label} name is invalid")
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory
        )
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != required_file_uid
            or before.st_size > maximum
        ):
            raise DesktopPackageError(f"{label} is unsafe")
        contents = bytearray()
        while len(contents) <= maximum:
            block = os.read(descriptor, min(8192, maximum + 1 - len(contents)))
            if not block:
                break
            contents.extend(block)
        after = os.fstat(descriptor)
        if len(contents) > maximum or (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_uid,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_uid,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise DesktopPackageError(f"{label} changed during capture")
        return bytes(contents)
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    finally:
        os.close(descriptor)


def _read_guest_text(
    root_path: Path,
    parts: tuple[str, ...],
    *,
    label: str,
    required_file_uid: int,
) -> str:
    parent = _safe_directory(
        root_path,
        parts[:-1],
        label=label,
        required_file_uid=required_file_uid,
    )
    try:
        contents = _read_regular_at(
            parent,
            parts[-1],
            label=label,
            maximum=4096,
            required_file_uid=required_file_uid,
        )
    finally:
        os.close(parent)
    try:
        return contents.decode("utf-8").strip()
    except UnicodeDecodeError as error:
        raise DesktopPackageError(f"{label} is not UTF-8") from error


def _directory_names(directory: int, *, label: str) -> tuple[str, ...]:
    try:
        before = os.fstat(directory)
        names = tuple(os.listdir(directory))
        after = os.fstat(directory)
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    if (
        before.st_dev,
        before.st_ino,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise DesktopPackageError(f"{label} changed during capture")
    return names


def _require_prepared_guest(
    root_path: Path,
    *,
    identity: Callable[[], tuple[int, int]],
    required_file_uid: int,
) -> None:
    if identity() != (0, 0):
        raise DesktopPackageError("refusing guest database export without actual root")
    if (
        _read_guest_text(
            root_path,
            ("etc", "omarchy-privilege-lab-guest"),
            label="guest marker",
            required_file_uid=required_file_uid,
        )
        != "omarchy-privilege-lab-v1"
    ):
        raise DesktopPackageError("refusing outside isolated prepared guest")
    if (
        _read_guest_text(
            root_path,
            ("sys", "devices", "virtual", "dmi", "id", "product_name"),
            label="guest DMI product",
            required_file_uid=required_file_uid,
        )
        != "PrivilegeLab"
        or _read_guest_text(
            root_path,
            ("sys", "devices", "virtual", "dmi", "id", "product_serial"),
            label="guest DMI serial",
            required_file_uid=required_file_uid,
        )
        != "omarchy-privilege-lab-v1"
    ):
        raise DesktopPackageError("refusing outside isolated prepared guest")
    prepared = _safe_directory(
        root_path,
        ("var", "lib"),
        label="guest prepared marker",
        required_file_uid=required_file_uid,
    )
    try:
        _read_regular_at(
            prepared,
            "omarchy-privilege-lab-prepared",
            label="guest prepared marker",
            maximum=1,
            required_file_uid=required_file_uid,
        )
    finally:
        os.close(prepared)
    network = _safe_directory(
        root_path,
        ("sys", "class", "net"),
        label="guest network devices",
        required_file_uid=required_file_uid,
    )
    try:
        if set(_directory_names(network, label="guest network devices")) != {"lo"}:
            raise DesktopPackageError("refusing guest with a network interface")
    finally:
        os.close(network)
    usb = _safe_directory(
        root_path,
        ("sys", "bus", "usb", "devices"),
        label="guest USB devices",
        required_file_uid=required_file_uid,
    )
    try:
        if any(
            name.startswith("usb")
            for name in _directory_names(usb, label="guest USB devices")
        ):
            raise DesktopPackageError("refusing guest with a USB controller")
    finally:
        os.close(usb)


def _guest_descriptors(root_path: Path, *, required_file_uid: int) -> dict[str, str]:
    local_database = _safe_directory(
        root_path,
        ("var", "lib", "pacman", "local"),
        label="guest package database",
        required_file_uid=required_file_uid,
    )
    try:
        before = os.fstat(local_database)
        names = _directory_names(local_database, label="guest package database")
        if len(names) > _MAXIMUM_GUEST_DATABASE_ENTRIES:
            raise DesktopPackageError("guest package database has too many entries")
        descriptors: dict[str, str] = {}
        captured_bytes = 0
        for name in sorted(names):
            if name == "ALPM_DB_VERSION":
                version = _read_regular_at(
                    local_database,
                    name,
                    label="guest package database metadata",
                    maximum=_MAXIMUM_ALPM_DATABASE_VERSION_BYTES,
                    required_file_uid=required_file_uid,
                )
                if _ALPM_DATABASE_VERSION.fullmatch(version) is None:
                    raise DesktopPackageError(
                        "guest package database metadata is invalid"
                    )
                continue
            entry = _safe_child_directory(
                local_database,
                name,
                label="guest package entry",
                required_file_uid=required_file_uid,
            )
            try:
                contents = _read_regular_at(
                    entry,
                    "desc",
                    label="guest package descriptor",
                    maximum=_MAXIMUM_GUEST_DESCRIPTOR_BYTES,
                    required_file_uid=required_file_uid,
                )
            finally:
                os.close(entry)
            captured_bytes += len(contents)
            if captured_bytes > _MAXIMUM_GUEST_DATABASE_BYTES:
                raise DesktopPackageError("guest package database is too large")
            try:
                descriptors[name] = contents.decode("utf-8")
            except UnicodeDecodeError as error:
                raise DesktopPackageError(
                    "guest package descriptor is not UTF-8"
                ) from error
        after = os.fstat(local_database)
        if (
            before.st_dev,
            before.st_ino,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise DesktopPackageError("guest package database changed during capture")
        return descriptors
    finally:
        os.close(local_database)


@dataclass(frozen=True)
class PackageMetadata:
    """The small subset of a package descriptor needed to close the plan."""

    name: str
    version: str
    dependencies: tuple[str, ...]
    provides: tuple[str, ...]


@dataclass(frozen=True)
class _RepositoryPackage:
    archive: str
    metadata: PackageMetadata
    repository: str
    sha256: str
    size: int
    sync_signature: str | None


@dataclass(frozen=True)
class _PinnedPackage:
    archive: str
    install_kind: str
    name: str
    sha256: str
    signature_sha256: str
    version: str


@dataclass
class _SnapshotBudget:
    """Keep all resolver inputs within one bounded immutable capture."""

    captured_bytes: int = 0

    def reserve(self, size: int) -> None:
        if size < 0 or self.captured_bytes > _MAXIMUM_SNAPSHOT_BYTES - size:
            raise DesktopPackageError("package source snapshots are too large")
        self.captured_bytes += size


@dataclass
class _SourceSnapshot:
    """An unlinked copy of one source opened without following a symlink."""

    descriptor: int
    size: int

    @property
    def path(self) -> Path:
        return Path(f"/proc/self/fd/{self.descriptor}")

    def digest(self) -> str:
        digest = hashlib.sha256()
        try:
            os.lseek(self.descriptor, 0, os.SEEK_SET)
            while block := os.read(self.descriptor, 1024 * 1024):
                digest.update(block)
            os.lseek(self.descriptor, 0, os.SEEK_SET)
        except OSError as error:
            raise DesktopPackageError("package source snapshot is unavailable") from error
        return digest.hexdigest()

    def read_bytes(self) -> bytes:
        contents = bytearray()
        try:
            os.lseek(self.descriptor, 0, os.SEEK_SET)
            while block := os.read(self.descriptor, 1024 * 1024):
                contents.extend(block)
            os.lseek(self.descriptor, 0, os.SEEK_SET)
        except OSError as error:
            raise DesktopPackageError("package source snapshot is unavailable") from error
        return bytes(contents)

    def close(self) -> None:
        os.close(self.descriptor)


def _same_inode(left: os.stat_result, right: os.stat_result) -> bool:
    return left.st_dev == right.st_dev and left.st_ino == right.st_ino


def _same_contents(left: os.stat_result, right: os.stat_result) -> bool:
    return _same_inode(left, right) and (
        left.st_size,
        left.st_mtime_ns,
        left.st_ctime_ns,
    ) == (
        right.st_size,
        right.st_mtime_ns,
        right.st_ctime_ns,
    )


def _write_all(descriptor: int, contents: bytes) -> None:
    offset = 0
    while offset < len(contents):
        written = os.write(descriptor, contents[offset:])
        if written == 0:
            raise DesktopPackageError("package source snapshot cannot be written")
        offset += written


def _snapshot_at(
    directory: int,
    name: str,
    *,
    label: str,
    budget: _SnapshotBudget,
    maximum: int | None = None,
) -> _SourceSnapshot:
    """Capture one unchanged child once, then expose only its immutable descriptor."""
    source: int | None = None
    snapshot: int | None = None
    temporary_name: str | None = None
    try:
        source = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory
        )
        before = os.fstat(source)
        if not stat.S_ISREG(before.st_mode):
            raise DesktopPackageError(f"{label} must be a regular file")
        if maximum is not None and before.st_size > maximum:
            raise DesktopPackageError(f"{label} is too large")
        try:
            opened = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except OSError as error:
            raise DesktopPackageError(f"{label} changed during capture") from error
        if not _same_inode(before, opened):
            raise DesktopPackageError(f"{label} changed during capture")
        budget.reserve(before.st_size)
        snapshot, temporary_name = tempfile.mkstemp(prefix="omarchy-privilege-snapshot-")
        Path(temporary_name).unlink()
        temporary_name = None
        copied = 0
        while block := os.read(source, 1024 * 1024):
            copied += len(block)
            if copied > before.st_size:
                raise DesktopPackageError(f"{label} changed during capture")
            _write_all(snapshot, block)
        after = os.fstat(source)
        try:
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except OSError as error:
            raise DesktopPackageError(f"{label} changed during capture") from error
        if (
            copied != before.st_size
            or not _same_contents(before, after)
            or not _same_inode(before, current)
        ):
            raise DesktopPackageError(f"{label} changed during capture")
        os.lseek(snapshot, 0, os.SEEK_SET)
        result = _SourceSnapshot(snapshot, copied)
        snapshot = None
        return result
    except DesktopPackageError:
        raise
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    finally:
        if source is not None:
            os.close(source)
        if snapshot is not None:
            os.close(snapshot)
        if temporary_name is not None:
            Path(temporary_name).unlink(missing_ok=True)


def _optional_snapshot_at(
    directory: int,
    name: str,
    *,
    label: str,
    budget: _SnapshotBudget,
    maximum: int | None = None,
) -> _SourceSnapshot | None:
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    return _snapshot_at(
        directory, name, label=label, budget=budget, maximum=maximum
    )


def _directory_descriptor(path: Path, *, label: str) -> int:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise DesktopPackageError(f"{label} is unavailable")
    except DesktopPackageError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    return descriptor


def _cache_directory_descriptor(cache_directory: Path) -> int:
    return _directory_descriptor(cache_directory, label="package cache directory")


def _snapshot_file(
    path: Path,
    *,
    label: str,
    budget: _SnapshotBudget,
    maximum: int | None = None,
) -> _SourceSnapshot:
    if not path.name:
        raise DesktopPackageError(f"{label} is unavailable")
    directory = _directory_descriptor(path.parent, label=f"{label} directory")
    try:
        return _snapshot_at(
            directory, path.name, label=label, budget=budget, maximum=maximum
        )
    finally:
        os.close(directory)


def _regular_file(path: Path, *, label: str, maximum: int | None = None) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as error:
        raise DesktopPackageError(f"{label} is unavailable") from error
    if not stat.S_ISREG(mode) or path.is_symlink():
        raise DesktopPackageError(f"{label} must be a regular file")
    if maximum is not None and path.stat().st_size > maximum:
        raise DesktopPackageError(f"{label} is too large")


def _is_mapping(value: object) -> TypeGuard[dict[str, object]]:
    # json.loads always materializes object member names as strings.
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _mapping(value: object, *, label: str) -> dict[str, object]:
    if not _is_mapping(value):
        raise DesktopPackageError(f"{label} must be an object")
    return dict(value)


def _list(value: object, *, label: str) -> list[object]:
    if not _is_list(value):
        raise DesktopPackageError(f"{label} must be a list")
    return list(value)


def _read_json(path: Path) -> tuple[dict[str, object], bytes]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise DesktopPackageError("package manifest is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size > _MAXIMUM_MANIFEST_BYTES
        ):
            raise DesktopPackageError("package manifest is invalid")
        contents = bytearray()
        while len(contents) <= _MAXIMUM_MANIFEST_BYTES:
            block = os.read(
                descriptor, min(8192, _MAXIMUM_MANIFEST_BYTES + 1 - len(contents))
            )
            if not block:
                break
            contents.extend(block)
        if len(contents) > _MAXIMUM_MANIFEST_BYTES:
            raise DesktopPackageError("package manifest is too large")
    except OSError as error:
        raise DesktopPackageError("package manifest is unavailable") from error
    finally:
        os.close(descriptor)
    manifest_bytes = bytes(contents)
    try:
        value = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DesktopPackageError("package manifest is invalid") from error
    return _mapping(value, label="package manifest"), manifest_bytes


def _pinned_packages(manifest: dict[str, object]) -> tuple[_PinnedPackage, ...]:
    if (
        set(manifest) != {"format", "packages", "runtime"}
        or manifest.get("format") != 1
    ):
        raise DesktopPackageError("package manifest format is invalid")
    if manifest.get("runtime") != _RUNTIME:
        raise DesktopPackageError(
            "package manifest does not name the production graphical session"
        )
    raw_packages = _list(
        manifest.get("packages"), label="package manifest package list"
    )
    if not 0 < len(raw_packages) <= _MAXIMUM_PACKAGES:
        raise DesktopPackageError("package manifest package list is invalid")
    result: list[_PinnedPackage] = []
    names: set[str] = set()
    archives: set[str] = set()
    for raw_package in raw_packages:
        package_mapping = _mapping(raw_package, label="package manifest entry")
        if set(package_mapping) != {
            "archive",
            "install_kind",
            "name",
            "sha256",
            "signature_sha256",
            "version",
        }:
            raise DesktopPackageError("package manifest entry is invalid")
        archive = package_mapping.get("archive")
        install_kind = package_mapping.get("install_kind")
        name = package_mapping.get("name")
        sha256 = package_mapping.get("sha256")
        signature_sha256 = package_mapping.get("signature_sha256")
        version = package_mapping.get("version")
        if (
            not isinstance(archive, str)
            or not isinstance(install_kind, str)
            or install_kind not in {"package", "Omarchy-runtime-slice"}
            or not isinstance(name, str)
            or not isinstance(sha256, str)
            or not isinstance(signature_sha256, str)
            or not isinstance(version, str)
            or not _ARCHIVE_NAME.fullmatch(archive)
            or not _PACKAGE_NAME.fullmatch(name)
            or not _DIGEST.fullmatch(sha256)
            or not _DIGEST.fullmatch(signature_sha256)
            or not version
            or "/" in archive
            or "/" in name
            or "\n" in version
        ):
            raise DesktopPackageError("package manifest entry has unsafe values")
        if name in names or archive in archives:
            raise DesktopPackageError("package manifest repeats a package")
        if (
            install_kind == "Omarchy-runtime-slice"
            and name not in _RUNTIME_SLICE_PATHS
        ):
            raise DesktopPackageError("package manifest runtime slice is invalid")
        names.add(name)
        archives.add(archive)
        result.append(
            _PinnedPackage(
                archive, install_kind, name, sha256, signature_sha256, version
            )
        )
    return tuple(result)


def _archive_reference(package: _PinnedPackage) -> dict[str, object]:
    return {
        "archive": package.archive,
        "name": package.name,
        "sha256": package.sha256,
        "signature": f"{package.archive}.sig",
        "signature_sha256": package.signature_sha256,
        "version": package.version,
    }


def _runtime_slice_dependencies(
    package: _PinnedPackage, metadata: PackageMetadata
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    ignored_names = _RUNTIME_SLICE_IGNORED_DEPENDENCIES[package.name]
    ignored: list[str] = []
    required: list[str] = []
    for dependency in metadata.dependencies:
        match = _DEPENDENCY.fullmatch(dependency)
        if match is not None and match.group(1) in ignored_names:
            ignored.append(dependency)
        else:
            required.append(dependency)
    return tuple(ignored), tuple(required)


def _runtime_slice_record(
    package: _PinnedPackage, ignored_dependencies: tuple[str, ...]
) -> dict[str, object]:
    return {
        "archive": package.archive,
        "ignored_dependencies": list(ignored_dependencies),
        "name": package.name,
        "paths": list(_RUNTIME_SLICE_PATHS[package.name]),
        "sha256": package.sha256,
        "signature_sha256": package.signature_sha256,
        "version": package.version,
    }


def _cache_snapshots(
    directory: int, archive_name: str, *, budget: _SnapshotBudget
) -> tuple[_SourceSnapshot, _SourceSnapshot] | None:
    archive = _optional_snapshot_at(
        directory,
        archive_name,
        label=f"package archive {archive_name}",
        budget=budget,
    )
    try:
        signature = _optional_snapshot_at(
            directory,
            f"{archive_name}.sig",
            label=f"package signature {archive_name}.sig",
            budget=budget,
        )
    except DesktopPackageError:
        if archive is not None:
            archive.close()
        raise
    if archive is None or signature is None:
        if archive is not None:
            archive.close()
        if signature is not None:
            signature.close()
        return None
    return archive, signature


def _descriptor_fields(contents: str, *, label: str) -> dict[str, tuple[str, ...]]:
    lines = contents.splitlines()
    result: dict[str, tuple[str, ...]] = {}
    index = 0
    while index < len(lines):
        marker = lines[index]
        if not (marker.startswith("%") and marker.endswith("%") and len(marker) > 2):
            index += 1
            continue
        field = marker[1:-1]
        index += 1
        values: list[str] = []
        while index < len(lines) and lines[index]:
            values.append(lines[index])
            index += 1
        if field in result:
            raise DesktopPackageError(f"{label} repeats {field}")
        result[field] = tuple(values)
    return result


def _package_fields(contents: str) -> dict[str, tuple[str, ...]]:
    values: dict[str, list[str]] = {}
    for line in contents.splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition(" = ")
        if not separator or not key or not value:
            raise DesktopPackageError("package metadata is invalid")
        values.setdefault(key, []).append(value)
    return {key: tuple(value) for key, value in values.items()}


def _bounded_archive_output(
    arguments: tuple[str, ...], *, pass_fds: tuple[int, ...], maximum: int, label: str
) -> bytes:
    process = subprocess.Popen(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=pass_fds,
    )
    output = bytearray()
    errors = bytearray()
    deadline = time.monotonic() + 30
    selector = selectors.DefaultSelector()
    try:
        if process.stdout is None or process.stderr is None:
            raise DesktopPackageError(f"{label} cannot be read")
        selector.register(process.stdout, selectors.EVENT_READ, output)
        selector.register(process.stderr, selectors.EVENT_READ, errors)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DesktopPackageError(f"{label} timed out")
            for key, _ in selector.select(remaining):
                block = os.read(key.fd, 8192)
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                target = output if key.fileobj is process.stdout else errors
                target.extend(block)
                if len(target) > maximum:
                    raise DesktopPackageError(f"{label} is too large")
        if process.wait(timeout=1) != 0:
            raise DesktopPackageError(f"{label} cannot be read")
    except (OSError, subprocess.SubprocessError) as error:
        raise DesktopPackageError(f"{label} cannot be read") from error
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    return bytes(output)


def _metadata_from_archive(
    path: Path, *, pass_fds: tuple[int, ...] = ()
) -> PackageMetadata:
    try:
        contents = _bounded_archive_output(
            ("/usr/bin/bsdtar", "-xOf", str(path), ".PKGINFO"),
            pass_fds=pass_fds,
            maximum=_MAXIMUM_MANIFEST_BYTES,
            label="package metadata",
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise DesktopPackageError("package metadata cannot be read") from error
    try:
        fields = _package_fields(contents.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise DesktopPackageError("package metadata is not UTF-8") from error
    name = fields.get("pkgname")
    version = fields.get("pkgver")
    if name is None or version is None or len(name) != 1 or len(version) != 1:
        raise DesktopPackageError("package metadata lacks its identity")
    return PackageMetadata(
        name=name[0],
        version=version[0],
        dependencies=fields.get("depend", ()),
        provides=fields.get("provides", ()),
    )


def _guest_packages(
    local_database: Path, *, budget: _SnapshotBudget
) -> tuple[PackageMetadata, ...]:
    database = _directory_descriptor(
        local_database, label="guest package database"
    )
    try:
        before = os.fstat(database)
        entries = sorted(
            entry.name for entry in Path(f"/proc/self/fd/{database}").iterdir()
        )
    except OSError as error:
        os.close(database)
        raise DesktopPackageError("guest package database is unavailable") from error
    result: list[PackageMetadata] = []
    try:
        if len(entries) > _MAXIMUM_GUEST_DATABASE_ENTRIES:
            raise DesktopPackageError("guest package database has too many entries")
        for entry in entries:
            if not _PACKAGE_NAME.fullmatch(entry):
                raise DesktopPackageError(
                    "guest package database contains an unsafe entry"
                )
            try:
                package = os.open(
                    entry,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=database,
                )
                if not stat.S_ISDIR(os.fstat(package).st_mode):
                    raise DesktopPackageError(
                        "guest package database contains an unsafe entry"
                    )
            except DesktopPackageError:
                raise
            except OSError as error:
                raise DesktopPackageError(
                    "guest package database contains an unsafe entry"
                ) from error
            try:
                descriptor = _snapshot_at(
                    package,
                    "desc",
                    label="guest package descriptor",
                    budget=budget,
                    maximum=_MAXIMUM_MANIFEST_BYTES,
                )
            finally:
                os.close(package)
            try:
                fields = _descriptor_fields(
                    descriptor.read_bytes().decode("utf-8"),
                    label="guest package descriptor",
                )
            except UnicodeDecodeError as error:
                raise DesktopPackageError("guest package descriptor is invalid") from error
            finally:
                descriptor.close()
            name = fields.get("NAME")
            version = fields.get("VERSION")
            if name is None or version is None or len(name) != 1 or len(version) != 1:
                raise DesktopPackageError("guest package descriptor lacks its identity")
            result.append(
                PackageMetadata(
                    name=name[0],
                    version=version[0],
                    dependencies=fields.get("DEPENDS", ()),
                    provides=fields.get("PROVIDES", ()),
                )
            )
        after = os.fstat(database)
        if not _same_contents(before, after):
            raise DesktopPackageError("guest package database changed during capture")
        return tuple(result)
    finally:
        os.close(database)


def _version_matches(actual: str, comparison: str, required: str) -> bool:
    try:
        output = subprocess.run(
            ("/usr/bin/vercmp", actual, required),
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        result = int(output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise DesktopPackageError("package version comparison failed") from error
    return {
        "=": result == 0,
        ">": result > 0,
        ">=": result >= 0,
        "<": result < 0,
        "<=": result <= 0,
    }[comparison]


def _provides_dependency(package: PackageMetadata, dependency: str) -> bool:
    match = _DEPENDENCY.fullmatch(dependency)
    if match is None:
        return False
    name, comparison, required = match.groups()
    candidates = (f"{package.name}={package.version}", *package.provides)
    for candidate in candidates:
        candidate_match = _DEPENDENCY.fullmatch(candidate)
        if candidate_match is None:
            continue
        candidate_name, candidate_comparison, candidate_version = (
            candidate_match.groups()
        )
        if candidate_name != name:
            continue
        if comparison is None:
            return True
        if candidate_comparison != "=" or candidate_version is None or required is None:
            continue
        if _version_matches(candidate_version, comparison, required):
            return True
    return False


def _verify_explicit_provider(package: _PinnedPackage, metadata: PackageMetadata) -> None:
    required = tuple(
        dependency
        for dependency, provider in _EXPLICIT_ROOT_PROVIDERS.items()
        if provider == package.name
    )
    if required and not all(
        _provides_dependency(metadata, dependency) for dependency in required
    ):
        raise DesktopPackageError("explicit root provider does not provide its capability")


def _repository_packages(
    repository: str, database: _SourceSnapshot
) -> tuple[_RepositoryPackage, ...]:
    if not _REPOSITORY.fullmatch(repository):
        raise DesktopPackageError("repository name is invalid")
    try:
        listing = _bounded_archive_output(
            ("/usr/bin/bsdtar", "-tf", str(database.path)),
            pass_fds=(database.descriptor,),
            maximum=_MAXIMUM_REPOSITORY_OUTPUT_BYTES,
            label=f"repository database {repository}",
        ).decode("utf-8")
        payload = _bounded_archive_output(
            ("/usr/bin/bsdtar", "-xOf", str(database.path)),
            pass_fds=(database.descriptor,),
            maximum=_MAXIMUM_REPOSITORY_OUTPUT_BYTES,
            label=f"repository database {repository}",
        )
    except UnicodeDecodeError as error:
        raise DesktopPackageError(
            f"repository database {repository} is unreadable"
        ) from error
    members = tuple(line for line in listing.splitlines() if line)
    descriptors = tuple(member for member in members if member.endswith("/desc"))
    if (
        not descriptors
        or len(descriptors) > _MAXIMUM_CLOSURE_PACKAGES * 128
        or any(
            not member.endswith("/") and not member.endswith("/desc")
            for member in members
        )
    ):
        raise DesktopPackageError(
            f"repository database {repository} has unsafe members"
        )
    raw_descriptors = payload.split(b"\n\n%FILENAME%\n")
    if not raw_descriptors[0].startswith(b"%FILENAME%\n"):
        raise DesktopPackageError(
            f"repository database {repository} has invalid descriptors"
        )
    raw_descriptors = (
        raw_descriptors[0],
        *(b"%FILENAME%\n" + item for item in raw_descriptors[1:]),
    )
    if len(raw_descriptors) != len(descriptors):
        raise DesktopPackageError(
            f"repository database {repository} descriptor count differs"
        )
    result: list[_RepositoryPackage] = []
    for raw in raw_descriptors:
        try:
            fields = _descriptor_fields(
                raw.decode("utf-8"),
                label=f"repository database {repository} descriptor",
            )
        except UnicodeDecodeError as error:
            raise DesktopPackageError(
                f"repository database {repository} descriptor is not UTF-8"
            ) from error
        filename = fields.get("FILENAME")
        name = fields.get("NAME")
        version = fields.get("VERSION")
        sha256 = fields.get("SHA256SUM")
        size = fields.get("CSIZE")
        signature = "".join(fields.get("PGPSIG", ()))
        if (
            filename is None
            or name is None
            or version is None
            or sha256 is None
            or size is None
            or any(len(value) != 1 for value in (filename, name, version, sha256, size))
            or not _ARCHIVE_NAME.fullmatch(filename[0])
            or not _PACKAGE_NAME.fullmatch(name[0])
            or not _DIGEST.fullmatch(sha256[0])
            or not size[0].isdigit()
        ):
            raise DesktopPackageError(
                f"repository database {repository} descriptor is invalid"
            )
        result.append(
            _RepositoryPackage(
                archive=filename[0],
                metadata=PackageMetadata(
                    name=name[0],
                    version=version[0],
                    dependencies=fields.get("DEPENDS", ()),
                    provides=fields.get("PROVIDES", ()),
                ),
                repository=repository,
                sha256=sha256[0],
                size=int(size[0]),
                sync_signature=signature or None,
            )
        )
    return tuple(result)


def _verify_signature(
    keyring_directory: Path,
    signature: Path,
    archive: Path,
    *,
    pass_fds: tuple[int, ...] = (),
) -> None:
    if keyring_directory.is_symlink() or not keyring_directory.is_dir():
        raise DesktopPackageError("pacman keyring directory is unavailable")
    keyrings = tuple(
        keyring_directory / name for name in ("archlinux.gpg", "omarchy.gpg")
    )
    for keyring in keyrings:
        _regular_file(keyring, label=f"pacman keyring {keyring.name}")
    try:
        with tempfile.TemporaryDirectory(prefix="omarchy-privilege-gpg-") as home:
            subprocess.run(
                (
                    "/usr/bin/gpg",
                    "--batch",
                    "--homedir",
                    home,
                    "--import",
                    *(str(keyring) for keyring in keyrings),
                ),
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
            )
            subprocess.run(
                (
                    "/usr/bin/gpgv",
                    "--homedir",
                    home,
                    "--keyring",
                    str(Path(home) / "pubring.kbx"),
                    str(signature),
                    str(archive),
                ),
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                pass_fds=pass_fds,
                timeout=30,
            )
    except (OSError, subprocess.SubprocessError) as error:
        raise DesktopPackageError("package signature verification failed") from error


def verify_signature(keyring_directory: Path, signature: Path, archive: Path) -> None:
    _verify_signature(keyring_directory, signature, archive)


def _metadata_from_snapshot(snapshot: _SourceSnapshot) -> PackageMetadata:
    return _metadata_from_archive(snapshot.path, pass_fds=(snapshot.descriptor,))


def _verify_native_runtime_payload(
    package: _PinnedPackage, snapshot: _SourceSnapshot
) -> None:
    required = _NATIVE_RUNTIME_PAYLOADS.get(package.name)
    if required is None:
        return
    try:
        listing = subprocess.run(
            ("/usr/bin/bsdtar", "-tvf", str(snapshot.path)),
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            pass_fds=(snapshot.descriptor,),
            timeout=30,
        ).stdout.decode("utf-8")
    except (OSError, UnicodeDecodeError, subprocess.SubprocessError) as error:
        raise DesktopPackageError("native runtime payload cannot be read") from error
    entries = {line.rsplit(maxsplit=1)[-1]: line for line in listing.splitlines()}
    if any(path not in entries for path in required):
        raise DesktopPackageError("native runtime payload is incomplete")
    if any(" root " not in entries[path] for path in required):
        raise DesktopPackageError("native runtime payload is not root owned")


def _verify_snapshot_signature(
    keyring_directory: Path,
    signature: _SourceSnapshot,
    archive: _SourceSnapshot,
) -> None:
    _verify_signature(
        keyring_directory,
        signature.path,
        archive.path,
        pass_fds=(signature.descriptor, archive.descriptor),
    )


def collect_plan(
    manifest_path: Path,
    *,
    cache_directory: Path,
    guest_local_database: Path,
    keyring_directory: Path,
    metadata_reader: Callable[[Path], PackageMetadata] | None = None,
    signature_verifier: Callable[[Path, Path, Path], None] | None = None,
) -> dict[str, object]:
    """Verify only pinned archives and report every dependency still absent in the guest."""
    manifest, manifest_bytes = _read_json(manifest_path)
    pinned = _pinned_packages(manifest)
    budget = _SnapshotBudget()
    planned: list[PackageMetadata] = []
    archives: list[dict[str, object]] = []
    missing_archives: list[dict[str, object]] = []
    cache = _cache_directory_descriptor(cache_directory)
    try:
        for package in pinned:
            snapshots = _cache_snapshots(cache, package.archive, budget=budget)
            if snapshots is None:
                missing_archives.append(_archive_reference(package))
                continue
            archive, signature = snapshots
            try:
                if (
                    archive.digest() != package.sha256
                    or signature.digest() != package.signature_sha256
                ):
                    raise DesktopPackageError(
                        "pinned package archive or signature digest changed"
                    )
                if signature_verifier is None:
                    _verify_snapshot_signature(keyring_directory, signature, archive)
                else:
                    signature_verifier(keyring_directory, signature.path, archive.path)
                metadata = (
                    _metadata_from_snapshot(archive)
                    if metadata_reader is None
                    else metadata_reader(archive.path)
                )
                if metadata.name != package.name or metadata.version != package.version:
                    raise DesktopPackageError(
                        "pinned package metadata does not match its manifest"
                    )
                _verify_explicit_provider(package, metadata)
                if metadata_reader is None:
                    _verify_native_runtime_payload(package, archive)
                planned.append(metadata)
                archives.append(
                    {
                        **_archive_reference(package),
                        "dependencies": list(metadata.dependencies),
                    }
                )
            finally:
                archive.close()
                signature.close()
    finally:
        os.close(cache)
    available = (*_guest_packages(guest_local_database, budget=budget), *planned)
    unresolved = sorted(
        {
            dependency
            for package in planned
            for dependency in package.dependencies
            if not any(
                _provides_dependency(candidate, dependency) for candidate in available
            )
        }
    )
    return {
        "archives": archives,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "missing_archives": missing_archives,
        "runtime": _RUNTIME,
        "state": "blocked" if unresolved or missing_archives else "ready",
        "unresolved_dependencies": unresolved,
    }


def _select_repository_package(
    dependency: str,
    packages: tuple[_RepositoryPackage, ...],
    repository_order: tuple[str, ...],
) -> _RepositoryPackage | None:
    dependency_match = _DEPENDENCY.fullmatch(dependency)
    if dependency_match is None:
        raise DesktopPackageError("closure dependency is invalid")
    dependency_name = dependency_match.group(1)
    explicit_provider = _EXPLICIT_ROOT_PROVIDERS.get(dependency_name)
    if explicit_provider is not None:
        selected = tuple(
            package
            for package in packages
            if package.metadata.name == explicit_provider
            and _provides_dependency(package.metadata, dependency)
        )
        if len(selected) == 1:
            return selected[0]
        if len(selected) != 0:
            raise DesktopPackageError(
                f"repository provider {explicit_provider} is ambiguous for {dependency}"
            )
    all_candidates: list[_RepositoryPackage] = []
    for repository in repository_order:
        candidates = tuple(
            package
            for package in packages
            if package.repository == repository
            and _provides_dependency(package.metadata, dependency)
        )
        exact = tuple(
            package
            for package in candidates
            if package.metadata.name == dependency_name
        )
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise DesktopPackageError(
                f"repository {repository} has duplicate package entries for {dependency}"
            )
        all_candidates.extend(candidates)
    for repository in repository_order:
        candidates = tuple(
            package for package in all_candidates if package.repository == repository
        )
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            raise DesktopPackageError(
                f"repository {repository} has ambiguous providers for {dependency}"
            )
    return None


def collect_closure(
    manifest_path: Path,
    *,
    cache_directory: Path,
    guest_local_database: Path,
    keyring_directory: Path,
    repository_databases: Mapping[str, Path],
    repository_urls: Mapping[str, str],
    maximum_download_bytes: int,
    metadata_reader: Callable[[Path], PackageMetadata] | None = None,
    signature_verifier: Callable[[Path, Path, Path], None] | None = None,
) -> dict[str, object]:
    """Resolve direct pins against one guest DB and explicit signed-repo snapshots."""
    if (
        maximum_download_bytes < 0
        or set(repository_databases) != set(repository_urls)
        or not repository_databases
    ):
        raise DesktopPackageError("closure repository inputs are invalid")
    repository_order = tuple(repository_databases)
    if any(
        not url.startswith("https://") or any(character.isspace() for character in url)
        for url in repository_urls.values()
    ):
        raise DesktopPackageError("repository URL is invalid")
    manifest, manifest_bytes = _read_json(manifest_path)
    pinned = _pinned_packages(manifest)
    budget = _SnapshotBudget()
    direct: list[PackageMetadata] = []
    direct_records: list[dict[str, object]] = []
    missing_direct: list[dict[str, object]] = []
    runtime_slices: list[dict[str, object]] = []
    normal_direct_dependencies: list[str] = []
    cache = _cache_directory_descriptor(cache_directory)
    try:
        for package in pinned:
            snapshots = _cache_snapshots(cache, package.archive, budget=budget)
            if snapshots is None:
                missing_direct.append(_archive_reference(package))
                continue
            archive, signature = snapshots
            try:
                if (
                    archive.digest() != package.sha256
                    or signature.digest() != package.signature_sha256
                ):
                    raise DesktopPackageError(
                        "pinned package archive or signature digest changed"
                    )
                if signature_verifier is None:
                    _verify_snapshot_signature(keyring_directory, signature, archive)
                else:
                    signature_verifier(keyring_directory, signature.path, archive.path)
                metadata = (
                    _metadata_from_snapshot(archive)
                    if metadata_reader is None
                    else metadata_reader(archive.path)
                )
                if metadata.name != package.name or metadata.version != package.version:
                    raise DesktopPackageError(
                        "pinned package metadata does not match its manifest"
                    )
                _verify_explicit_provider(package, metadata)
                if metadata_reader is None:
                    _verify_native_runtime_payload(package, archive)
                direct.append(metadata)
                if package.install_kind == "Omarchy-runtime-slice":
                    ignored, required = _runtime_slice_dependencies(package, metadata)
                    runtime_slices.append(_runtime_slice_record(package, ignored))
                    normal_direct_dependencies.extend(required)
                else:
                    normal_direct_dependencies.extend(metadata.dependencies)
                direct_records.append(
                    {
                        **_archive_reference(package),
                        "dependencies": list(metadata.dependencies),
                        "install_kind": package.install_kind,
                        "source": "cache",
                    }
                )
            finally:
                archive.close()
                signature.close()
        repositories_list: list[_RepositoryPackage] = []
        for repository, database in repository_databases.items():
            snapshot = _snapshot_file(
                database,
                label=f"repository database {repository}",
                budget=budget,
                maximum=_MAXIMUM_SYNC_DATABASE_BYTES,
            )
            try:
                repositories_list.extend(_repository_packages(repository, snapshot))
            finally:
                snapshot.close()
        repositories = tuple(repositories_list)
    finally:
        os.close(cache)
    guest = _guest_packages(guest_local_database, budget=budget)
    root_names = {package.name for package in pinned}
    final_packages = {package.name: package for package in guest}
    for package in direct:
        final_packages[package.name] = package
    selected: list[_RepositoryPackage] = []
    selected_by_name: dict[str, _RepositoryPackage] = {}
    unresolved: set[str] = set()
    pending = list(normal_direct_dependencies)
    visited: set[str] = set()
    while pending:
        dependency = pending.pop()
        if dependency in visited:
            continue
        visited.add(dependency)
        if any(
            _provides_dependency(package, dependency)
            for package in final_packages.values()
        ):
            continue
        package = _select_repository_package(dependency, repositories, repository_order)
        if package is None:
            unresolved.add(dependency)
            continue
        if package.metadata.name in root_names:
            raise DesktopPackageError("repository package conflicts with an immutable root pin")
        existing = selected_by_name.get(package.metadata.name)
        if existing is not None and existing != package:
            raise DesktopPackageError("repository package versions are incompatible")
        if existing is not None:
            continue
        if len(selected) >= _MAXIMUM_CLOSURE_PACKAGES:
            raise DesktopPackageError("package closure exceeds its package limit")
        selected.append(package)
        selected_by_name[package.metadata.name] = package
        final_packages[package.metadata.name] = package.metadata
        pending.extend(package.metadata.dependencies)
    retained_guest = tuple(
        package
        for package in guest
        if package.name not in root_names and package.name not in selected_by_name
    )
    final_constraints = [
        *normal_direct_dependencies,
        *(dependency for package in retained_guest for dependency in package.dependencies),
        *(dependency for package in selected for dependency in package.metadata.dependencies),
    ]
    incompatible = tuple(
        dependency
        for dependency in final_constraints
        if not any(
            _provides_dependency(package, dependency)
            for package in final_packages.values()
        )
    )
    if incompatible:
        raise DesktopPackageError("final package versions are incompatible")
    fetch: list[dict[str, object]] = []
    cached: list[dict[str, object]] = []
    download_bytes = 0
    for package in sorted(
        selected, key=lambda item: (item.repository, item.metadata.name)
    ):
        record: dict[str, object] = {
            "archive": package.archive,
            "name": package.metadata.name,
            "repository": package.repository,
            "sha256": package.sha256,
            "signature": f"{package.archive}.sig",
            "signature_metadata_sha256": (
                hashlib.sha256(package.sync_signature.encode("ascii")).hexdigest()
                if package.sync_signature is not None
                else None
            ),
            "size": package.size,
            "url": f"{repository_urls[package.repository].rstrip('/')}/{package.archive}",
            "version": package.metadata.version,
        }
        cache = _cache_directory_descriptor(cache_directory)
        try:
            snapshots = _cache_snapshots(
                cache,
                package.archive,
                budget=budget,
            )
        finally:
            os.close(cache)
        if snapshots is not None:
            archive, signature = snapshots
            try:
                if archive.digest() != package.sha256:
                    raise DesktopPackageError("cached closure package digest changed")
                if package.sync_signature is not None:
                    try:
                        expected_signature = base64.b64decode(
                            package.sync_signature, validate=True
                        )
                    except binascii.Error as error:
                        raise DesktopPackageError(
                            "repository package signature metadata is invalid"
                        ) from error
                    if signature.read_bytes() != expected_signature:
                        raise DesktopPackageError(
                            "cached closure package signature differs from repository metadata"
                        )
                if signature_verifier is None:
                    _verify_snapshot_signature(keyring_directory, signature, archive)
                else:
                    signature_verifier(keyring_directory, signature.path, archive.path)
                metadata = (
                    _metadata_from_snapshot(archive)
                    if metadata_reader is None
                    else metadata_reader(archive.path)
                )
                if metadata != package.metadata:
                    raise DesktopPackageError("cached closure package metadata changed")
                cached.append({**record, "source": "cache"})
                continue
            finally:
                archive.close()
                signature.close()
        download_bytes += package.size
        if download_bytes > maximum_download_bytes:
            raise DesktopPackageError("package closure exceeds its download limit")
        fetch.append(record)
    return {
        "cached_archives": [*direct_records, *cached],
        "closure_package_count": len(selected),
        "download_bytes": download_bytes,
        "fetch_manifest": fetch,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "missing_direct_archives": missing_direct,
        "runtime": _RUNTIME,
        "runtime_slices": runtime_slices,
        "state": (
            "blocked"
            if unresolved or missing_direct
            else "pending-fetch-review"
            if fetch
            else "ready"
        ),
        "unresolved_dependencies": sorted(unresolved),
    }


def _write_output(path: Path, contents: bytes, *, label: str) -> None:
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise DesktopPackageError(f"{label} output directory is unavailable")
    if path.exists() or path.is_symlink():
        raise DesktopPackageError(f"{label} output already exists")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{label.replace(' ', '-')}.", dir=parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o600)
        temporary.replace(path)
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        temporary.unlink(missing_ok=True)
        raise DesktopPackageError(f"{label} output cannot be written") from error


def _write_plan(path: Path, plan: dict[str, object]) -> None:
    _write_output(
        path,
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n",
        label="plan",
    )


def _named_paths(values: Sequence[str], *, label: str) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        name, separator, path = value.partition("=")
        if (
            not separator
            or not _REPOSITORY.fullmatch(name)
            or not path
            or name in result
        ):
            raise DesktopPackageError(f"{label} is invalid")
        result[name] = Path(path)
    return result


def _named_urls(values: Sequence[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        name, separator, url = value.partition("=")
        if (
            not separator
            or not _REPOSITORY.fullmatch(name)
            or not url
            or name in result
        ):
            raise DesktopPackageError("repository URL is invalid")
        result[name] = url
    return result


def export_guest_db(
    output: Path,
    *,
    root_path: Path = Path("/"),
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    required_file_uid: int = 0,
) -> dict[str, object]:
    """Export only the prepared guest's bounded raw pacman desc records."""
    _require_prepared_guest(
        root_path,
        identity=identity,
        required_file_uid=required_file_uid,
    )
    descriptors = _guest_descriptors(root_path, required_file_uid=required_file_uid)
    descriptor_bytes = json.dumps(
        descriptors, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    exported: dict[str, object] = {
        "descriptors": descriptors,
        "descriptors_sha256": hashlib.sha256(descriptor_bytes).hexdigest(),
        "format": 1,
        "package_count": len(descriptors),
    }
    contents = (
        json.dumps(
            exported, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        + b"\n"
    )
    if len(contents) > _MAXIMUM_GUEST_DATABASE_BYTES:
        raise DesktopPackageError("guest package database export is too large")
    _write_output(output, contents, label="guest-package-database")
    return exported


def main(arguments: Sequence[str] | None = None) -> int:
    """Emit one closed package plan; never download, install, or start a guest."""
    parser = argparse.ArgumentParser(prog="upgrade-desktop-fixture")
    commands = parser.add_subparsers(dest="command", required=True)
    plan_parser = commands.add_parser("plan")
    plan_parser.add_argument("--manifest", required=True, type=Path)
    plan_parser.add_argument("--cache-directory", required=True, type=Path)
    plan_parser.add_argument("--guest-local-database", required=True, type=Path)
    plan_parser.add_argument("--keyring-directory", required=True, type=Path)
    plan_parser.add_argument("--output", required=True, type=Path)
    export_parser = commands.add_parser("export-guest-db")
    export_parser.add_argument("--output", required=True, type=Path)
    closure_parser = commands.add_parser("closure")
    closure_parser.add_argument("--manifest", required=True, type=Path)
    closure_parser.add_argument("--cache-directory", required=True, type=Path)
    closure_parser.add_argument("--guest-local-database", required=True, type=Path)
    closure_parser.add_argument("--keyring-directory", required=True, type=Path)
    closure_parser.add_argument("--repository-database", action="append", required=True)
    closure_parser.add_argument("--repository-url", action="append", required=True)
    closure_parser.add_argument("--maximum-download-bytes", required=True, type=int)
    closure_parser.add_argument("--output", required=True, type=Path)
    parsed = parser.parse_args(arguments)
    try:
        if parsed.command == "export-guest-db":
            export_guest_db(parsed.output)
        elif parsed.command == "closure":
            closure = collect_closure(
                parsed.manifest,
                cache_directory=parsed.cache_directory,
                guest_local_database=parsed.guest_local_database,
                keyring_directory=parsed.keyring_directory,
                repository_databases=_named_paths(
                    parsed.repository_database, label="repository database"
                ),
                repository_urls=_named_urls(parsed.repository_url),
                maximum_download_bytes=parsed.maximum_download_bytes,
            )
            _write_plan(parsed.output, closure)
        else:
            plan = collect_plan(
                parsed.manifest,
                cache_directory=parsed.cache_directory,
                guest_local_database=parsed.guest_local_database,
                keyring_directory=parsed.keyring_directory,
            )
            _write_plan(parsed.output, plan)
    except DesktopPackageError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
