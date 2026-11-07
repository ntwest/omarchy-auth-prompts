"""Prepare signed desktop packages inside the disposable privilege-lab guest only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ARCHIVE = re.compile(r"[A-Za-z0-9@._+:-]+\.pkg\.tar\.(?:xz|zst)\Z")
_NAME = re.compile(r"[A-Za-z0-9@._+:-]+\Z")
_MAXIMUM_MANIFEST_BYTES = 512 * 1024
_MAXIMUM_KEYRING_BYTES = 16 * 1024 * 1024
_MAXIMUM_INPUT_BYTES = 2 * 1024 * 1024 * 1024
_EXPECTED_PACKAGE_COUNT = 185
_SOURCE_PLAN_SHA256 = "83aab9dc602a7f2d8130f0b114255a3ab334920c447d7c62d556ebc6754e85ee"
_ISO_BUNDLE = PurePosixPath("/run/omarchy-privilege-lab/desktop-package-iso")
_STAGE = PurePosixPath("/run/omarchy-privilege-lab/desktop-package-stage")
_PROVENANCE = PurePosixPath(
    "/var/lib/omarchy-privilege-lab/desktop-package-provenance.json"
)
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
    "omarchy": (
        "usr/bin/omarchy",
        "usr/bin/omarchy-",
        "usr/share/omarchy/",
    ),
    "omarchy-settings": (
        "etc/fonts/conf.d/50-omarchy.conf",
        "etc/profile.d/omarchy.sh",
        "etc/skel/",
        "usr/local/share/wayland-sessions/omarchy.desktop",
        "usr/share/fontconfig/conf.avail/50-omarchy.conf",
        "usr/share/fonts/omarchy/",
        "usr/share/omarchy/config/omarchy/shell.json",
    ),
    "omarchy-themes-intros": ("usr/share/omarchy/themes/",),
}
_METADATA_PATHS = {".BUILDINFO", ".INSTALL", ".MTREE", ".PKGINFO"}
_KEYRING_FILES = (
    "archlinux.gpg",
    "omarchy.gpg",
    "archlinux-trusted",
    "omarchy-trusted",
    "archlinux-revoked",
    "omarchy-revoked",
)


class DesktopInstallError(ValueError):
    """The desktop input is unsafe or this is not the prepared guest."""


@dataclass(frozen=True)
class _Package:
    archive: str
    install_kind: str
    name: str
    sha256: str
    signature_sha256: str
    version: str


@dataclass(frozen=True)
class _CapturedFile:
    descriptor: int
    digest: str
    name: str
    size: int

    def close(self) -> None:
        os.close(self.descriptor)


@dataclass(frozen=True)
class _Bundle:
    archives: tuple[tuple[_Package, _CapturedFile, _CapturedFile], ...]
    keyrings: tuple[_CapturedFile, ...]
    manifest_sha256: str

    def close(self) -> None:
        for _, archive, signature in self.archives:
            archive.close()
            signature.close()
        for keyring in self.keyrings:
            keyring.close()


@dataclass(frozen=True)
class _ValidatedRuntimeSlice:
    archive: Path
    entries: tuple[str, ...]
    links: frozenset[str]


def _is_mapping(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _mapping(value: object, *, label: str) -> dict[str, object]:
    if not _is_mapping(value):
        raise DesktopInstallError(f"{label} must be an object")
    return dict(value)


def _list(value: object, *, label: str) -> list[object]:
    if not _is_list(value):
        raise DesktopInstallError(f"{label} must be a list")
    return list(value)


def _actual_identity() -> tuple[int, int]:
    return os.getuid(), os.geteuid()


def _guest_path(root_path: Path, path: PurePosixPath) -> Path:
    return root_path.joinpath(*path.parts[1:])


def _read_guest_text(root_path: Path, parts: tuple[str, ...], *, uid: int) -> str:
    parent = _open_directory(root_path, parts[:-1], label="guest path", uid=uid)
    try:
        captured = _capture_regular(
            parent,
            parts[-1],
            label="guest path",
            allowed_uids={uid},
            maximum=4096,
            require_exact_size=parts
            not in {
                ("sys", "devices", "virtual", "dmi", "id", "product_name"),
                ("sys", "devices", "virtual", "dmi", "id", "product_serial"),
            },
        )
    finally:
        os.close(parent)
    try:
        return _read_capture(captured, maximum=4096).decode("utf-8").strip()
    except UnicodeDecodeError as error:
        raise DesktopInstallError("guest path is not UTF-8") from error
    finally:
        captured.close()


def _open_directory(
    root_path: Path, parts: tuple[str, ...], *, label: str, uid: int
) -> int:
    if not root_path.is_absolute():
        raise DesktopInstallError(f"{label} root is not absolute")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(root_path, flags)
    except OSError as error:
        raise DesktopInstallError(f"{label} is unavailable") from error
    try:
        for part in parts:
            if not part or "/" in part or part in {".", ".."}:
                raise DesktopInstallError(f"{label} path is invalid")
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != uid:
            raise DesktopInstallError(f"{label} is unsafe")
    except OSError as error:
        os.close(descriptor)
        raise DesktopInstallError(f"{label} is unavailable") from error
    except DesktopInstallError:
        os.close(descriptor)
        raise
    return descriptor


def _capture_regular(
    directory: int,
    name: str,
    *,
    label: str,
    allowed_uids: set[int],
    maximum: int,
    require_exact_size: bool = True,
) -> _CapturedFile:
    if not name or "/" in name or name in {".", ".."}:
        raise DesktopInstallError(f"{label} name is invalid")
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory
        )
    except OSError as error:
        raise DesktopInstallError(f"{label} is unavailable") from error
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid not in allowed_uids
            or before.st_size < 0
            or before.st_size > maximum
        ):
            raise DesktopInstallError(f"{label} is unsafe")
        digest = hashlib.sha256()
        size = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            size += len(block)
            if size > maximum:
                raise DesktopInstallError(f"{label} is too large")
            digest.update(block)
        after = os.fstat(descriptor)
        stable = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_uid,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) == (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_uid,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if not stable or (require_exact_size and size != before.st_size):
            raise DesktopInstallError(f"{label} changed during capture")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return _CapturedFile(descriptor, digest.hexdigest(), name, size)
    except OSError as error:
        os.close(descriptor)
        raise DesktopInstallError(f"{label} is unavailable") from error
    except DesktopInstallError:
        os.close(descriptor)
        raise


def _read_capture(captured: _CapturedFile, *, maximum: int) -> bytes:
    if captured.size > maximum:
        raise DesktopInstallError("captured input is too large")
    try:
        os.lseek(captured.descriptor, 0, os.SEEK_SET)
        contents = bytearray()
        while len(contents) < captured.size:
            block = os.read(captured.descriptor, captured.size - len(contents))
            if not block:
                break
            contents.extend(block)
        os.lseek(captured.descriptor, 0, os.SEEK_SET)
    except OSError as error:
        raise DesktopInstallError("captured input is unavailable") from error
    if len(contents) != captured.size:
        raise DesktopInstallError("captured input changed during read")
    return bytes(contents)


def _directory_names(descriptor: int, *, label: str) -> set[str]:
    try:
        before = os.fstat(descriptor)
        with os.scandir(descriptor) as entries:
            names = {entry.name for entry in entries}
        after = os.fstat(descriptor)
    except OSError as error:
        raise DesktopInstallError(f"{label} is unavailable") from error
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
        raise DesktopInstallError(f"{label} changed during capture")
    return names


def _require_prepared_guest(
    root_path: Path, *, identity: Callable[[], tuple[int, int]], uid: int
) -> None:
    if identity() != (0, 0):
        raise DesktopInstallError("refusing desktop install without actual root")
    if (
        _read_guest_text(root_path, ("etc", "omarchy-privilege-lab-guest"), uid=uid)
        != "omarchy-privilege-lab-v1"
    ):
        raise DesktopInstallError("refusing outside isolated prepared guest")
    if (
        _read_guest_text(
            root_path,
            ("sys", "devices", "virtual", "dmi", "id", "product_name"),
            uid=uid,
        )
        != "PrivilegeLab"
        or _read_guest_text(
            root_path,
            ("sys", "devices", "virtual", "dmi", "id", "product_serial"),
            uid=uid,
        )
        != "omarchy-privilege-lab-v1"
    ):
        raise DesktopInstallError("refusing outside isolated prepared guest")
    prepared = _guest_path(
        root_path, PurePosixPath("/var/lib/omarchy-privilege-lab-prepared")
    )
    if not prepared.is_file() or prepared.is_symlink() or prepared.stat().st_uid != uid:
        raise DesktopInstallError("guest prepared marker is unsafe")
    network = _open_directory(
        root_path, ("sys", "class", "net"), label="guest network", uid=uid
    )
    try:
        if _directory_names(network, label="guest network") != {"lo"}:
            raise DesktopInstallError("refusing guest with a network interface")
    finally:
        os.close(network)
    usb = _open_directory(
        root_path, ("sys", "bus", "usb", "devices"), label="guest USB", uid=uid
    )
    try:
        if any(
            name.startswith("usb") for name in _directory_names(usb, label="guest USB")
        ):
            raise DesktopInstallError("refusing guest with a USB controller")
    finally:
        os.close(usb)


def _manifest_packages(value: object) -> tuple[_Package, ...]:
    raw_packages = _list(value, label="desktop manifest packages")
    if len(raw_packages) != _EXPECTED_PACKAGE_COUNT:
        raise DesktopInstallError("desktop manifest package count is invalid")
    result: list[_Package] = []
    archives: set[str] = set()
    names: set[str] = set()
    for raw in raw_packages:
        package = _mapping(raw, label="desktop manifest package")
        if set(package) != {
            "archive",
            "install_kind",
            "name",
            "sha256",
            "signature_sha256",
            "version",
        }:
            raise DesktopInstallError("desktop manifest package fields are invalid")
        archive = package.get("archive")
        install_kind = package.get("install_kind")
        name = package.get("name")
        sha256 = package.get("sha256")
        signature_sha256 = package.get("signature_sha256")
        version = package.get("version")
        if (
            not isinstance(archive, str)
            or not isinstance(install_kind, str)
            or not isinstance(name, str)
            or not isinstance(sha256, str)
            or not isinstance(signature_sha256, str)
            or not isinstance(version, str)
            or not _ARCHIVE.fullmatch(archive)
            or not _NAME.fullmatch(name)
            or not _DIGEST.fullmatch(sha256)
            or not _DIGEST.fullmatch(signature_sha256)
            or not version
            or "\n" in version
            or install_kind not in {"package", "Omarchy-runtime-slice"}
            or (
                install_kind == "Omarchy-runtime-slice"
                and name not in _RUNTIME_SLICE_PATHS
            )
            or archive in archives
            or name in names
        ):
            raise DesktopInstallError("desktop manifest package is invalid")
        archives.add(archive)
        names.add(name)
        result.append(
            _Package(archive, install_kind, name, sha256, signature_sha256, version)
        )
    return tuple(result)


def _manifest_keyrings(value: object) -> tuple[tuple[str, str], ...]:
    raw_keyrings = _list(value, label="desktop manifest keyrings")
    expected = set(_KEYRING_FILES)
    result: list[tuple[str, str]] = []
    for raw in raw_keyrings:
        keyring = _mapping(raw, label="desktop manifest keyring")
        if set(keyring) != {"name", "sha256"}:
            raise DesktopInstallError("desktop manifest keyring fields are invalid")
        name = keyring.get("name")
        digest = keyring.get("sha256")
        if (
            not isinstance(name, str)
            or not isinstance(digest, str)
            or name not in expected
            or not _DIGEST.fullmatch(digest)
        ):
            raise DesktopInstallError("desktop manifest keyring is invalid")
        result.append((name, digest))
    if {name for name, _ in result} != expected or len(result) != len(expected):
        raise DesktopInstallError("desktop manifest keyrings are incomplete")
    return tuple(sorted(result))


def _manifest_slice_paths(value: object, packages: tuple[_Package, ...]) -> None:
    paths = _mapping(value, label="desktop manifest runtime slice paths")
    expected = {
        package.name: list(_RUNTIME_SLICE_PATHS[package.name])
        for package in packages
        if package.install_kind == "Omarchy-runtime-slice"
    }
    if paths != expected:
        raise DesktopInstallError("desktop manifest runtime slice paths are invalid")


def _parse_manifest(contents: bytes, *, expected_digest: str) -> tuple[_Package, ...]:
    if not _DIGEST.fullmatch(expected_digest):
        raise DesktopInstallError("manifest digest is invalid")
    if hashlib.sha256(contents).hexdigest() != expected_digest:
        raise DesktopInstallError("manifest digest does not match its root pin")
    try:
        decoded = json.loads(contents.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DesktopInstallError("desktop manifest is invalid") from error
    manifest = _mapping(decoded, label="desktop manifest")
    if (
        set(manifest)
        != {
            "format",
            "keyrings",
            "packages",
            "runtime",
            "runtime_slice_paths",
            "source_plan_sha256",
        }
        or manifest.get("format") != 1
    ):
        raise DesktopInstallError("desktop manifest format is invalid")
    if manifest.get("source_plan_sha256") != _SOURCE_PLAN_SHA256:
        raise DesktopInstallError(
            "desktop manifest source plan is not the approved closure"
        )
    if manifest.get("runtime") != _RUNTIME:
        raise DesktopInstallError("desktop manifest runtime is invalid")
    packages = _manifest_packages(manifest.get("packages"))
    if {
        package.name
        for package in packages
        if package.install_kind == "Omarchy-runtime-slice"
    } != set(_RUNTIME_SLICE_PATHS):
        raise DesktopInstallError("desktop manifest runtime slices are incomplete")
    _manifest_keyrings(manifest.get("keyrings"))
    _manifest_slice_paths(manifest.get("runtime_slice_paths"), packages)
    return packages


def _open_source_bundle(root_path: Path, bundle: Path, *, uid: int) -> int:
    allowed = {_guest_path(root_path, _ISO_BUNDLE)}
    if not bundle.is_absolute() or bundle not in allowed:
        raise DesktopInstallError("desktop bundle path is not a fixed guest path")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(bundle, flags)
        metadata = os.fstat(descriptor)
    except OSError as error:
        raise DesktopInstallError("desktop bundle is unavailable") from error
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid not in {0, 1000, uid}:
        os.close(descriptor)
        raise DesktopInstallError("desktop bundle is unsafe")
    return descriptor


def _open_child_directory(
    parent: int, name: str, *, label: str, allowed_uids: set[int]
) -> int:
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent,
        )
        metadata = os.fstat(descriptor)
    except OSError as error:
        raise DesktopInstallError(f"{label} is unavailable") from error
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid not in allowed_uids:
        os.close(descriptor)
        raise DesktopInstallError(f"{label} is unsafe")
    return descriptor


def _capture_bundle(
    root_path: Path, bundle_path: Path, manifest_sha256: str, *, uid: int
) -> _Bundle:
    source = _open_source_bundle(root_path, bundle_path, uid=uid)
    allowed_uids = {0, 1000, uid}
    captures: list[_CapturedFile] = []
    try:
        manifest = _capture_regular(
            source,
            "manifest.json",
            label="desktop manifest",
            allowed_uids=allowed_uids,
            maximum=_MAXIMUM_MANIFEST_BYTES,
        )
        captures.append(manifest)
        packages = _parse_manifest(
            _read_capture(manifest, maximum=_MAXIMUM_MANIFEST_BYTES),
            expected_digest=manifest_sha256,
        )
        keyrings = _open_child_directory(
            source, "keyrings", label="desktop keyrings", allowed_uids=allowed_uids
        )
        archives = _open_child_directory(
            source, "archives", label="desktop archives", allowed_uids=allowed_uids
        )
        try:
            manifest_data = json.loads(
                _read_capture(manifest, maximum=_MAXIMUM_MANIFEST_BYTES).decode("utf-8")
            )
            mapping = _mapping(manifest_data, label="desktop manifest")
            keyring_pins = _manifest_keyrings(mapping.get("keyrings"))
            captured_keyrings: list[_CapturedFile] = []
            for name, digest in keyring_pins:
                keyring = _capture_regular(
                    keyrings,
                    name,
                    label=f"desktop keyring {name}",
                    allowed_uids=allowed_uids,
                    maximum=_MAXIMUM_KEYRING_BYTES,
                )
                captures.append(keyring)
                if keyring.digest != digest:
                    raise DesktopInstallError("desktop keyring digest changed")
                captured_keyrings.append(keyring)
            captured_archives: list[tuple[_Package, _CapturedFile, _CapturedFile]] = []
            total = sum(captured.size for captured in captures)
            for package in packages:
                archive = _capture_regular(
                    archives,
                    package.archive,
                    label=f"desktop archive {package.archive}",
                    allowed_uids=allowed_uids,
                    maximum=_MAXIMUM_INPUT_BYTES,
                )
                captures.append(archive)
                signature = _capture_regular(
                    archives,
                    f"{package.archive}.sig",
                    label=f"desktop signature {package.archive}",
                    allowed_uids=allowed_uids,
                    maximum=_MAXIMUM_MANIFEST_BYTES,
                )
                captures.append(signature)
                total += archive.size + signature.size
                if total > _MAXIMUM_INPUT_BYTES:
                    raise DesktopInstallError("desktop bundle exceeds its 2 GiB limit")
                if (
                    archive.digest != package.sha256
                    or signature.digest != package.signature_sha256
                ):
                    raise DesktopInstallError(
                        "desktop archive or signature digest changed"
                    )
                captured_archives.append((package, archive, signature))
        finally:
            os.close(keyrings)
            os.close(archives)
        captures.remove(manifest)
        manifest.close()
        return _Bundle(
            tuple(captured_archives), tuple(captured_keyrings), manifest.digest
        )
    except BaseException:
        for captured in captures:
            captured.close()
        raise
    finally:
        os.close(source)


def _mkdir_private(path: Path, *, uid: int) -> None:
    try:
        path.mkdir(mode=0o700, parents=False, exist_ok=False)
        path.chmod(0o700)
        metadata = path.stat()
    except OSError as error:
        raise DesktopInstallError(
            "private desktop staging cannot be created"
        ) from error
    if metadata.st_uid != uid or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise DesktopInstallError("private desktop staging is unsafe")


def _copy_capture(captured: _CapturedFile, directory: Path) -> Path:
    target = directory / captured.name
    output: int | None = None
    try:
        output = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
            0o600,
        )
        os.lseek(captured.descriptor, 0, os.SEEK_SET)
        remaining = captured.size
        digest = hashlib.sha256()
        while remaining:
            block = os.read(captured.descriptor, min(1024 * 1024, remaining))
            if not block:
                raise DesktopInstallError("captured desktop input is incomplete")
            digest.update(block)
            view = memoryview(block)
            while view:
                written = os.write(output, view)
                if written == 0:
                    raise DesktopInstallError("desktop staging cannot be written")
                view = view[written:]
            remaining -= len(block)
        if digest.hexdigest() != captured.digest:
            raise DesktopInstallError("captured desktop input changed before staging")
        os.fsync(output)
    except OSError as error:
        raise DesktopInstallError("desktop staging cannot be written") from error
    finally:
        if output is not None:
            os.close(output)
    return target


def _stage_bundle(
    bundle: _Bundle, stage: Path, *, uid: int
) -> tuple[tuple[_Package, Path, Path], ...]:
    _mkdir_private(stage, uid=uid)
    archives = stage / "archives"
    keyrings = stage / "keyrings"
    _mkdir_private(archives, uid=uid)
    _mkdir_private(keyrings, uid=uid)
    for keyring in bundle.keyrings:
        _copy_capture(keyring, keyrings)
    staged: list[tuple[_Package, Path, Path]] = []
    for package, archive, signature in bundle.archives:
        staged.append(
            (
                package,
                _copy_capture(archive, archives),
                _copy_capture(signature, archives),
            )
        )
    return tuple(staged)


def _run(
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    arguments: Sequence[str],
    *,
    timeout: float = 60,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return runner(
            arguments,
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.CalledProcessError as error:
        output = error.stderr if isinstance(error.stderr, bytes) else b""
        detail = output[-4096:].decode("utf-8", errors="replace")
        raise DesktopInstallError(
            f"guest desktop command failed: {Path(arguments[0]).name} exited {error.returncode}: {detail}"
        ) from error
    except (OSError, subprocess.SubprocessError) as error:
        raise DesktopInstallError(
            f"guest desktop command failed: {Path(arguments[0]).name}: {error}"
        ) from error


def _verify_signatures(
    staged: tuple[tuple[_Package, Path, Path], ...],
    stage: Path,
    *,
    uid: int,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    keyrings = stage / "keyrings"
    gpg = stage / "gpg"
    _mkdir_private(gpg, uid=uid)
    _run(
        runner,
        (
            "/usr/bin/gpg",
            "--batch",
            "--homedir",
            str(gpg),
            "--import",
            str(keyrings / "archlinux.gpg"),
            str(keyrings / "omarchy.gpg"),
        ),
    )
    for _, archive, signature in staged:
        _run(
            runner,
            (
                "/usr/bin/gpgv",
                "--homedir",
                str(gpg),
                "--keyring",
                str(gpg / "pubring.kbx"),
                str(signature),
                str(archive),
            ),
        )


def _normal_path(path: str) -> str | None:
    candidate = PurePosixPath(path)
    if (
        not path
        or candidate.is_absolute()
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        return None
    return str(candidate)


def _allowed_slice_path(path: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        if prefix.endswith("/"):
            if path == prefix.removesuffix("/") or path.startswith(prefix):
                return True
        elif prefix.endswith("-"):
            if path.startswith(prefix):
                return True
        elif path == prefix:
            return True
    return False


def _allowed_slice_parent(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(prefix.startswith(f"{path.rstrip('/')}/") for prefix in prefixes)


def _resolved_link(path: str, target: str) -> str | None:
    if not target or "\x00" in target:
        return None
    parts = [] if target.startswith("/") else path.split("/")[:-1]
    for part in target.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(part)
    resolved = "/".join(parts)
    return _normal_path(resolved)


def _runtime_slice_entries(
    package: _Package,
    archive: Path,
    *,
    link_prefixes: tuple[str, ...],
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> tuple[tuple[str, ...], frozenset[str]]:
    listing = _run(runner, ("/usr/bin/bsdtar", "-tvf", str(archive))).stdout
    try:
        lines = listing.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise DesktopInstallError("runtime slice listing is not UTF-8") from error
    prefixes = _RUNTIME_SLICE_PATHS[package.name]
    entries: list[str] = []
    links: set[str] = set()
    for line in lines:
        fields = line.split(maxsplit=8)
        if len(fields) != 9 or len(fields[0]) != 10:
            raise DesktopInstallError("runtime slice listing is invalid")
        mode, owner, group, entry = fields[0], fields[2], fields[3], fields[8]
        if (
            mode[0] not in {"-", "d", "h", "l"}
            or owner not in {"root", "0"}
            or group not in {"root", "0"}
        ):
            raise DesktopInstallError("runtime slice entry is not root owned")
        if mode[0] in {"-", "d"} and (
            mode[3] in {"s", "S"}
            or mode[5] != "-"
            or mode[6] in {"s", "S"}
            or mode[8] != "-"
            or mode[9] in {"t", "T"}
        ):
            raise DesktopInstallError("runtime slice mode is unsafe")
        path, separator, target = entry.partition(" -> ")
        if not separator:
            path, separator, target = entry.partition(" link to ")
        normalized = _normal_path(path)
        if normalized is None:
            raise DesktopInstallError("runtime slice path is invalid")
        if normalized in _METADATA_PATHS:
            continue
        allowed = _allowed_slice_path(normalized, prefixes)
        if not allowed and not (
            mode[0] == "d" and _allowed_slice_parent(normalized, prefixes)
        ):
            # These are full signed OS packages. Select only the declared
            # runtime slice; unrelated package payload is never extracted.
            continue
        if mode[0] == "h":
            raise DesktopInstallError("runtime slice hardlinks are forbidden")
        if mode[0] == "l":
            if not separator:
                raise DesktopInstallError("runtime slice link is invalid")
            resolved = _resolved_link(normalized, target)
            if resolved is None or not _allowed_slice_path(resolved, link_prefixes):
                raise DesktopInstallError(
                    "runtime slice link escapes the fixed allowlist"
                )
            links.add(normalized)
        elif separator:
            raise DesktopInstallError("runtime slice entry is invalid")
        if allowed:
            entries.append(normalized)
    if not entries:
        raise DesktopInstallError("runtime slice contains no allowed payload")
    if len(entries) != len(set(entries)):
        raise DesktopInstallError("runtime slice repeats a payload path")
    for entry in entries:
        parents = PurePosixPath(entry).parents
        if any(str(parent) in links for parent in parents if str(parent) != "."):
            raise DesktopInstallError("runtime slice writes beneath a link")
    return tuple(entries), frozenset(links)


def _validate_runtime_slices(
    staged: tuple[tuple[_Package, Path, Path], ...],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> tuple[_ValidatedRuntimeSlice, ...]:
    slices = tuple(
        (package, archive)
        for package, archive, _ in staged
        if package.install_kind == "Omarchy-runtime-slice"
    )
    link_prefixes = tuple(
        prefix for package, _ in slices for prefix in _RUNTIME_SLICE_PATHS[package.name]
    )
    validated: list[_ValidatedRuntimeSlice] = []
    for package, archive in slices:
        entries, links = _runtime_slice_entries(
            package, archive, link_prefixes=link_prefixes, runner=runner
        )
        validated.append(_ValidatedRuntimeSlice(archive, entries, links))
    all_links = {link for slice_ in validated for link in slice_.links}
    for slice_ in validated:
        for entry in slice_.entries:
            if any(
                str(parent) in all_links
                for parent in PurePosixPath(entry).parents
                if str(parent) != "."
            ):
                raise DesktopInstallError("runtime slice writes beneath a link")
    return tuple(validated)


def _ensure_public_runtime_slice_parents(
    validated: tuple[_ValidatedRuntimeSlice, ...], root_path: Path, *, uid: int
) -> None:
    parents = {
        parent
        for slice_ in validated
        for entry in slice_.entries
        for parent in PurePosixPath(entry).parents
        if str(parent) != "."
    }
    for relative_parent in sorted(
        parents, key=lambda path: (len(path.parts), str(path))
    ):
        parent = root_path
        for part in relative_parent.parts:
            parent /= part
            created = False
            try:
                parent.mkdir(mode=0o755)
                created = True
            except FileExistsError:
                pass
            except OSError as error:
                raise DesktopInstallError(
                    "runtime slice parent cannot be created"
                ) from error
            try:
                descriptor = os.open(
                    parent,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
                )
            except OSError as error:
                raise DesktopInstallError("runtime slice parent is unsafe") from error
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != uid:
                    raise DesktopInstallError("runtime slice parent is unsafe")
                if created:
                    os.fchmod(descriptor, 0o755)
                    metadata = os.fstat(descriptor)
                if stat.S_IMODE(metadata.st_mode) != 0o755:
                    raise DesktopInstallError("runtime slice parent is unsafe")
            except OSError as error:
                raise DesktopInstallError("runtime slice parent is unsafe") from error
            finally:
                os.close(descriptor)


def _extract_runtime_slices(
    validated: tuple[_ValidatedRuntimeSlice, ...],
    root_path: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    for slice_ in validated:
        for entry in slice_.entries:
            parent = root_path
            for part in PurePosixPath(entry).parts[:-1]:
                parent /= part
                if parent.is_symlink():
                    raise DesktopInstallError("runtime slice writes beneath a link")
    for slice_ in validated:
        _run(
            runner,
            (
                "/usr/bin/bsdtar",
                "-xpf",
                str(slice_.archive),
                "-C",
                str(root_path),
                "--",
                *slice_.entries,
            ),
        )


def _configure_private_pacman_keyring(
    stage: Path,
    *,
    uid: int,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> Path:
    keyring = stage / "pacman-gnupg"
    _mkdir_private(keyring, uid=uid)
    configuration = stage / "pacman.conf"
    configuration.write_text(
        "[options]\n"
        "SigLevel = Required TrustedOnly\n"
        "LocalFileSigLevel = Required TrustedOnly\n"
    )
    configuration.chmod(0o600)
    _run(runner, ("/usr/bin/pacman-key", "--gpgdir", str(keyring), "--init"))
    _run(
        runner,
        (
            "/usr/bin/pacman-key",
            "--gpgdir",
            str(keyring),
            "--populate-from",
            str(stage / "keyrings"),
            "--populate",
            "archlinux",
            "omarchy",
        ),
    )
    return configuration


def _install_packages(
    staged: tuple[tuple[_Package, Path, Path], ...],
    configuration: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    archives = tuple(
        str(archive)
        for package, archive, _ in staged
        if package.install_kind == "package"
    )
    if archives:
        _run(
            runner,
            (
                "/usr/bin/pacman",
                "--config",
                str(configuration),
                "--gpgdir",
                str(configuration.parent / "pacman-gnupg"),
                "-U",
                "--noconfirm",
                *archives,
            ),
            timeout=600,
        )


def _verify_runtime_slice_trust(
    staged: tuple[tuple[_Package, Path, Path], ...],
    configuration: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    # Inspect GPG's status ourselves: pacman -Qp skips signatures, and some
    # pacman-key versions lose the trust-check pipeline's exit status.
    for package, archive, signature in staged:
        if package.install_kind != "Omarchy-runtime-slice":
            continue
        result = _run(
            runner,
            (
                "/usr/bin/gpg",
                "--no-options",
                "--batch",
                "--no-auto-key-retrieve",
                "--homedir",
                str(configuration.parent / "pacman-gnupg"),
                "--status-fd",
                "1",
                "--verify",
                str(signature),
                str(archive),
            ),
        )
        statuses = [
            line.split(b" ", 2)[1]
            for line in result.stdout.splitlines()
            if line.startswith(b"[GNUPG:] ") and len(line.split(b" ", 2)) >= 2
        ]
        rejected = {
            b"BADSIG",
            b"ERRSIG",
            b"EXPSIG",
            b"EXPKEYSIG",
            b"REVKEYSIG",
            b"KEYREVOKED",
            b"KEYEXPIRED",
            b"SIGEXPIRED",
            b"NO_PUBKEY",
            b"FAILURE",
            b"ERROR",
        }
        if (
            statuses.count(b"GOODSIG") != 1
            or statuses.count(b"VALIDSIG") != 1
            or sum(
                statuses.count(value) for value in (b"TRUST_FULLY", b"TRUST_ULTIMATE")
            )
            != 1
            or any(value in rejected for value in statuses)
        ):
            raise DesktopInstallError("runtime slice signature is not fully trusted")


def _write_provenance(
    root_path: Path,
    manifest_sha256: str,
    staged: tuple[tuple[_Package, Path, Path], ...],
    *,
    uid: int,
) -> dict[str, object]:
    packages: list[dict[str, object]] = [
        {
            "archive": package.archive,
            "install_kind": package.install_kind,
            "name": package.name,
            "sha256": package.sha256,
            "signature_sha256": package.signature_sha256,
            "version": package.version,
        }
        for package, _, _ in staged
    ]
    runtime_slice_paths: dict[str, object] = {
        package.name: list(_RUNTIME_SLICE_PATHS[package.name])
        for package, _, _ in staged
        if package.install_kind == "Omarchy-runtime-slice"
    }
    record: dict[str, object] = {
        "manifest_sha256": manifest_sha256,
        "packages": packages,
        "runtime_slice_paths": runtime_slice_paths,
        "source_plan_sha256": _SOURCE_PLAN_SHA256,
    }
    target = _guest_path(root_path, _PROVENANCE)
    descriptor: int | None = None
    try:
        target.parent.mkdir(mode=0o700, parents=False, exist_ok=True)
        parent_metadata = target.parent.lstat()
        if (
            target.parent.is_symlink()
            or not stat.S_ISDIR(parent_metadata.st_mode)
            or parent_metadata.st_uid != uid
        ):
            raise DesktopInstallError("desktop provenance directory is unsafe")
        if target.exists():
            raise DesktopInstallError("desktop provenance already exists")
        descriptor = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        contents = (
            json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            + b"\n"
        )
        view = memoryview(contents)
        while view:
            written = os.write(descriptor, view)
            if written == 0:
                raise DesktopInstallError("desktop provenance cannot be written")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        metadata = target.stat()
    except OSError as error:
        raise DesktopInstallError("desktop provenance cannot be written") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if metadata.st_uid != uid or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise DesktopInstallError("desktop provenance is unsafe")
    return record


def prepare_desktop_install(
    bundle: Path,
    manifest_sha256: str,
    *,
    root_path: Path = Path("/"),
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> dict[str, object]:
    """Install only closed, signed packages in the already-prepared guest.

    ``root_path``, ``identity`` and ``runner`` are test seams. The command-line entrypoint
    always uses the actual root, identity and subprocess runner.
    """
    required_uid = 0 if root_path == Path("/") else os.getuid()
    _require_prepared_guest(root_path, identity=identity, uid=required_uid)
    captured = _capture_bundle(root_path, bundle, manifest_sha256, uid=required_uid)
    try:
        stage = _guest_path(root_path, _STAGE)
        staged = _stage_bundle(captured, stage, uid=required_uid)
    finally:
        captured.close()
    _verify_signatures(staged, stage, uid=required_uid, runner=runner)
    configuration = _configure_private_pacman_keyring(
        stage, uid=required_uid, runner=runner
    )
    _verify_runtime_slice_trust(staged, configuration, runner=runner)
    validated = _validate_runtime_slices(staged, runner=runner)
    _install_packages(staged, configuration, runner=runner)
    _ensure_public_runtime_slice_parents(validated, root_path, uid=required_uid)
    _extract_runtime_slices(validated, root_path, runner=runner)
    return _write_provenance(root_path, manifest_sha256, staged, uid=required_uid)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="upgrade-desktop-install")
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parsed = parser.parse_args(arguments)
    try:
        prepare_desktop_install(parsed.bundle, parsed.manifest_sha256)
    except DesktopInstallError as error:
        print(f"upgrade-desktop-install: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
