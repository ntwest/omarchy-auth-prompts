#!/usr/bin/python3 -I
"""Build and describe a guest-only, software-backed CTAP2 token fixture."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from typing import TypeGuard


_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_BUILD_ROOT = _REPOSITORY_ROOT / ".privilege-build/software-token"
_LOCK_PATH = Path(__file__).with_suffix(".lock.json")
_MAX_LOCK_BYTES = 32 * 1024
_MAX_CARGO_LOCK_BYTES = 512 * 1024
_MAX_PROVENANCE_FILE_BYTES = 512 * 1024
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 64 * 1024 * 1024
_BUILD_TIMEOUT_SECONDS = 300
_GUEST_MARKER = ("etc", "omarchy-privilege-lab-guest")
_GUEST_DMI_PRODUCT = ("sys", "devices", "virtual", "dmi", "id", "product_name")
_GUEST_DMI_SERIAL = ("sys", "devices", "virtual", "dmi", "id", "product_serial")
_GUEST_PREPARED = ("var", "lib", "omarchy-privilege-lab-prepared")
_GUEST_NETWORK = ("sys", "class", "net")
_GUEST_USB = ("sys", "bus", "usb", "devices")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_PRODUCTION_SK_APPLICATION = "ssh:ntw"
_PRODUCTION_SK_KEY_TYPE = "sk-ssh-ed25519@openssh.com"
_PASSLESS_COSE_ALGORITHMS = ("ES256", "EdDSA")
_CLEAN_ENV = ("/usr/bin/env", "-i", "PATH=/usr/bin:/bin")


class TokenFixtureError(ValueError):
    """The software-token fixture is not safe to build or use."""


@dataclass(frozen=True)
class SourcePin:
    """One archive and license pin needed to build the fixture offline."""

    name: str
    version: str
    repository: str
    tag: str
    commit: str
    archive_url: str
    archive_sha256: str
    tree: str
    license_path: str
    license_sha256: str
    cargo_lock_sha256: str | None


@dataclass(frozen=True)
class BuildPolicy:
    """The immutable release build settings."""

    cargo_arguments: tuple[str, ...]
    forbidden_arguments: tuple[str, ...]
    forbidden_environment: tuple[str, ...]


@dataclass(frozen=True)
class GuestPaths:
    """Fixed root-owned paths used only inside the disposable guest."""

    artifact_root: str
    runtime_root: str
    state_root: str


@dataclass(frozen=True)
class PatchPin:
    """An exact fixture-only source patch."""

    path: str
    sha256: str


@dataclass(frozen=True)
class TokenLock:
    """The complete, closed source and build provenance record."""

    source: SourcePin
    dependencies: tuple[SourcePin, ...]
    build: BuildPolicy
    guest: GuestPaths
    patch: PatchPin
    artifacts: tuple[tuple[str, str], ...]


def _is_raw_object(value: object) -> TypeGuard[dict[object, object]]:
    return isinstance(value, dict)


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return _is_raw_object(value) and all(isinstance(key, str) for key in value)


def _is_object_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _require_exact_keys(
    value: Mapping[str, object], expected: frozenset[str], label: str
) -> None:
    if frozenset(value) != expected:
        raise TokenFixtureError(f"{label} fields differ from the locked schema")


def _require_string(value: Mapping[str, object], key: str, label: str) -> str:
    field = value.get(key)
    if not isinstance(field, str) or not field:
        raise TokenFixtureError(f"{label} {key} is invalid")
    return field


def _require_digest(value: str, label: str) -> str:
    if _DIGEST.fullmatch(value) is None:
        raise TokenFixtureError(f"{label} is not a SHA-256 digest")
    return value


def _source_pin(value: object, label: str) -> SourcePin:
    if not _is_object(value):
        raise TokenFixtureError(f"{label} is not an object")
    _require_exact_keys(
        value,
        frozenset(
            {
                "archive_sha256",
                "archive_url",
                "cargo_lock",
                "commit",
                "license_path",
                "license_sha256",
                "name",
                "repository",
                "tag",
                "tree",
                "version",
            }
        ),
        label,
    )
    commit = _require_string(value, "commit", label)
    if _COMMIT.fullmatch(commit) is None:
        raise TokenFixtureError(f"{label} commit is invalid")
    cargo_lock = value.get("cargo_lock")
    if cargo_lock is not None:
        if not isinstance(cargo_lock, str):
            raise TokenFixtureError(f"{label} cargo_lock is invalid")
        _require_digest(cargo_lock, f"{label} cargo_lock")
    archive_url = _require_string(value, "archive_url", label)
    if not archive_url.startswith("https://github.com/") or commit not in archive_url:
        raise TokenFixtureError(f"{label} archive URL is not commit-pinned")
    return SourcePin(
        name=_require_string(value, "name", label),
        version=_require_string(value, "version", label),
        repository=_require_string(value, "repository", label),
        tag=_require_string(value, "tag", label),
        commit=commit,
        archive_url=archive_url,
        archive_sha256=_require_digest(
            _require_string(value, "archive_sha256", label), f"{label} archive"
        ),
        tree=_require_string(value, "tree", label),
        license_path=_require_string(value, "license_path", label),
        license_sha256=_require_digest(
            _require_string(value, "license_sha256", label), f"{label} license"
        ),
        cargo_lock_sha256=cargo_lock,
    )


def _strings(value: object, label: str) -> tuple[str, ...]:
    if not _is_object_list(value):
        raise TokenFixtureError(f"{label} is invalid")
    strings: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise TokenFixtureError(f"{label} is invalid")
        strings.append(item)
    return tuple(strings)


def _load_json(path: Path) -> object:
    try:
        contents = path.read_bytes()
    except OSError as error:
        raise TokenFixtureError("software-token lock is unavailable") from error
    if len(contents) > _MAX_LOCK_BYTES:
        raise TokenFixtureError("software-token lock is too large")
    try:
        return json.loads(contents)
    except json.JSONDecodeError as error:
        raise TokenFixtureError("software-token lock is not JSON") from error


def load_lock(path: Path = _LOCK_PATH) -> TokenLock:
    """Load one exact fixture lock file without accepting substitutions."""

    document = _load_json(path)
    if not _is_object(document):
        raise TokenFixtureError("software-token lock is not an object")
    _require_exact_keys(
        document,
        frozenset(
            {
                "artifacts",
                "build",
                "dependencies",
                "format",
                "guest",
                "kind",
                "patch",
                "source",
            }
        ),
        "software-token lock",
    )
    if (
        document.get("format") != 1
        or document.get("kind") != "omarchy-privilege-lab-software-token"
    ):
        raise TokenFixtureError("software-token lock version is invalid")
    dependencies_value = document.get("dependencies")
    if not _is_object_list(dependencies_value):
        raise TokenFixtureError("software-token dependency set is invalid")
    dependencies = tuple(
        _source_pin(value, "software-token dependency")
        for value in dependencies_value
    )
    source = _source_pin(document.get("source"), "software-token source")
    if source.name != "passless" or source.tag != "v0.9.3":
        raise TokenFixtureError(
            "software-token source is not the pinned Passless release"
        )
    if (
        len(dependencies) != 1
        or dependencies[0].name != "soft-fido2"
        or dependencies[0].repository != "https://github.com/pando85/soft-fido2"
        or dependencies[0].tag != "v0.12.2"
        or dependencies[0].tree
        != "soft-fido2-04992df1123a677f20ec245a5370446bf06cd58a"
    ):
        raise TokenFixtureError(
            "software-token dependency set is not the pinned Soft-FIDO2 release"
        )
    build_value = document.get("build")
    if not _is_object(build_value):
        raise TokenFixtureError("software-token build policy is invalid")
    _require_exact_keys(
        build_value,
        frozenset(
            {
                "cargo_arguments",
                "forbidden_arguments",
                "forbidden_environment",
            }
        ),
        "software-token build policy",
    )
    build = BuildPolicy(
        cargo_arguments=_strings(build_value.get("cargo_arguments"), "Cargo arguments"),
        forbidden_arguments=_strings(
            build_value.get("forbidden_arguments"), "forbidden arguments"
        ),
        forbidden_environment=_strings(
            build_value.get("forbidden_environment"), "forbidden environment"
        ),
    )
    if build.cargo_arguments != ("build", "--locked", "--release", "--bin", "passless"):
        raise TokenFixtureError(
            "software-token build is not a locked Passless release build"
        )
    if build.forbidden_arguments != ("--testing",):
        raise TokenFixtureError("software-token build does not forbid testing presence")
    if build.forbidden_environment != ("PASSLESS_E2E_AUTO_ACCEPT_UV",):
        raise TokenFixtureError("software-token build environment policy differs")
    patch_value = document.get("patch")
    if not _is_object(patch_value):
        raise TokenFixtureError("software-token patch is invalid")
    _require_exact_keys(
        patch_value, frozenset({"path", "sha256"}), "software-token patch"
    )
    patch = PatchPin(
        path=_require_string(patch_value, "path", "software-token patch"),
        sha256=_require_digest(
            _require_string(patch_value, "sha256", "software-token patch"),
            "software-token patch",
        ),
    )
    if patch.path != "privilege/lab/upgrade-software-token-passless.patch":
        raise TokenFixtureError(
            "software-token patch path differs from the pinned patch"
        )
    guest_value = document.get("guest")
    if not _is_object(guest_value):
        raise TokenFixtureError("software-token guest paths are invalid")
    _require_exact_keys(
        guest_value,
        frozenset({"artifact_root", "runtime_root", "state_root"}),
        "software-token guest paths",
    )
    guest = GuestPaths(
        artifact_root=_require_string(guest_value, "artifact_root", "guest"),
        runtime_root=_require_string(guest_value, "runtime_root", "guest"),
        state_root=_require_string(guest_value, "state_root", "guest"),
    )
    if not all(
        path.startswith("/")
        for path in (guest.artifact_root, guest.runtime_root, guest.state_root)
    ):
        raise TokenFixtureError("software-token guest paths are not absolute")
    artifacts_value = document.get("artifacts")
    if not _is_object(artifacts_value):
        raise TokenFixtureError("software-token artifacts are invalid")
    _require_exact_keys(
        artifacts_value,
        frozenset({"passless"}),
        "software-token artifacts",
    )
    artifacts = tuple(
        sorted(
            (name, _require_string(artifacts_value, name, "artifact"))
            for name in artifacts_value
        )
    )
    if artifacts != (("passless", "bin/passless"),):
        raise TokenFixtureError("software-token artifact paths are invalid")
    return TokenLock(
        source=source,
        dependencies=dependencies,
        build=build,
        guest=guest,
        patch=patch,
        artifacts=artifacts,
    )


def _sha256_file(path: Path, maximum: int) -> str:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise TokenFixtureError(f"{path.name} is unavailable") from error
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
        raise TokenFixtureError(f"{path.name} is not a bounded regular file")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while block := stream.read(8192):
                digest.update(block)
    except OSError as error:
        raise TokenFixtureError(f"{path.name} is unavailable") from error
    return digest.hexdigest()


def verify_archive(pin: SourcePin, archive: Path) -> None:
    """Require one exact, bounded source archive before extraction."""

    if _sha256_file(archive, _MAX_ARCHIVE_BYTES) != pin.archive_sha256:
        raise TokenFixtureError(f"{pin.name} archive hash differs from the lock")


def _safe_member(member: tarfile.TarInfo, expected_tree: str) -> PurePosixPath:
    path = PurePosixPath(member.name)
    if (
        path.is_absolute()
        or not path.parts
        or path.parts[0] != expected_tree
        or any(part in {"", ".", ".."} for part in path.parts)
        or not (member.isdir() or member.isfile())
    ):
        raise TokenFixtureError("source archive has an unsafe member")
    return path


def extract_source(pin: SourcePin, archive: Path, destination: Path) -> Path:
    """Extract a verified archive under one fresh private directory."""

    verify_archive(pin, archive)
    try:
        with tarfile.open(archive, "r:gz") as contents:
            members = contents.getmembers()
            total_size = 0
            for member in members:
                _safe_member(member, pin.tree)
                total_size += member.size
                if total_size > _MAX_EXTRACTED_BYTES:
                    raise TokenFixtureError("source archive expands beyond its bound")
            for member in members:
                contents.extract(member, destination, set_attrs=False)
    except (OSError, tarfile.TarError) as error:
        raise TokenFixtureError(f"{pin.name} archive cannot be extracted") from error
    source = destination / pin.tree
    if not source.is_dir():
        raise TokenFixtureError(f"{pin.name} archive lacks its pinned source tree")
    return source


def inspect_pinned_tree(pin: SourcePin, source: Path) -> None:
    """Check lock-backed provenance facts that apply to every source tree."""

    if (source / "Cargo.lock").exists() != (pin.cargo_lock_sha256 is not None):
        raise TokenFixtureError(f"{pin.name} Cargo.lock presence differs from the lock")
    if pin.cargo_lock_sha256 is not None and (
        _sha256_file(source / "Cargo.lock", _MAX_CARGO_LOCK_BYTES)
        != pin.cargo_lock_sha256
    ):
        raise TokenFixtureError(f"{pin.name} Cargo.lock hash differs from the lock")
    if (
        _sha256_file(source / pin.license_path, _MAX_PROVENANCE_FILE_BYTES)
        != pin.license_sha256
    ):
        raise TokenFixtureError(f"{pin.name} license hash differs from the lock")


def inspect_source(pin: SourcePin, source: Path) -> None:
    """Check the Passless source facts needed by the release build."""

    inspect_pinned_tree(pin, source)
    try:
        manifest = (source / "Cargo.toml").read_text(encoding="utf-8")
        authenticator = (source / "cmd/passless/src/authenticator.rs").read_text(
            encoding="utf-8"
        )
    except OSError as error:
        raise TokenFixtureError(f"{pin.name} source is incomplete") from error
    if 'members = ["cmd/passless"' not in manifest:
        raise TokenFixtureError(f"{pin.name} lacks the Passless binary workspace")
    if ".algorithms(vec![-7])" not in authenticator:
        raise TokenFixtureError(f"{pin.name} lacks the pinned algorithm patch context")


def dependency_archives(
    lock: TokenLock, supplied: Mapping[str, Path] | None = None
) -> tuple[Path, ...]:
    """Return archive paths only when they name the complete locked dependency set."""

    expected_names = tuple(pin.name for pin in lock.dependencies)
    if len(set(expected_names)) != len(expected_names):
        raise TokenFixtureError("software-token dependency names are not unique")
    if supplied is None:
        return tuple(
            _BUILD_ROOT / f"{pin.name}-{pin.commit}.tar.gz"
            for pin in lock.dependencies
        )
    if frozenset(supplied) != frozenset(expected_names):
        raise TokenFixtureError("software-token dependency archives differ from the lock")
    archives: list[Path] = []
    for pin in lock.dependencies:
        archive = supplied[pin.name]
        if not isinstance(archive, Path):
            raise TokenFixtureError("software-token dependency archive path is invalid")
        archives.append(archive)
    return tuple(archives)


def materialize_dependencies(
    lock: TokenLock, archives: tuple[Path, ...], source: Path, work: Path
) -> None:
    """Place each verified pinned dependency in the temporary source vendor directory."""

    if len(archives) != len(lock.dependencies):
        raise TokenFixtureError("software-token dependency archive count differs from the lock")
    vendor = source / "vendor"
    try:
        vendor.mkdir(mode=0o700)
        (vendor / ".nobackup").touch()
    except FileExistsError as error:
        raise TokenFixtureError("software-token source already has a vendor directory") from error
    except OSError as error:
        raise TokenFixtureError("software-token vendor directory is unavailable") from error
    for pin, archive in zip(lock.dependencies, archives, strict=True):
        dependency = extract_source(pin, archive, work)
        inspect_pinned_tree(pin, dependency)
        destination = vendor / pin.name
        try:
            dependency.replace(destination)
        except OSError as error:
            raise TokenFixtureError(
                f"software-token dependency {pin.name} cannot be materialized"
            ) from error


def verify_patch(lock: TokenLock, patch: Path) -> None:
    """Require the exact reviewed fixture patch before source mutation."""

    if _sha256_file(patch, _MAX_LOCK_BYTES) != lock.patch.sha256:
        raise TokenFixtureError("software-token patch hash differs from the lock")


def apply_patch(lock: TokenLock, source: Path, patch: Path) -> None:
    """Apply the exact fixture-only CTAP and algorithm interoperability patch once."""

    verify_patch(lock, patch)
    _run(
        (
            "/usr/bin/patch",
            "--batch",
            "--forward",
            "--strip=1",
            "--input",
            str(patch),
        ),
        cwd=source,
        environment={"PATH": "/usr/bin:/bin"},
    )
    try:
        authenticator = (source / "cmd/passless/src/authenticator.rs").read_text(
            encoding="utf-8"
        )
        status = (
            source / "vendor/soft-fido2/soft-fido2-ctap/src/status.rs"
        ).read_text(encoding="utf-8")
    except OSError as error:
        raise TokenFixtureError("software-token patch target is unavailable") from error
    if ".algorithms(vec![-7, -8])" not in authenticator:
        raise TokenFixtureError("software-token patch did not enable EdDSA")
    if "PuatRequired" in status or "PinRequired = 0x36" not in status:
        raise TokenFixtureError("software-token patch did not correct the CTAP PIN status")


def build_commands(lock: TokenLock) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the locked dependency-fetch and offline release commands."""

    if lock.build.forbidden_arguments != ("--testing",):
        raise TokenFixtureError("software-token forbidden argument policy differs")
    fetch = ("/usr/bin/cargo", "fetch", "--locked")
    compile = ("/usr/bin/cargo", *lock.build.cargo_arguments, "--offline")
    if any(
        argument in command
        for command in (fetch, compile)
        for argument in lock.build.forbidden_arguments
    ):
        raise TokenFixtureError("software-token command requests test-only presence")
    return fetch, compile


def _actual_identity() -> tuple[int, int]:
    return os.getuid(), os.geteuid()


def require_host_build(
    *,
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    environment: Mapping[str, str] | None = None,
) -> None:
    """Refuse a host build before lock, filesystem, network, or subprocess I/O."""

    requested_environment = os.environ if environment is None else environment
    if requested_environment.get("OMARCHY_PRIVILEGE_SOFTWARE_TOKEN_BUILD") != "1":
        raise TokenFixtureError("software-token host build needs explicit opt-in")
    if identity() != (1000, 1000):
        raise TokenFixtureError(
            "software-token host build requires the unprivileged owner"
        )


def _run(
    command: tuple[str, ...], *, cwd: Path, environment: Mapping[str, str]
) -> None:
    try:
        subprocess.run(
            command,
            check=True,
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            timeout=_BUILD_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise TokenFixtureError("software-token release build failed") from error


def _pin_document(pin: SourcePin) -> dict[str, object]:
    return {
        "archive_sha256": pin.archive_sha256,
        "archive_url": pin.archive_url,
        "cargo_lock": pin.cargo_lock_sha256,
        "commit": pin.commit,
        "license_path": pin.license_path,
        "license_sha256": pin.license_sha256,
        "name": pin.name,
        "repository": pin.repository,
        "tag": pin.tag,
        "tree": pin.tree,
        "version": pin.version,
    }


def _require_private_directory(directory: Path) -> None:
    """Require one existing private build directory owned by the host user."""

    try:
        metadata = directory.lstat()
    except OSError as error:
        raise TokenFixtureError("software-token private directory is unavailable") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise TokenFixtureError("software-token private directory is a symlink")
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != 1000
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise TokenFixtureError("software-token private directory is unsafe")


def _prepare_private_build_root() -> None:
    """Create and validate the fixed private build path without following links."""

    for directory in (_BUILD_ROOT.parent, _BUILD_ROOT):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as error:
            raise TokenFixtureError("software-token private directory is unavailable") from error
        _require_private_directory(directory)


def _require_private_package_output(output: Path) -> None:
    """Keep package publication beneath the fixed, private build root."""

    try:
        relative = output.relative_to(_BUILD_ROOT)
    except ValueError as error:
        raise TokenFixtureError(
            "software-token package path is outside the private build root"
        ) from error
    if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise TokenFixtureError(
            "software-token package path is outside the private build root"
        )
    directory = _BUILD_ROOT
    _require_private_directory(directory)
    for part in relative.parts[:-1]:
        directory /= part
        _require_private_directory(directory)


def _write_package(lock: TokenLock, build: Path, output: Path) -> Path:
    _require_private_package_output(output)
    try:
        output.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        raise TokenFixtureError("software-token package path is unavailable") from error
    else:
        raise TokenFixtureError("software-token package path already exists")
    with tempfile.TemporaryDirectory(
        dir=output.parent, prefix=f".{output.name}."
    ) as temporary:
        staging = Path(temporary)
        (staging / ".nobackup").touch()
        artifact_records: dict[str, object] = {}
        for name, relative in lock.artifacts:
            source = build / "target/release" / name
            if not source.is_file():
                raise TokenFixtureError(f"software-token build lacks {name}")
            target = staging / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o755)
            artifact_records[name] = {
                "path": relative,
                "sha256": _sha256_file(target, _MAX_ARCHIVE_BYTES),
            }
        manifest: dict[str, object] = {
            "artifacts": artifact_records,
            "evidence": {
                "kind": "software-ctap2-fixture",
                "physical_token": False,
                "proof_provider": False,
            },
            "format": 1,
            "owner_required": "root:root",
            "source": {
                "commit": lock.source.commit,
                "name": lock.source.name,
                "tag": lock.source.tag,
            },
        }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
        provenance: dict[str, object] = {
            "dependencies": [_pin_document(pin) for pin in lock.dependencies],
            "format": 1,
            "kind": "omarchy-privilege-lab-software-token",
            "patch": {"path": lock.patch.path, "sha256": lock.patch.sha256},
            "source": _pin_document(lock.source),
        }
        (staging / "source-pin.json").write_text(
            json.dumps(provenance, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
        staging.replace(output)
    return output


def host_build(
    *,
    lock_path: Path = _LOCK_PATH,
    source_archive: Path = _BUILD_ROOT
    / "passless-41895bc04dbadd69fa09be835c3820247d9771d4.tar.gz",
    patch_path: Path = _REPOSITORY_ROOT
    / "privilege/lab/upgrade-software-token-passless.patch",
    output: Path = _BUILD_ROOT / "passless-package",
    dependency_archives_by_name: Mapping[str, Path] | None = None,
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    environment: Mapping[str, str] | None = None,
) -> Path:
    """Build and package the pinned patched Passless binary as an unprivileged user."""

    require_host_build(identity=identity, environment=environment)
    _prepare_private_build_root()
    _require_private_package_output(output)
    lock = load_lock(lock_path)
    verify_archive(lock.source, source_archive)
    dependency_archives_for_build = dependency_archives(
        lock, dependency_archives_by_name
    )
    for pin, archive in zip(
        lock.dependencies, dependency_archives_for_build, strict=True
    ):
        verify_archive(pin, archive)
    verify_patch(lock, patch_path)
    (_BUILD_ROOT / ".nobackup").touch()
    with tempfile.TemporaryDirectory(dir=_BUILD_ROOT, prefix="working-") as temporary:
        work = Path(temporary)
        (work / ".nobackup").touch()
        source = extract_source(lock.source, source_archive, work)
        inspect_source(lock.source, source)
        materialize_dependencies(
            lock, dependency_archives_for_build, source, work
        )
        apply_patch(lock, source, patch_path)
        cargo_home = work / "cargo-home"
        cargo_target = work / "target"
        cargo_home.mkdir(mode=0o700)
        cargo_target.mkdir(mode=0o700)
        (cargo_home / ".nobackup").touch()
        (cargo_target / ".nobackup").touch()
        fetch, compile = build_commands(lock)
        cargo_environment = {
            "CARGO_HOME": str(cargo_home),
            "CARGO_TARGET_DIR": str(cargo_target),
            "PATH": "/usr/bin:/bin",
        }
        _run(fetch, cwd=source, environment=cargo_environment)
        _run(compile, cwd=source, environment=cargo_environment)
        return _write_package(
            lock,
            work,
            output,
        )


def _open_directory(
    root: Path, parts: tuple[str, ...], label: str, required_uid: int
) -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(root, flags)
    except OSError as error:
        raise TokenFixtureError(f"{label} is unavailable") from error
    try:
        for part in parts:
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != required_uid:
            raise TokenFixtureError(f"{label} is unsafe")
        return descriptor
    except OSError as error:
        os.close(descriptor)
        raise TokenFixtureError(f"{label} is unavailable") from error
    except TokenFixtureError:
        os.close(descriptor)
        raise


def _read_root_regular(
    root: Path,
    parts: tuple[str, ...],
    *,
    label: str,
    required_uid: int,
    allow_empty: bool = False,
) -> str:
    parent = _open_directory(root, parts[:-1], label, required_uid)
    try:
        descriptor = os.open(
            parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent
        )
    except OSError as error:
        os.close(parent)
        raise TokenFixtureError(f"{label} is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != required_uid
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
            or metadata.st_size > 4096
            or (not allow_empty and metadata.st_size == 0)
        ):
            raise TokenFixtureError(f"{label} is unsafe")
        contents = os.read(descriptor, 4097)
        if len(contents) > 4096:
            raise TokenFixtureError(f"{label} is too large")
        return contents.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise TokenFixtureError(f"{label} is not ASCII") from error
    finally:
        os.close(descriptor)
        os.close(parent)


def _directory_names(
    root: Path, parts: tuple[str, ...], *, label: str, required_uid: int
) -> set[str]:
    descriptor = _open_directory(root, parts, label, required_uid)
    try:
        with os.scandir(descriptor) as entries:
            return {entry.name for entry in entries}
    except OSError as error:
        raise TokenFixtureError(f"{label} is unavailable") from error
    finally:
        os.close(descriptor)


def require_guest(
    *,
    root: Path = Path("/"),
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    required_uid: int = 0,
) -> None:
    """Require actual root inside the DMI-marked, networkless, USB-less guest."""

    if identity() != (0, 0):
        raise TokenFixtureError("software-token guest action requires actual root")
    if (
        _read_root_regular(
            root, _GUEST_MARKER, label="guest marker", required_uid=required_uid
        )
        != "omarchy-privilege-lab-v1"
        or _read_root_regular(
            root,
            _GUEST_DMI_PRODUCT,
            label="guest DMI product",
            required_uid=required_uid,
        )
        != "PrivilegeLab"
        or _read_root_regular(
            root, _GUEST_DMI_SERIAL, label="guest DMI serial", required_uid=required_uid
        )
        != "omarchy-privilege-lab-v1"
        or _read_root_regular(
            root,
            _GUEST_PREPARED,
            label="guest prepared marker",
            required_uid=required_uid,
            allow_empty=True,
        )
        != ""
    ):
        raise TokenFixtureError("refusing outside isolated prepared guest")
    if _directory_names(
        root, _GUEST_NETWORK, label="guest network", required_uid=required_uid
    ) != {"lo"}:
        raise TokenFixtureError("refusing guest with a network interface")
    if any(
        name.startswith("usb")
        for name in _directory_names(
            root, _GUEST_USB, label="guest USB", required_uid=required_uid
        )
    ):
        raise TokenFixtureError("refusing guest with a USB controller")


def guest_plan(
    *,
    lock_path: Path = _LOCK_PATH,
    root: Path = Path("/"),
    identity: Callable[[], tuple[int, int]] = _actual_identity,
    required_uid: int = 0,
) -> dict[str, object]:
    """Describe the only permitted guest enrollment and assertion sequence."""

    require_guest(root=root, identity=identity, required_uid=required_uid)
    lock = load_lock(lock_path)
    artifact = lock.guest.artifact_root
    daemon = f"{artifact}/bin/passless"
    state = lock.guest.state_root
    runtime = lock.guest.runtime_root
    key = f"{state}/test-only-ed25519-sk"
    return {
        "acceptance": {
            "allowed": True,
            "required_key_type": _PRODUCTION_SK_KEY_TYPE,
            "source_cose_algorithms": list(_PASSLESS_COSE_ALGORITHMS),
        },
        "cleanup": {
            "maximum_seconds": 10,
            "remove_after_assertion": [state, runtime],
            "stop_signal": "SIGTERM",
        },
        "daemon": {
            "argv": [
                *_CLEAN_ENV,
                daemon,
                "--backend-type",
                "local",
                "--local-path",
                state,
                "--always-uv=true",
                "--pin-enforcement",
                "required",
                "--user-verification-registration=true",
                "--user-verification-authentication=true",
            ],
            "environment": {"PATH": "/usr/bin:/bin"},
            "fresh_state": state,
        },
        "evidence": {
            "kind": "software-ctap2-fixture",
            "physical_token": False,
            "proof_provider": False,
        },
        "enrollment": {
            "assertion": [
                *_CLEAN_ENV,
                "/usr/bin/ssh-keygen",
                "-Y",
                "sign",
                "-f",
                key,
                "-n",
                "omarchy-privilege-lab",
            ],
            "credential": [
                *_CLEAN_ENV,
                "/usr/bin/ssh-keygen",
                "-q",
                "-t",
                "ed25519-sk",
                "-O",
                "verify-required",
                "-O",
                f"application={_PRODUCTION_SK_APPLICATION}",
                "-N",
                "",
                "-f",
                key,
            ],
            "pin": [
                daemon,
                "client",
                "pin",
                "set",
                "<operator-supplied-PIN>",
            ],
            "required": ["PIN", "UP", "UV"],
        },
        "format": 1,
        "headless_smoke": {
            "get_info": [
                *_CLEAN_ENV,
                daemon,
                "client",
                "--device",
                "0",
                "--output",
                "json",
                "info",
            ],
            "maximum_seconds": 10,
            "pin_set": [
                *_CLEAN_ENV,
                daemon,
                "client",
                "--device",
                "0",
                "pin",
                "set",
                "<guest-only-test-PIN>",
            ],
            "state_prepare": [
                "/usr/bin/install",
                "-d",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0700",
                "--",
                state,
            ],
        },
        "interactive_up": {
            "action": "approve",
            "control": "desktop-notification",
            "requires_user_session_bus": True,
        },
        "owner_required": "root:root",
    }


def main(arguments: Sequence[str] | None = None) -> int:
    """Run a guarded host build or print a guarded guest-only action plan."""

    parser = argparse.ArgumentParser(prog="upgrade-software-token")
    parser.add_argument("action", choices=("host-build", "guest-plan"))
    parsed = parser.parse_args(arguments)
    try:
        if parsed.action == "host-build":
            print(host_build())
        else:
            print(json.dumps(guest_plan(), separators=(",", ":"), sort_keys=True))
    except OSError, TokenFixtureError:
        return 69
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
