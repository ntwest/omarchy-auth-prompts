#!/usr/bin/python3 -I
"""Prepare an inactive privilege candidate; lifecycle remains unavailable."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import TypeIs

_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
_LIFECYCLE: Final = ("enroll", "activate-profile", "maintenance", "disable", "rollback")
_MAX_ARTIFACT_BYTES: Final = 64 * 1024 * 1024
_MAX_MANIFEST_BYTES: Final = 1_000_000
_USER_PAYLOAD_PREFIX: Final = (
    "/home/ntw/.local/share/omarchy-auth-prompts/releases/<release>/"
)
_DIRECTORY_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
_REGULAR_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


class RootPreparationError(ValueError):
    """A candidate cannot be checked or staged safely."""


@dataclass(frozen=True, slots=True)
class _Artifact:
    """One validated source file copied into the inert staging tree."""

    path: str
    sha256: str
    mode: int


@dataclass(frozen=True, slots=True)
class _Manifest:
    """Pinned bytes and the files declared by one candidate."""

    contents: bytes
    artifacts: tuple[_Artifact, ...]


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _is_sha256(value: object) -> TypeIs[str]:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or "\0" in value
    ):
        raise RootPreparationError("candidate artifact path is invalid")
    path = Path(value)
    if ".." in path.parts:
        raise RootPreparationError("candidate artifact path escapes candidate")
    if str(path) != value or "//" in value:
        raise RootPreparationError("candidate artifact path is not canonical")
    return value


def _role(value: object) -> str:
    if not isinstance(value, str) or not value.isascii() or not value.isidentifier():
        raise RootPreparationError("candidate artifact role is invalid")
    return value


def _payload(value: object, owner: object) -> None:
    if not isinstance(value, str) or not value.startswith("/") or "\0" in value:
        raise RootPreparationError("candidate artifact payload is invalid")
    path = Path(value)
    if ".." in path.parts or str(path) != value or "//" in value:
        raise RootPreparationError("candidate artifact payload is invalid")
    if owner == "ntw" and not value.startswith(_USER_PAYLOAD_PREFIX):
        raise RootPreparationError("candidate user artifact payload is invalid")


def _decode_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RootPreparationError("candidate manifest contains duplicate keys")
        result[key] = value
    return result


def _read_limited(descriptor: int, maximum: int, *, label: str) -> bytes:
    chunks: list[bytes] = []
    size = 0
    try:
        while chunk := os.read(descriptor, 65_536):
            size += len(chunk)
            if size > maximum:
                raise RootPreparationError(f"{label} is too large")
            chunks.append(chunk)
    except OSError as error:
        raise RootPreparationError(f"{label} is unreadable") from error
    return b"".join(chunks)


def _open_candidate_directory(candidate: Path) -> int:
    if not candidate.is_absolute():
        raise RootPreparationError("candidate path is invalid")
    try:
        descriptor = os.open(candidate, _DIRECTORY_FLAGS)
    except OSError as error:
        raise RootPreparationError("candidate directory is unsafe") from error
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise RootPreparationError("candidate directory is unsafe")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _open_candidate_regular(directory: int, relative: str, maximum: int) -> int:
    current = os.dup(directory)
    try:
        parts = Path(relative).parts
        for component in parts[:-1]:
            try:
                child = os.open(component, _DIRECTORY_FLAGS, dir_fd=current)
            except OSError as error:
                raise RootPreparationError(
                    "candidate artifact path is unsafe"
                ) from error
            os.close(current)
            current = child
            if not stat.S_ISDIR(os.fstat(current).st_mode):
                raise RootPreparationError("candidate artifact path is unsafe")
        try:
            descriptor = os.open(parts[-1], _REGULAR_FLAGS, dir_fd=current)
        except OSError as error:
            raise RootPreparationError("candidate artifact path is unsafe") from error
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            os.close(descriptor)
            raise RootPreparationError("candidate artifact is unsafe")
        if details.st_size > maximum:
            os.close(descriptor)
            raise RootPreparationError("candidate artifact is too large")
        return descriptor
    finally:
        os.close(current)


def _read_manifest(directory: int, expected: str) -> _Manifest:
    if not _is_sha256(expected):
        raise RootPreparationError("manifest SHA-256 is invalid")
    descriptor = _open_candidate_regular(
        directory, "manifest.json", _MAX_MANIFEST_BYTES
    )
    try:
        contents = _read_limited(
            descriptor, _MAX_MANIFEST_BYTES, label="candidate manifest"
        )
    finally:
        os.close(descriptor)
    if hashlib.sha256(contents).hexdigest() != expected:
        raise RootPreparationError("candidate manifest SHA-256 differs")
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RootPreparationError("candidate manifest is invalid") from error
    required = {
        "version",
        "state",
        "proof_provider",
        "artifacts",
        "unavailable_roles",
        "required_local_inputs",
    }
    if (
        not _is_object(value)
        or set(value) != required
        or value.get("version") != 1
        or value.get("state") != "inactive-unavailable"
        or value.get("proof_provider") is not False
    ):
        raise RootPreparationError("candidate is not an inactive factual inventory")
    unavailable = value.get("unavailable_roles")
    required_inputs = value.get("required_local_inputs")
    if (
        not _is_list(unavailable)
        or not _is_list(required_inputs)
        or not unavailable
        or not required_inputs
    ):
        raise RootPreparationError("candidate inactive requirements are invalid")
    unavailable_roles = [_role(role) for role in unavailable]
    if len(unavailable_roles) != len(set(unavailable_roles)):
        raise RootPreparationError("candidate unavailable roles are invalid")
    if any(not isinstance(item, str) or not item for item in required_inputs) or len(
        required_inputs
    ) != len(set(required_inputs)):
        raise RootPreparationError("candidate inactive requirements are invalid")
    records = value.get("artifacts")
    if not _is_object(records) or not records:
        raise RootPreparationError("candidate artifacts are invalid")
    paths: set[str] = set()
    artifacts: list[_Artifact] = []
    for role, record in records.items():
        _role(role)
        if role in unavailable_roles:
            raise RootPreparationError("candidate makes an unavailable role available")
        if not _is_object(record) or set(record) != {
            "path",
            "sha256",
            "payload",
            "owner",
            "mode",
        }:
            raise RootPreparationError("candidate artifact metadata is invalid")
        path = _relative(record.get("path"))
        digest = record.get("sha256")
        owner = record.get("owner")
        mode = record.get("mode")
        if (
            path in paths
            or not _is_sha256(digest)
            or owner not in {"root", "ntw"}
            or type(mode) is not int
            or mode not in {0o644, 0o755}
        ):
            raise RootPreparationError("candidate artifact metadata is invalid")
        _payload(record.get("payload"), owner)
        paths.add(path)
        artifacts.append(_Artifact(path=path, sha256=digest, mode=mode))
    return _Manifest(contents=contents, artifacts=tuple(artifacts))


def _validate_candidate_tree(directory: int, manifest: _Manifest) -> None:
    expected = {"manifest.json", *(artifact.path for artifact in manifest.artifacts)}
    observed: set[str] = set()

    def walk(parent: int, prefix: str) -> None:
        try:
            entries = list(os.scandir(parent))
        except OSError as error:
            raise RootPreparationError("candidate tree is unreadable") from error
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            try:
                details = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise RootPreparationError("candidate tree is unreadable") from error
            if stat.S_ISLNK(details.st_mode):
                raise RootPreparationError("candidate tree contains a symbolic link")
            if stat.S_ISDIR(details.st_mode):
                try:
                    child = os.open(entry.name, _DIRECTORY_FLAGS, dir_fd=parent)
                except OSError as error:
                    raise RootPreparationError(
                        "candidate artifact path is unsafe"
                    ) from error
                try:
                    walk(child, relative)
                finally:
                    os.close(child)
                continue
            if not stat.S_ISREG(details.st_mode):
                raise RootPreparationError("candidate tree contains an unsafe entry")
            observed.add(relative)

    walk(directory, "")
    if observed != expected:
        raise RootPreparationError("candidate tree has missing or extra files")


def _hash_candidate_artifact(directory: int, artifact: _Artifact) -> str:
    descriptor = _open_candidate_regular(directory, artifact.path, _MAX_ARTIFACT_BYTES)
    try:
        contents = _read_limited(
            descriptor, _MAX_ARTIFACT_BYTES, label="candidate artifact"
        )
    finally:
        os.close(descriptor)
    return hashlib.sha256(contents).hexdigest()


def _validate_candidate(directory: int, manifest_sha256: str) -> _Manifest:
    manifest = _read_manifest(directory, manifest_sha256)
    _validate_candidate_tree(directory, manifest)
    for artifact in manifest.artifacts:
        if _hash_candidate_artifact(directory, artifact) != artifact.sha256:
            raise RootPreparationError("candidate artifact SHA-256 differs")
    return manifest


def check(candidate: Path, manifest_sha256: str) -> None:
    """Validate one exact candidate without writing to it or the host."""
    directory = _open_candidate_directory(candidate)
    try:
        _validate_candidate(directory, manifest_sha256)
    finally:
        os.close(directory)


def _open_staging_root(destination_root: Path, required_uid: int) -> int:
    if not destination_root.is_absolute():
        raise RootPreparationError("root staging directory is invalid")
    try:
        for directory in (destination_root.parent, destination_root):
            details = directory.lstat()
            if (
                not stat.S_ISDIR(details.st_mode)
                or directory.is_symlink()
                or details.st_uid != required_uid
                or stat.S_IMODE(details.st_mode) & 0o022
            ):
                raise RootPreparationError("root staging ancestor is unsafe")
        descriptor = os.open(destination_root, _DIRECTORY_FLAGS)
    except OSError as error:
        raise RootPreparationError("root staging ancestor is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_uid != required_uid
            or stat.S_IMODE(details.st_mode) & 0o022
        ):
            raise RootPreparationError("root staging ancestor is unsafe")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _copy_candidate_artifact(
    directory: int, temporary: Path, artifact: _Artifact
) -> None:
    descriptor = _open_candidate_regular(directory, artifact.path, _MAX_ARTIFACT_BYTES)
    try:
        target = temporary / artifact.path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256()
        copied = 0
        with target.open("xb") as output:
            while chunk := os.read(descriptor, 65_536):
                copied += len(chunk)
                if copied > _MAX_ARTIFACT_BYTES:
                    raise RootPreparationError("candidate artifact is too large")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != artifact.sha256:
            raise RootPreparationError("candidate artifact SHA-256 differs")
        target.chmod(0o700 if artifact.mode == 0o755 else 0o600)
    except OSError as error:
        raise RootPreparationError("candidate artifact cannot be staged") from error
    finally:
        os.close(descriptor)


def _write_staged_manifest(temporary: Path, contents: bytes) -> None:
    target = temporary / "manifest.json"
    try:
        with target.open("xb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        target.chmod(0o600)
        (temporary / ".nobackup").touch(mode=0o600)
        descriptor = os.open(temporary, _DIRECTORY_FLAGS)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RootPreparationError("staged manifest cannot be written") from error


def stage(
    candidate: Path,
    manifest_sha256: str,
    *,
    destination_root: Path = _ROOT,
    required_uid: int = 0,
    effective_uid: int | None = None,
) -> Path:
    """Atomically publish a verified candidate under the fixed staging root."""
    if (
        os.getuid() != required_uid
        or (os.geteuid() if effective_uid is None else effective_uid) != required_uid
    ):
        raise RootPreparationError("root preparation requires real and effective UID 0")
    staging_directory = _open_staging_root(destination_root, required_uid)
    try:
        candidate_directory = _open_candidate_directory(candidate)
    except BaseException:
        os.close(staging_directory)
        raise
    temporary: Path | None = None
    lock_descriptor = -1
    lock = destination_root / ".publish.lock"
    final = destination_root / manifest_sha256
    try:
        manifest = _validate_candidate(candidate_directory, manifest_sha256)
        try:
            lock_descriptor = os.open(
                lock, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600
            )
        except FileExistsError as error:
            raise RootPreparationError(
                "root staging publication is already running"
            ) from error
        if final.exists() or final.is_symlink():
            raise RootPreparationError(
                "root staging digest already exists; verification is required before reuse"
            )
        temporary = Path(
            tempfile.mkdtemp(prefix=f".{manifest_sha256}.", dir=destination_root)
        )
        for artifact in manifest.artifacts:
            _copy_candidate_artifact(candidate_directory, temporary, artifact)
        _write_staged_manifest(temporary, manifest.contents)
        temporary.replace(final)
        temporary = None
        os.fsync(staging_directory)
        return final
    except OSError as error:
        raise RootPreparationError(
            "root staging directory cannot publish candidate"
        ) from error
    finally:
        if temporary is not None:
            shutil.rmtree(temporary)
        if lock_descriptor >= 0:
            os.close(lock_descriptor)
            lock.unlink()
        os.close(candidate_directory)
        os.close(staging_directory)


def main(argv: Sequence[str] | None = None) -> int:
    """Check or stage only an inactive candidate; lifecycle actions remain inert."""
    parser = argparse.ArgumentParser(prog="omarchy-privilege-root")
    parser.add_argument("--inactive-template", action="store_true")
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in _LIFECYCLE:
        subcommands.add_parser(name)
    for name in ("check", "stage"):
        command = subcommands.add_parser(name)
        command.add_argument("--candidate", type=Path, required=True)
        command.add_argument("--manifest-sha256", required=True)
    arguments = parser.parse_args(argv)
    if arguments.command in _LIFECYCLE:
        if arguments.inactive_template:
            print(
                f"omarchy-privilege-root: inactive template accepts {arguments.command}; no root lifecycle action was performed"
            )
            return 0
        print(
            "omarchy-privilege-root: not installed; lifecycle remains unavailable; no root lifecycle action was performed",
            file=sys.stderr,
        )
        return 2
    try:
        if arguments.command == "check":
            check(arguments.candidate, arguments.manifest_sha256)
            print(
                "omarchy-privilege-root: candidate is inactive; lifecycle remains unavailable"
            )
        else:
            stage(arguments.candidate, arguments.manifest_sha256)
            print(
                "omarchy-privilege-root: candidate staged; lifecycle remains unavailable"
            )
    except RootPreparationError as error:
        print(f"omarchy-privilege-root: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
