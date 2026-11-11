#!/usr/bin/python3 -I
"""Build a reviewed policy image into staging without changing live policy."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import TypeIs


_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
_MACHINES: Final = {
    "main": "omarchy-main",
    "laptop": "omarchy-legion-laptop",
    "basement": "omarchy-basement",
    "asus": "omarchy-asus-l203m",
}
_SOURCES: Final = (
    Path("/etc/polkit-1/actions"),
    Path("/etc/polkit-1/rules.d"),
    Path("/run/polkit-1/actions"),
    Path("/run/polkit-1/rules.d"),
    Path("/usr/local/share/polkit-1/actions"),
    Path("/usr/local/share/polkit-1/rules.d"),
    Path("/usr/share/polkit-1/actions"),
    Path("/usr/share/polkit-1/rules.d"),
)
_HEX: Final = frozenset("0123456789abcdef")
_MAX: Final = 4 * 1024 * 1024
_MAX_NATIVE_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_CHUNK: Final = 65_536


class PolicyImageBuildError(ValueError):
    """A pending policy profile cannot be built safely."""


class ToolBackend(Protocol):
    def run(self, arguments: Sequence[str], *, pass_fds: tuple[int, ...] = ()) -> bytes:
        """Run one fixed image-build command and return its bounded stdout."""
        ...


@dataclass(frozen=True)
class _Review:
    sha256: str
    contents: bytes
    mappings: tuple[tuple[str, str, str], ...]


class _ProductionTools:
    def run(self, arguments: Sequence[str], *, pass_fds: tuple[int, ...] = ()) -> bytes:
        tool_name = Path(arguments[0]).name
        try:
            result = subprocess.run(
                arguments,
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
                pass_fds=pass_fds,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PolicyImageBuildError(f"{tool_name} failed") from error
        if result.returncode != 0 or len(result.stdout) > _MAX:
            diagnostic = "".join(
                character if character.isprintable() else " "
                for character in result.stderr.decode("utf-8", errors="replace")
            )[:512].strip()
            message = f"{tool_name} exited {result.returncode}"
            if diagnostic:
                message += f": {diagnostic}"
            raise PolicyImageBuildError(message)
        return result.stdout


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in _HEX for character in value)


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeIs[list[object]]:
    return isinstance(value, list)


def _decode_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyImageBuildError("JSON contains duplicate keys")
        result[key] = value
    return result


def _read(path: Path, *, label: str) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise PolicyImageBuildError(f"{label} cannot be opened") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_size > _MAX:
            raise PolicyImageBuildError(f"{label} is unsafe")
        result = bytearray()
        while len(result) <= _MAX:
            chunk = os.read(descriptor, _CHUNK)
            if not chunk:
                return bytes(result)
            result.extend(chunk)
        raise PolicyImageBuildError(f"{label} is too large")
    finally:
        os.close(descriptor)


def _secure_chain(path: Path, required_uid: int) -> None:
    current = path
    while True:
        try:
            details = current.lstat()
        except OSError as error:
            raise PolicyImageBuildError("staging ancestor is unavailable") from error
        mode = stat.S_IMODE(details.st_mode)
        temporary_root = (
            required_uid != 0
            and current == Path("/tmp")
            and details.st_uid == 0
            and mode & stat.S_ISVTX != 0
        )
        system_root = details.st_uid == 0 and mode & 0o022 == 0
        if (
            not stat.S_ISDIR(details.st_mode)
            or current.is_symlink()
            or (mode & 0o022 != 0 and not temporary_root)
            or (
                details.st_uid != required_uid
                and not temporary_root
                and not system_root
            )
        ):
            raise PolicyImageBuildError("staging ancestor is unsafe")
        if current.parent == current:
            return
        current = current.parent


def _safe_relative(value: str) -> bool:
    path = Path(value)
    return (
        not path.is_absolute()
        and bool(path.parts)
        and all(part not in {"", ".", ".."} for part in path.parts)
    )


def _verity_block_size(fragment_size: int) -> str:
    if fragment_size not in {1024, 2048, 4096}:
        raise PolicyImageBuildError("image filesystem fragment size is unsupported")
    return f"--block-size={fragment_size}"


def _filesystem_fragment_size(path: Path) -> int:
    try:
        return os.statvfs(path).f_frsize
    except OSError as error:
        raise PolicyImageBuildError(
            "image filesystem fragment size is unavailable"
        ) from error


def _safe_enrollment_value(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return "|" not in value and value.isprintable()


def _review(path: Path, expected: str, inventory: str, source: str) -> _Review:
    contents = _read(path, label="review evidence")
    if _sha256(contents) != expected:
        raise PolicyImageBuildError("review evidence SHA-256 differs")
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyImageBuildError("review evidence is invalid") from error
    required = {
        "version",
        "inventory_sha256",
        "source_tree_sha256",
        "complete_dependency_review",
        "no_retained_authorization",
        "reviewed_mappings",
    }
    if (
        not _is_object(value)
        or set(value) != required
        or type(value.get("version")) is not int
        or value.get("version") != 1
        or value.get("inventory_sha256") != inventory
        or value.get("source_tree_sha256") != source
        or value.get("complete_dependency_review") is not True
        or value.get("no_retained_authorization") is not True
    ):
        raise PolicyImageBuildError("review evidence does not bind the frozen source")
    raw_mappings = value.get("reviewed_mappings")
    if not _is_list(raw_mappings) or not raw_mappings:
        raise PolicyImageBuildError("review mappings are invalid")
    mappings: list[tuple[str, str, str]] = []
    for item in raw_mappings:
        if not _is_object(item) or set(item) != {
            "executable_path",
            "action_id",
            "argv1",
        }:
            raise PolicyImageBuildError("review mapping is invalid")
        executable = item.get("executable_path")
        action = item.get("action_id")
        argv1 = item.get("argv1")
        executable_path = Path(executable) if isinstance(executable, str) else Path()
        if (
            not isinstance(executable, str)
            or not executable_path.is_absolute()
            or executable_path
            != executable_path.resolve().parent / executable_path.name
            or not isinstance(action, str)
            or action != "org.freedesktop.policykit.exec"
            or not isinstance(argv1, str)
            or not argv1
            or not _safe_enrollment_value(executable)
            or not _safe_enrollment_value(argv1)
        ):
            raise PolicyImageBuildError("review mapping is invalid")
        mappings.append((executable, action, argv1))
    mappings.sort()
    if len(mappings) != len({(item[0], item[2]) for item in mappings}):
        raise PolicyImageBuildError("review mappings are duplicated")
    return _Review(sha256=expected, contents=contents, mappings=tuple(mappings))


def _staged_native(root: Path, candidate_sha256: str, required_uid: int) -> int:
    candidate = root / candidate_sha256
    _secure_chain(candidate, required_uid)
    manifest_bytes = _read(candidate / "manifest.json", label="candidate manifest")
    if _sha256(manifest_bytes) != candidate_sha256:
        raise PolicyImageBuildError("candidate manifest SHA-256 differs")
    try:
        manifest: object = json.loads(manifest_bytes, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyImageBuildError("candidate manifest is invalid") from error
    if not _is_object(manifest):
        raise PolicyImageBuildError("candidate manifest is invalid")
    artifacts = manifest.get("artifacts")
    if not _is_object(artifacts):
        raise PolicyImageBuildError("candidate manifest is invalid")
    record = artifacts.get("policy_image_preparer")
    if not _is_object(record):
        raise PolicyImageBuildError("candidate native preparer is invalid")
    if record.get("path") != "native/policy-image-preparer":
        raise PolicyImageBuildError("candidate native preparer is invalid")
    digest = record.get("sha256")
    if not isinstance(digest, str) or not _is_sha256(digest):
        raise PolicyImageBuildError("candidate native preparer is invalid")
    binary = candidate / "native/policy-image-preparer"
    _secure_chain(binary.parent, required_uid)
    try:
        descriptor = os.open(binary, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise PolicyImageBuildError(
            "candidate native preparer is unavailable"
        ) from error
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_size > _MAX_NATIVE_EXECUTABLE_BYTES
            or details.st_uid != required_uid
            or stat.S_IMODE(details.st_mode) & 0o022 != 0
        ):
            raise PolicyImageBuildError("candidate native preparer is unsafe")
        observed_size = 0
        observed_digest = hashlib.sha256()
        while observed_size <= _MAX_NATIVE_EXECUTABLE_BYTES:
            chunk = os.read(descriptor, _CHUNK)
            if not chunk:
                break
            observed_size += len(chunk)
            observed_digest.update(chunk)
        if observed_size > _MAX_NATIVE_EXECUTABLE_BYTES:
            raise PolicyImageBuildError("candidate native preparer is unsafe")
        after = os.fstat(descriptor)
        if (
            details.st_dev,
            details.st_ino,
            details.st_size,
            details.st_mtime_ns,
            details.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise PolicyImageBuildError("candidate native preparer changed during read")
        if observed_digest.hexdigest() != digest:
            raise PolicyImageBuildError(
                "candidate native preparer differs from manifest"
            )
        os.lseek(descriptor, 0, os.SEEK_SET)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _inventory(path: Path, source: str) -> tuple[str, list[dict[str, object]]]:
    contents = _read(path, label="frozen inventory")
    digest = _sha256(contents)
    try:
        value: object = json.loads(contents, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyImageBuildError("frozen inventory is invalid") from error
    if (
        not _is_object(value)
        or set(value) != {"files", "source_tree_sha256", "state"}
        or value.get("state") != "pending-review"
        or value.get("source_tree_sha256") != source
    ):
        raise PolicyImageBuildError("frozen inventory is invalid")
    files = value.get("files")
    if not _is_list(files):
        raise PolicyImageBuildError("frozen inventory files are invalid")
    records: list[dict[str, object]] = []
    for record in files:
        if not _is_object(record):
            raise PolicyImageBuildError("frozen inventory file is invalid")
        records.append(record)
    return digest, records


def _safe_directory(path: Path, required_uid: int) -> os.stat_result:
    try:
        details = path.lstat()
    except OSError as error:
        raise PolicyImageBuildError("frozen source directory is unavailable") from error
    if (
        path.is_symlink()
        or not stat.S_ISDIR(details.st_mode)
        or details.st_uid != required_uid
        or stat.S_IMODE(details.st_mode) & 0o022 != 0
    ):
        raise PolicyImageBuildError("frozen source directory is unsafe")
    return details


def _make_scaffold(image_root: Path, source: Path) -> None:
    current = image_root
    for component in source.relative_to("/").parts[:-1]:
        current /= component
        current.mkdir(mode=0o755, exist_ok=True)
        current.chmod(0o755)


def _copy_frozen(
    tree: Path, image_root: Path, records: list[dict[str, object]], required_uid: int
) -> None:
    expected_files: dict[str, dict[str, object]] = {}
    absent: set[int] = set()
    for record in records:
        relative = record.get("path")
        if not isinstance(relative, str) or not _safe_relative(relative):
            raise PolicyImageBuildError("frozen inventory file path is invalid")
        index_text, _, remainder = relative.partition("/")
        if not index_text.isdigit() or int(index_text) >= len(_SOURCES):
            raise PolicyImageBuildError("frozen inventory file path is invalid")
        if record.get("absent") is True:
            if remainder:
                raise PolicyImageBuildError("frozen absent source is invalid")
            absent.add(int(index_text))
        else:
            expected_files[relative] = record

    def copy_directory(source: Path, destination: Path, *, relative: str) -> None:
        details = _safe_directory(source, required_uid)
        destination.mkdir(mode=stat.S_IMODE(details.st_mode), exist_ok=True)
        destination.chmod(stat.S_IMODE(details.st_mode))
        os.chown(destination, -1, details.st_gid)
        for entry in sorted(source.iterdir(), key=lambda item: item.name):
            entry_relative = f"{relative}/{entry.name}"
            if entry.is_symlink():
                raise PolicyImageBuildError("frozen tree contains a symbolic link")
            entry_details = entry.lstat()
            target = destination / entry.name
            if stat.S_ISDIR(entry_details.st_mode):
                copy_directory(entry, target, relative=entry_relative)
                continue
            record = expected_files.get(entry_relative)
            if record is None or not stat.S_ISREG(entry_details.st_mode):
                raise PolicyImageBuildError("frozen tree contains an unsafe extra file")
            digest, mode, gid, content = (
                record.get("sha256"),
                record.get("mode"),
                record.get("gid"),
                record.get("content"),
            )
            if (
                not isinstance(digest, str)
                or not _is_sha256(digest)
                or type(mode) is not int
                or type(gid) is not int
                or not isinstance(content, str)
            ):
                raise PolicyImageBuildError("frozen inventory file is invalid")
            actual = _read(entry, label="frozen policy source")
            if (
                entry_details.st_uid != required_uid
                or stat.S_IMODE(entry_details.st_mode) != mode
                or entry_details.st_gid != gid
                or _sha256(actual) != digest
                or actual.decode("utf-8") != content
            ):
                raise PolicyImageBuildError(
                    "frozen policy source differs from inventory"
                )
            with target.open("xb") as output:
                output.write(actual)
            target.chmod(mode)
            os.chown(target, -1, gid)
            del expected_files[entry_relative]

    image_root.mkdir(mode=0o700)
    for index, source_path in enumerate(_SOURCES):
        _make_scaffold(image_root, source_path)
        frozen_source = tree / str(index)
        destination = image_root / source_path.relative_to("/")
        if index in absent:
            details = _safe_directory(frozen_source, required_uid)
            if any(frozen_source.iterdir()):
                raise PolicyImageBuildError("frozen absent source is not empty")
            destination.mkdir(mode=0o755, exist_ok=True)
            destination.chmod(0o755)
            os.chown(destination, -1, details.st_gid)
        else:
            copy_directory(frozen_source, destination, relative=str(index))
    if expected_files:
        raise PolicyImageBuildError("frozen inventory file is absent from tree")


def _parse_profile(
    output: bytes, source: str, *, expected_state: str = "verified"
) -> dict[str, str]:
    try:
        text = output.decode("ascii")
    except UnicodeDecodeError as error:
        raise PolicyImageBuildError("native profile output is invalid") from error
    parts = text.removesuffix("\n").split(" ")
    values: dict[str, str] = {}
    for part in parts:
        key, separator, value = part.partition("=")
        if not separator or key in values:
            raise PolicyImageBuildError("native profile output is invalid")
        values[key] = value
    if (
        set(values)
        != {
            "profile",
            "profile_id",
            "source_tree_sha256",
            "image_sha256",
            "verity_sha256",
        }
        or values["profile"] != expected_state
        or values["source_tree_sha256"] != source
        or not _is_sha256(values["image_sha256"])
        or not _is_sha256(values["verity_sha256"])
        or len(values["profile_id"]) != 128
        or any(character not in _HEX for character in values["profile_id"])
    ):
        raise PolicyImageBuildError("native profile output is invalid")
    return values


def _fsync_directory(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise PolicyImageBuildError(
            "profile staging directory cannot be synchronized"
        ) from error
    try:
        os.fsync(descriptor)
    except OSError as error:
        raise PolicyImageBuildError(
            "profile staging directory cannot be synchronized"
        ) from error
    finally:
        os.close(descriptor)


def build(
    candidate_sha256: str,
    source_sha256: str,
    review_sha256: str,
    machine: str,
    *,
    root_path: Path = _ROOT,
    required_uid: int = 0,
    hostname: str | None = None,
    tools: ToolBackend | None = None,
    directory_fsync: Callable[[Path], None] | None = None,
    filesystem_fragment_size: Callable[[Path], int] | None = None,
    source_preview: bool = False,
) -> Path:
    """Build a pending profile only; it does not mount, activate, or restart policy."""
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise PolicyImageBuildError(
            "policy image build requires real and effective UID 0"
        )
    if (
        not _is_sha256(candidate_sha256)
        or not _is_sha256(source_sha256)
        or not _is_sha256(review_sha256)
        or _MACHINES.get(machine)
        != (os.uname().nodename if hostname is None else hostname)
    ):
        raise PolicyImageBuildError("policy image build inputs are invalid")
    _secure_chain(root_path, required_uid)
    frozen = root_path / "policy" / machine / source_sha256
    inventory_sha256, records = _inventory(frozen / "inventory.json", source_sha256)
    review = _review(
        root_path / "policy-reviews" / machine / f"{review_sha256}.json",
        review_sha256,
        inventory_sha256,
        source_sha256,
    )
    runner = _ProductionTools() if tools is None else tools
    synchronize = _fsync_directory if directory_fsync is None else directory_fsync
    fragment_size = (
        _filesystem_fragment_size
        if filesystem_fragment_size is None
        else filesystem_fragment_size
    )
    profiles = root_path / "profiles" / machine
    profiles.mkdir(mode=0o700, parents=True, exist_ok=True)
    final = profiles / f"{source_sha256}-{review_sha256}"
    if final.exists() or final.is_symlink():
        raise PolicyImageBuildError("pending profile already exists")
    temporary: Path | None = Path(tempfile.mkdtemp(prefix=".profile.", dir=profiles))
    try:
        temporary.chmod(0o700)
        (temporary / ".nobackup").touch(mode=0o600)
        image_root = temporary / "image-root"
        _copy_frozen(frozen / "tree", image_root, records, required_uid)
        image = temporary / "policy.squashfs"
        runner.run(
            (
                "/usr/bin/mksquashfs",
                str(image_root),
                str(image),
                "-noappend",
                "-processors",
                "2",
            )
        )
        image.chmod(0o444)
        runner.run(
            (
                "/usr/bin/fsverity",
                "enable",
                _verity_block_size(fragment_size(image)),
                str(image),
            )
        )
        runner.run(("/usr/bin/fsverity", "measure", str(image)))
        enrollment = temporary / "policy.enrollment"
        enrollment_bytes = (
            "version=1\nsource_tree_sha256="
            + source_sha256
            + "\nreview_evidence_sha256="
            + review.sha256
            + "\n"
            + "".join(
                "mapping=" + "|".join(mapping) + "\n" for mapping in review.mappings
            )
        ).encode("utf-8")
        enrollment.write_bytes(enrollment_bytes)
        enrollment.chmod(0o600)
        review_path = temporary / "policy.review"
        review_path.write_bytes(review.contents)
        review_path.chmod(0o600)
        native_descriptor = _staged_native(root_path, candidate_sha256, required_uid)
        try:
            native_output = runner.run(
                (
                    f"/proc/self/fd/{native_descriptor}",
                    "inspect-image" if source_preview else "inspect",
                    str(image),
                    str(enrollment),
                    str(review_path),
                ),
                pass_fds=(native_descriptor,),
            )
        finally:
            os.close(native_descriptor)
        profile = _parse_profile(
            native_output,
            source_sha256,
            expected_state="inspected" if source_preview else "verified",
        )
        manifest = {
            "state": "pending-activation",
            "inventory_sha256": inventory_sha256,
            "source_tree_sha256": source_sha256,
            "review_sha256": review.sha256,
            "profile": profile,
        }
        (temporary / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        synchronize(temporary)
        if final.exists() or final.is_symlink():
            raise PolicyImageBuildError("pending profile already exists")
        temporary.replace(final)
        temporary = None
        synchronize(profiles)
    except BaseException as error:
        if temporary is not None:
            try:
                shutil.rmtree(temporary)
            except OSError as cleanup_error:
                error.add_note(f"temporary profile cleanup failed: {cleanup_error}")
        raise
    return final / "manifest.json"


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build-policy-image")
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--machine", choices=tuple(_MACHINES), required=True)
    parser.add_argument("--source-preview", action="store_true")
    parsed = parser.parse_args(arguments)
    try:
        print(
            build(
                parsed.candidate_sha256,
                parsed.source_sha256,
                parsed.review_sha256,
                parsed.machine,
                source_preview=parsed.source_preview,
            ).read_text(),
            end="",
        )
    except (OSError, PolicyImageBuildError) as error:
        print(f"build-policy-image: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
