#!/usr/bin/python3 -I
"""Freeze fixed Polkit policy sources for review without activating them."""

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
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import TypeIs


_ROOT: Final = Path("/var/lib/omarchy-privilege-staging")
_MACHINES: Final = {
    "main": "omarchy-main",
    "laptop": "omarchy-legion-laptop",
    "basement": "omarchy-basement",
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
_MAX_REPORT_BYTES: Final = 4 * 1024 * 1024
_COPY_CHUNK_BYTES: Final = 65_536


class PolicyPreparationError(ValueError):
    """Policy sources cannot be frozen safely."""


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in _HEX for character in value)


def _is_object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _decode_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyPreparationError("candidate manifest contains duplicate keys")
        result[key] = value
    return result


def _details_match(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) == (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )


def _verify_ancestor_chain(path: Path, required_uid: int) -> None:
    """Require private, non-symlink ancestors before creating or opening children."""
    current = path
    while True:
        try:
            details = current.lstat()
        except OSError as error:
            raise PolicyPreparationError(
                "policy staging ancestor is unavailable"
            ) from error
        mode = stat.S_IMODE(details.st_mode)
        temporary_root = (
            required_uid != 0
            and current == Path("/tmp")
            and details.st_uid == 0
            and mode & stat.S_ISVTX != 0
        )
        system_ancestor = details.st_uid == 0 and mode & 0o022 == 0
        if (
            not stat.S_ISDIR(details.st_mode)
            or current.is_symlink()
            or (mode & 0o022 != 0 and not temporary_root)
            or (
                details.st_uid != required_uid
                and not temporary_root
                and not system_ancestor
            )
        ):
            raise PolicyPreparationError("policy staging ancestor is unsafe")
        if current.parent == current:
            return
        current = current.parent


def _ensure_private_directory(path: Path, required_uid: int) -> None:
    _verify_ancestor_chain(path.parent, required_uid)
    try:
        path.mkdir(mode=0o700, exist_ok=True)
        path.chmod(0o700)
    except OSError as error:
        raise PolicyPreparationError(
            "policy staging directory is unavailable"
        ) from error
    _verify_ancestor_chain(path, required_uid)


def _mark_nobackup(path: Path) -> None:
    marker = path / ".nobackup"
    try:
        descriptor = os.open(
            marker,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
    except FileExistsError:
        try:
            details = marker.lstat()
        except OSError as error:
            raise PolicyPreparationError(
                "policy staging marker is unavailable"
            ) from error
        if (
            marker.is_symlink()
            or not stat.S_ISREG(details.st_mode)
            or stat.S_IMODE(details.st_mode) & 0o022 != 0
        ):
            raise PolicyPreparationError("policy staging marker is unsafe") from None
        return
    except OSError as error:
        raise PolicyPreparationError("policy staging marker is unavailable") from error
    os.close(descriptor)


def _safe_directory(path: Path, required_uid: int) -> os.stat_result | None:
    try:
        details = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise PolicyPreparationError("policy source is unavailable") from error
    if (
        path.is_symlink()
        or not stat.S_ISDIR(details.st_mode)
        or details.st_uid != required_uid
        or stat.S_IMODE(details.st_mode) & 0o022 != 0
    ):
        raise PolicyPreparationError("policy source directory is unsafe")
    return details


def _read_fd(descriptor: int, maximum: int, *, label: str) -> bytes:
    result = bytearray()
    while len(result) <= maximum:
        chunk = os.read(descriptor, _COPY_CHUNK_BYTES)
        if not chunk:
            return bytes(result)
        result.extend(chunk)
    raise PolicyPreparationError(f"{label} is too large")


def _open_regular(
    path: Path, *, maximum: int, label: str
) -> tuple[int, os.stat_result]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise PolicyPreparationError(f"{label} cannot be opened") from error
    details = os.fstat(descriptor)
    if not stat.S_ISREG(details.st_mode) or details.st_size > maximum:
        os.close(descriptor)
        raise PolicyPreparationError(f"{label} is unsafe")
    return descriptor, details


def _copy_file(
    source: Path,
    destination: Path,
    required_uid: int,
    records: list[dict[str, object]],
    relative: str,
    total_bytes: list[int],
) -> None:
    descriptor, before = _open_regular(
        source, maximum=_MAX_REPORT_BYTES, label="policy source file"
    )
    try:
        mode = stat.S_IMODE(before.st_mode)
        if before.st_uid != required_uid or mode & 0o022 != 0:
            raise PolicyPreparationError("policy source file is unsafe")
        contents = _read_fd(descriptor, _MAX_REPORT_BYTES, label="policy source file")
        if not _details_match(before, os.fstat(descriptor)):
            raise PolicyPreparationError("policy source changed during copy")
    finally:
        os.close(descriptor)
    if total_bytes[0] + len(contents) > _MAX_REPORT_BYTES:
        raise PolicyPreparationError("policy sources are too large")
    try:
        content = contents.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PolicyPreparationError("policy source content is not UTF-8") from error
    try:
        with destination.open("xb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        destination.chmod(mode)
        os.chown(destination, -1, before.st_gid)
    except OSError as error:
        raise PolicyPreparationError("policy source cannot be copied") from error
    total_bytes[0] += len(contents)
    records.append(
        {
            "path": relative,
            "sha256": hashlib.sha256(contents).hexdigest(),
            "mode": mode,
            "gid": before.st_gid,
            "content": content,
        }
    )


def _copy_tree(
    source: Path,
    destination: Path,
    required_uid: int,
    records: list[dict[str, object]],
    relative: str,
    total_bytes: list[int],
) -> None:
    details = _safe_directory(source, required_uid)
    if details is None:
        try:
            destination.mkdir(mode=0o700, parents=True)
        except OSError as error:
            raise PolicyPreparationError(
                "policy source destination is unavailable"
            ) from error
        records.append({"path": relative, "absent": True})
        return
    try:
        destination.mkdir(mode=stat.S_IMODE(details.st_mode), parents=True)
        destination.chmod(stat.S_IMODE(details.st_mode))
        os.chown(destination, -1, details.st_gid)
        entries = sorted(source.iterdir(), key=lambda entry: entry.name)
    except OSError as error:
        raise PolicyPreparationError(
            "policy source directory cannot be copied"
        ) from error
    for entry in entries:
        relative_entry = f"{relative}/{entry.name}"
        try:
            entry_details = entry.lstat()
        except OSError as error:
            raise PolicyPreparationError("policy source is unavailable") from error
        if entry.is_symlink():
            raise PolicyPreparationError("policy source contains a symbolic link")
        if stat.S_ISDIR(entry_details.st_mode):
            _copy_tree(
                entry,
                destination / entry.name,
                required_uid,
                records,
                relative_entry,
                total_bytes,
            )
        elif stat.S_ISREG(entry_details.st_mode):
            _copy_file(
                entry,
                destination / entry.name,
                required_uid,
                records,
                relative_entry,
                total_bytes,
            )
        else:
            raise PolicyPreparationError("policy source contains an unsafe entry")


def _load_candidate_measurement(
    root_path: Path, candidate_sha256: str
) -> Callable[[bool], str]:
    candidate = root_path / candidate_sha256
    _verify_ancestor_chain(candidate, 0)
    descriptor, manifest_details = _open_regular(
        candidate / "manifest.json",
        maximum=_MAX_REPORT_BYTES,
        label="candidate manifest",
    )
    try:
        if (
            manifest_details.st_uid != 0
            or stat.S_IMODE(manifest_details.st_mode) & 0o022 != 0
        ):
            raise PolicyPreparationError("candidate manifest is unsafe")
        manifest_bytes = _read_fd(
            descriptor, _MAX_REPORT_BYTES, label="candidate manifest"
        )
        if not _details_match(manifest_details, os.fstat(descriptor)):
            raise PolicyPreparationError("candidate manifest changed during read")
    finally:
        os.close(descriptor)
    if hashlib.sha256(manifest_bytes).hexdigest() != candidate_sha256:
        raise PolicyPreparationError("candidate manifest SHA-256 differs")
    try:
        manifest: object = json.loads(manifest_bytes, object_pairs_hook=_decode_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyPreparationError("candidate manifest is invalid") from error
    if not _is_object(manifest):
        raise PolicyPreparationError("candidate manifest artifacts are invalid")
    artifacts = manifest.get("artifacts")
    if not _is_object(artifacts):
        raise PolicyPreparationError("candidate manifest artifacts are invalid")
    record = artifacts.get("policy_image_preparer")
    if not _is_object(record):
        raise PolicyPreparationError("candidate policy measurer is invalid")
    path = record.get("path")
    digest = record.get("sha256")
    if not isinstance(path, str) or not isinstance(digest, str):
        raise PolicyPreparationError("candidate policy measurer is invalid")
    if path != "native/policy-image-preparer" or not _is_sha256(digest):
        raise PolicyPreparationError("candidate policy measurer is invalid")
    binary = candidate / path
    binary_descriptor, binary_details = _open_regular(
        binary, maximum=_MAX_REPORT_BYTES, label="candidate policy measurer"
    )
    try:
        if (
            binary_details.st_uid != 0
            or stat.S_IMODE(binary_details.st_mode) & 0o022 != 0
        ):
            raise PolicyPreparationError("candidate policy measurer is unsafe")
        binary_bytes = _read_fd(
            binary_descriptor, _MAX_REPORT_BYTES, label="candidate policy measurer"
        )
        if not _details_match(binary_details, os.fstat(binary_descriptor)):
            raise PolicyPreparationError(
                "candidate policy measurer changed during read"
            )
    finally:
        os.close(binary_descriptor)
    if hashlib.sha256(binary_bytes).hexdigest() != digest:
        raise PolicyPreparationError("candidate policy measurer SHA-256 differs")

    def measure(_before: bool) -> str:
        try:
            completed = subprocess.run(
                (str(binary), "measure-sources"),
                check=False,
                env={},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PolicyPreparationError("staged policy measurer failed") from error
        output = completed.stdout
        prefix = b"source_tree_sha256="
        if (
            completed.returncode != 0
            or len(output) != len(prefix) + 65
            or not output.startswith(prefix)
            or not output.endswith(b"\n")
        ):
            raise PolicyPreparationError("staged policy measurement is invalid")
        try:
            value = output[len(prefix) : -1].decode("ascii", errors="strict")
        except UnicodeDecodeError as error:
            raise PolicyPreparationError(
                "staged policy measurement is invalid"
            ) from error
        if not _is_sha256(value):
            raise PolicyPreparationError("staged policy measurement is invalid")
        return value

    return measure


def _fsync_directory(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise PolicyPreparationError(
            "policy staging directory cannot be synchronized"
        ) from error
    try:
        os.fsync(descriptor)
    except OSError as error:
        raise PolicyPreparationError(
            "policy staging directory cannot be synchronized"
        ) from error
    finally:
        os.close(descriptor)


def _acquire_collection_lock(machine_root: Path) -> Path:
    lock = machine_root / ".collect.lock"
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as error:
        raise PolicyPreparationError(
            "another policy collection is in progress"
        ) from error
    except OSError as error:
        raise PolicyPreparationError(
            "policy collection cannot acquire its lock"
        ) from error
    os.close(descriptor)
    return lock


def collect(
    candidate_sha256: str,
    machine: str,
    *,
    root_path: Path = _ROOT,
    required_uid: int = 0,
    hostname: str | None = None,
    sources: Sequence[Path] = _SOURCES,
    measurer: Callable[[bool], str] | None = None,
) -> Path:
    """Collect review evidence only; this never activates or certifies policy."""
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise PolicyPreparationError(
            "policy collection requires real and effective UID 0"
        )
    actual_hostname = os.uname().nodename if hostname is None else hostname
    if not _is_sha256(candidate_sha256) or _MACHINES.get(machine) != actual_hostname:
        raise PolicyPreparationError("candidate or machine hostname is invalid")
    if len(sources) != len(_SOURCES):
        raise PolicyPreparationError("policy source set is invalid")
    _verify_ancestor_chain(root_path, required_uid)
    policy_root = root_path / "policy"
    _ensure_private_directory(policy_root, required_uid)
    _mark_nobackup(policy_root)
    machine_root = policy_root / machine
    _ensure_private_directory(machine_root, required_uid)
    _mark_nobackup(machine_root)
    lock = _acquire_collection_lock(machine_root)
    try:
        measure = (
            _load_candidate_measurement(root_path, candidate_sha256)
            if measurer is None
            else measurer
        )
        before = measure(True)
        if not _is_sha256(before):
            raise PolicyPreparationError("native policy measurement is invalid")
        final = machine_root / before
        if final.exists() or final.is_symlink():
            raise PolicyPreparationError("policy source digest already exists")
        temporary = Path(tempfile.mkdtemp(prefix=f".{before}.", dir=machine_root))
        try:
            temporary.chmod(0o700)
            _mark_nobackup(temporary)
            records: list[dict[str, object]] = []
            total_bytes = [0]
            tree = temporary / "tree"
            for index, source in enumerate(sources):
                _copy_tree(
                    source,
                    tree / str(index),
                    required_uid,
                    records,
                    str(index),
                    total_bytes,
                )
            if measure(False) != before:
                raise PolicyPreparationError("policy sources changed during collection")
            inventory_bytes = (
                json.dumps(
                    {
                        "files": records,
                        "source_tree_sha256": before,
                        "state": "pending-review",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            if len(inventory_bytes) > _MAX_REPORT_BYTES:
                raise PolicyPreparationError("policy inventory is too large")
            inventory = temporary / "inventory.json"
            with inventory.open("xb") as output:
                output.write(inventory_bytes)
                output.flush()
                os.fsync(output.fileno())
            _fsync_directory(tree)
            _fsync_directory(temporary)
            if final.exists() or final.is_symlink():
                raise PolicyPreparationError("policy source digest already exists")
            temporary.replace(final)
            _fsync_directory(machine_root)
        except BaseException:
            shutil.rmtree(temporary)
            raise
        return final / "inventory.json"
    finally:
        lock.unlink()


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prepare-policy")
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("--candidate-sha256", required=True)
    collect_parser.add_argument("--machine", choices=tuple(_MACHINES), required=True)
    parsed = parser.parse_args(arguments)
    try:
        inventory = collect(parsed.candidate_sha256, parsed.machine)
        report = inventory.read_bytes()
        if len(report) > _MAX_REPORT_BYTES:
            raise PolicyPreparationError("policy inventory is too large")
        sys.stdout.buffer.write(report)
    except (OSError, PolicyPreparationError) as error:
        print(f"prepare-policy: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
