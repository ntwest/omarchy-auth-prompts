#!/usr/bin/python3 -I
"""Freeze fixed Polkit policy sources for review without activating them."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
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
# Activation bind-mounts the reviewed snapshot over every source path; systemd creates a missing
# persistent target on the host, which would change the measured tree after the first activation.
_PERSISTENT_MOUNT_TARGETS: Final = tuple(
    source for source in _SOURCES if not source.is_relative_to("/run")
)
_HEX: Final = frozenset("0123456789abcdef")
_MAX_REPORT_BYTES: Final = 4 * 1024 * 1024
_MAX_NATIVE_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_COPY_CHUNK_BYTES: Final = 65_536
_RECOVERY_POLICY_ROLE: Final = "root_recovery_policy"
_RECOVERY_POLICY_PATH: Final = "packaging/org.omarchy.privilege.recovery.policy"
_RECOVERY_POLICY_NAME: Final = "org.omarchy.privilege.recovery.policy"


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


def _candidate_manifest(
    root_path: Path, candidate_sha256: str, required_uid: int
) -> tuple[Path, dict[str, object]]:
    if not _is_sha256(candidate_sha256):
        raise PolicyPreparationError("candidate digest is invalid")
    candidate = root_path / candidate_sha256
    _verify_ancestor_chain(candidate, required_uid)
    descriptor, manifest_details = _open_regular(
        candidate / "manifest.json",
        maximum=_MAX_REPORT_BYTES,
        label="candidate manifest",
    )
    try:
        if (
            manifest_details.st_uid != required_uid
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
    if not _is_object(manifest) or not _is_object(manifest.get("artifacts")):
        raise PolicyPreparationError("candidate manifest artifacts are invalid")
    return candidate, manifest


def _candidate_artifact(
    candidate: Path,
    manifest: dict[str, object],
    *,
    role: str,
    path: str,
    required_uid: int,
    label: str,
    maximum: int = _MAX_REPORT_BYTES,
) -> tuple[bytes, int, int]:
    artifacts = manifest["artifacts"]
    if not _is_object(artifacts) or not _is_object(artifacts.get(role)):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    record = artifacts[role]
    if not _is_object(record):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    candidate_path = record.get("path")
    digest = record.get("sha256")
    if candidate_path != path or not isinstance(digest, str) or not _is_sha256(digest):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    artifact = candidate / path
    _verify_ancestor_chain(artifact.parent, required_uid)
    descriptor, details = _open_regular(artifact, maximum=maximum, label=label)
    try:
        if details.st_uid != required_uid or stat.S_IMODE(details.st_mode) & 0o022 != 0:
            raise PolicyPreparationError(f"candidate {label} is unsafe")
        contents = _read_fd(descriptor, maximum, label=label)
        if not _details_match(details, os.fstat(descriptor)):
            raise PolicyPreparationError(f"candidate {label} changed during read")
    finally:
        os.close(descriptor)
    if hashlib.sha256(contents).hexdigest() != digest:
        raise PolicyPreparationError(f"candidate {label} SHA-256 differs")
    return contents, stat.S_IMODE(details.st_mode), details.st_gid


def _candidate_native_measurer_descriptor(
    candidate: Path,
    manifest: dict[str, object],
    *,
    required_uid: int,
    label: str,
) -> int:
    artifacts = manifest["artifacts"]
    if not _is_object(artifacts) or not _is_object(
        artifacts.get("policy_image_preparer")
    ):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    record = artifacts["policy_image_preparer"]
    if not _is_object(record):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    path = record.get("path")
    digest = record.get("sha256")
    if (
        path != "native/policy-image-preparer"
        or not isinstance(digest, str)
        or not _is_sha256(digest)
    ):
        raise PolicyPreparationError(f"candidate {label} is invalid")
    binary = candidate / "native/policy-image-preparer"
    _verify_ancestor_chain(binary.parent, required_uid)
    descriptor, details = _open_regular(
        binary, maximum=_MAX_NATIVE_EXECUTABLE_BYTES, label=label
    )
    try:
        if details.st_uid != required_uid or stat.S_IMODE(details.st_mode) & 0o022 != 0:
            raise PolicyPreparationError(f"candidate {label} is unsafe")
        contents = _read_fd(descriptor, _MAX_NATIVE_EXECUTABLE_BYTES, label=label)
        if not _details_match(details, os.fstat(descriptor)):
            raise PolicyPreparationError(f"candidate {label} changed during read")
        if hashlib.sha256(contents).hexdigest() != digest:
            raise PolicyPreparationError(f"candidate {label} SHA-256 differs")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _run_candidate_measurer(
    descriptor: int,
    arguments: tuple[str, ...],
    *,
    failure_label: str,
    invalid_label: str,
) -> str:
    try:
        completed = subprocess.run(
            (f"/proc/self/fd/{descriptor}", *arguments),
            check=False,
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            pass_fds=(descriptor,),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PolicyPreparationError(failure_label) from error
    output = completed.stdout
    prefix = b"source_tree_sha256="
    if (
        completed.returncode != 0
        or len(output) != len(prefix) + 65
        or not output.startswith(prefix)
        or not output.endswith(b"\n")
    ):
        raise PolicyPreparationError(invalid_label)
    try:
        result = output[len(prefix) : -1].decode("ascii", errors="strict")
    except UnicodeDecodeError as error:
        raise PolicyPreparationError(invalid_label) from error
    if not _is_sha256(result):
        raise PolicyPreparationError(invalid_label)
    return result


def _load_candidate_measurement(
    root_path: Path, candidate_sha256: str, *, required_uid: int = 0
) -> Callable[[bool], str]:
    candidate, manifest = _candidate_manifest(root_path, candidate_sha256, required_uid)

    def measure(_before: bool) -> str:
        descriptor = _candidate_native_measurer_descriptor(
            candidate,
            manifest,
            required_uid=required_uid,
            label="policy measurer",
        )
        try:
            return _run_candidate_measurer(
                descriptor,
                ("measure-sources",),
                failure_label="staged policy measurer failed",
                invalid_label="staged policy measurement is invalid",
            )
        finally:
            os.close(descriptor)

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
    reuse_existing: bool = False,
) -> Path:
    """Collect review evidence only; this never activates or certifies policy.

    The frozen tree is named by its measured digest. With reuse_existing, an already frozen
    tree of that digest is returned unchanged, so a repeated refresh of unchanged sources
    needs no new freeze.
    """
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
            _load_candidate_measurement(
                root_path, candidate_sha256, required_uid=required_uid
            )
            if measurer is None
            else measurer
        )
        before = measure(True)
        if not _is_sha256(before):
            raise PolicyPreparationError("native policy measurement is invalid")
        final = machine_root / before
        if reuse_existing and (final / "inventory.json").is_file():
            return final / "inventory.json"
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


def _preview_measurement(
    root_path: Path,
    candidate_sha256: str,
    machine: str,
    snapshot_id: str,
    *,
    required_uid: int,
) -> str:
    candidate, manifest = _candidate_manifest(root_path, candidate_sha256, required_uid)
    descriptor = _candidate_native_measurer_descriptor(
        candidate,
        manifest,
        required_uid=required_uid,
        label="policy preview measurer",
    )
    try:
        return _run_candidate_measurer(
            descriptor,
            ("measure-staged-sources", candidate_sha256, machine, snapshot_id),
            failure_label="staged preview measurement failed",
            invalid_label="staged preview measurement is invalid",
        )
    finally:
        os.close(descriptor)


def _write_preview_recovery_policy(
    tree: Path,
    contents: bytes,
    mode: int,
    gid: int,
    *,
    required_uid: int,
) -> None:
    directory = tree / "6"
    if _safe_directory(directory, required_uid) is None:
        try:
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
        except OSError as error:
            raise PolicyPreparationError(
                "preview action directory cannot be created"
            ) from error
    destination = directory / _RECOVERY_POLICY_NAME
    try:
        details = destination.lstat()
    except FileNotFoundError:
        details = None
    except OSError as error:
        raise PolicyPreparationError(
            "preview recovery policy is unavailable"
        ) from error
    if details is not None:
        if (
            destination.is_symlink()
            or not stat.S_ISREG(details.st_mode)
            or details.st_uid != required_uid
            or stat.S_IMODE(details.st_mode) & 0o022 != 0
        ):
            raise PolicyPreparationError("preview recovery policy is unsafe")
        try:
            destination.unlink()
        except OSError as error:
            raise PolicyPreparationError(
                "preview recovery policy cannot be replaced"
            ) from error
    try:
        descriptor = os.open(
            destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode
        )
    except OSError as error:
        raise PolicyPreparationError(
            "preview recovery policy cannot be written"
        ) from error
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        destination.chmod(mode)
        os.chown(destination, required_uid, gid)
    except OSError as error:
        raise PolicyPreparationError(
            "preview recovery policy cannot be written"
        ) from error
    _fsync_directory(directory)


def _remove_preview(path: Path, *, required_uid: int) -> None:
    _verify_ancestor_chain(path, required_uid)
    try:
        shutil.rmtree(path)
    except OSError as error:
        raise PolicyPreparationError("policy preview cannot be removed") from error
    _fsync_directory(path.parent)


def collect_preview(
    candidate_sha256: str,
    machine: str,
    *,
    root_path: Path = _ROOT,
    required_uid: int = 0,
    hostname: str | None = None,
    sources: Sequence[Path] = _SOURCES,
    live_measurer: Callable[[bool], str] | None = None,
    staged_measurer: Callable[[str, str, str], str] | None = None,
    snapshot_id: str | None = None,
) -> Path:
    """Freeze a candidate recovery-policy preview without changing live policy."""
    if os.getuid() != required_uid or os.geteuid() != required_uid:
        raise PolicyPreparationError(
            "policy preview collection requires real and effective UID 0"
        )
    actual_hostname = os.uname().nodename if hostname is None else hostname
    if (
        not _is_sha256(candidate_sha256)
        or _MACHINES.get(machine) != actual_hostname
        or len(sources) != len(_SOURCES)
    ):
        raise PolicyPreparationError(
            "candidate, machine, or policy source set is invalid"
        )
    identifier = secrets.token_hex(32) if snapshot_id is None else snapshot_id
    if not _is_sha256(identifier):
        raise PolicyPreparationError("policy preview identifier is invalid")
    _verify_ancestor_chain(root_path, required_uid)
    candidate, manifest = _candidate_manifest(root_path, candidate_sha256, required_uid)
    recovery, recovery_mode, recovery_gid = _candidate_artifact(
        candidate,
        manifest,
        role=_RECOVERY_POLICY_ROLE,
        path=_RECOVERY_POLICY_PATH,
        required_uid=required_uid,
        label="recovery policy",
    )
    measure_live = (
        _load_candidate_measurement(
            root_path, candidate_sha256, required_uid=required_uid
        )
        if live_measurer is None
        else live_measurer
    )
    initial = measure_live(True)
    if not _is_sha256(initial):
        raise PolicyPreparationError("live policy measurement is invalid")
    preview_root = root_path / "policy-previews"
    _ensure_private_directory(preview_root, required_uid)
    _mark_nobackup(preview_root)
    machine_root = preview_root / machine
    _ensure_private_directory(machine_root, required_uid)
    _mark_nobackup(machine_root)
    final = machine_root / identifier
    if final.exists() or final.is_symlink():
        raise PolicyPreparationError("policy preview identifier already exists")
    temporary = Path(tempfile.mkdtemp(prefix=f".{identifier}.", dir=machine_root))
    try:
        temporary.chmod(0o700)
        _mark_nobackup(temporary)
        tree = temporary / "tree"
        _ensure_private_directory(tree, required_uid)
        total_bytes = [0]
        for index, source in enumerate(sources):
            if _safe_directory(source, required_uid) is not None:
                _copy_tree(
                    source, tree / str(index), required_uid, [], str(index), total_bytes
                )
        _write_preview_recovery_policy(
            tree,
            recovery,
            recovery_mode,
            recovery_gid,
            required_uid=required_uid,
        )
        if measure_live(False) != initial:
            raise PolicyPreparationError(
                "policy sources changed during preview collection"
            )
        _fsync_directory(tree)
        _fsync_directory(temporary)
        temporary.replace(final)
        _fsync_directory(machine_root)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    try:
        if staged_measurer is None:

            def measure_staged(
                supplied_candidate: str,
                supplied_machine: str,
                supplied_snapshot: str,
                /,
            ) -> str:
                return _preview_measurement(
                    root_path,
                    supplied_candidate,
                    supplied_machine,
                    supplied_snapshot,
                    required_uid=required_uid,
                )

        else:
            measure_staged = staged_measurer
        source_sha256 = measure_staged(candidate_sha256, machine, identifier)
        if not _is_sha256(source_sha256):
            raise PolicyPreparationError("staged preview measurement is invalid")
        inventory = collect(
            candidate_sha256,
            machine,
            root_path=root_path,
            required_uid=required_uid,
            hostname=actual_hostname,
            sources=tuple(
                final / "tree" / str(index) for index in range(len(_SOURCES))
            ),
            measurer=lambda _before: source_sha256,
            reuse_existing=True,
        )
    finally:
        _remove_preview(final, required_uid=required_uid)
    return inventory


def ensure_persistent_mount_targets(
    targets: Sequence[Path] = _PERSISTENT_MOUNT_TARGETS,
    *,
    required_uid: int = 0,
    boundary: Path = Path("/"),
) -> None:
    """Create the empty mount targets activation would create, before anything is measured.

    Only the command-line entry runs this, so both collect commands may create these empty
    directories on the host; Python callers of collect() and collect_preview() must call it
    first or measure a tree that the first activation will change.

    Only missing directories are created, root-owned 0755; every existing component must be a
    real directory owned by the required user and not writable by group or others.
    """

    def require_safe_chain(path: Path) -> None:
        for component in (path, *path.parents):
            if component == boundary:
                return
            try:
                details = component.lstat()
            except OSError as error:
                raise PolicyPreparationError(
                    "policy mount target is unavailable"
                ) from error
            if (
                not stat.S_ISDIR(details.st_mode)
                or details.st_uid != required_uid
                or details.st_mode & 0o022
            ):
                raise PolicyPreparationError("policy mount target is unsafe")

    for target in targets:
        missing: list[Path] = []
        current = target
        while not current.exists() and not current.is_symlink():
            missing.append(current)
            current = current.parent
        require_safe_chain(current)
        for directory in reversed(missing):
            try:
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
            except OSError as error:
                raise PolicyPreparationError(
                    "policy mount target cannot be created"
                ) from error
        require_safe_chain(target)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prepare-policy")
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("--candidate-sha256", required=True)
    collect_parser.add_argument("--machine", choices=tuple(_MACHINES), required=True)
    preview_parser = commands.add_parser("collect-preview")
    preview_parser.add_argument("--candidate-sha256", required=True)
    preview_parser.add_argument("--machine", choices=tuple(_MACHINES), required=True)
    parsed = parser.parse_args(arguments)
    try:
        ensure_persistent_mount_targets()
        inventory = (
            collect_preview(parsed.candidate_sha256, parsed.machine)
            if parsed.command == "collect-preview"
            else collect(parsed.candidate_sha256, parsed.machine)
        )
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
