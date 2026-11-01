#!/usr/bin/python3 -I
"""Root-only witness for the fixed direct-queued output fixture.

The guest captures this witness before enrollment, then the root coordinator
re-observes the same fixture before accepting the output result.  The module
uses only the standard library and exposes no caller-selected paths.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal, NoReturn, TypeGuard

_FIXTURE_DIRECTORY: Final = Path("/root/omarchy-privilege-output-proof")
_SNAPSHOT_PATH: Final = Path("/run/omarchy-privilege-lab-direct-output-fixture-v1")
_PRESENT_NAME: Final = "present"
_ABSENT_NAME: Final = "absent"
_PRESENT_CONTENTS: Final = b"direct queued output proof\n"
_EXPECTED_UID: Final = 0
_EXPECTED_GID: Final = 0
_MAXIMUM_FILE_BYTES: Final = 4_096
_MAXIMUM_SNAPSHOT_BYTES: Final = 8_192
_SNAPSHOT_VERSION: Final = 1
_SHA256_HEX: Final = re.compile(r"[0-9a-f]{64}")


class OutputFixtureError(RuntimeError):
    """The root-only output fixture cannot be retained as trustworthy evidence."""


@dataclass(frozen=True, slots=True)
class FixtureNode:
    """One root-observed directory or file inode with its immutable metadata."""

    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    nlink: int
    size: int
    mtime_ns: int
    ctime_ns: int


@dataclass(frozen=True, slots=True)
class PresentFixtureNode:
    """The exact regular ``present`` inode and its consumed byte hash."""

    node: FixtureNode
    sha256: str


@dataclass(frozen=True, slots=True)
class OutputFixtureSnapshot:
    """One complete read-only fixture observation at a monotonic instant."""

    captured_monotonic_ns: int
    directory: FixtureNode
    present: PresentFixtureNode
    absent: Literal["enoent"]


@dataclass(frozen=True, slots=True)
class OutputFixtureObservation:
    """A canonical root snapshot plus the exact bytes that encoded it."""

    snapshot: OutputFixtureSnapshot
    raw_bytes: bytes
    raw_sha256: str


def _refuse(message: str) -> NoReturn:
    raise OutputFixtureError(message)


def _json_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _require_root() -> None:
    if os.geteuid() != _EXPECTED_UID:
        _refuse("output fixture witness requires root")


def _checked_positive(value: object, *, field: str) -> int:
    if type(value) is not int or value <= 0:
        _refuse(f"output fixture {field} is invalid")
    return value


def _checked_nonnegative(value: object, *, field: str) -> int:
    if type(value) is not int or value < 0:
        _refuse(f"output fixture {field} is invalid")
    return value


def _checked_sha256(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _SHA256_HEX.fullmatch(value) is None:
        _refuse(f"output fixture {field} is invalid")
    return value


def _node_from_stat(details: os.stat_result) -> FixtureNode:
    return FixtureNode(
        device=details.st_dev,
        inode=details.st_ino,
        uid=details.st_uid,
        gid=details.st_gid,
        mode=stat.S_IMODE(details.st_mode),
        nlink=details.st_nlink,
        size=details.st_size,
        mtime_ns=details.st_mtime_ns,
        ctime_ns=details.st_ctime_ns,
    )


def _validate_directory(details: os.stat_result) -> FixtureNode:
    node = _node_from_stat(details)
    if (
        not stat.S_ISDIR(details.st_mode)
        or node.uid != _EXPECTED_UID
        or node.gid != _EXPECTED_GID
        or node.mode != 0o700
        or node.device <= 0
        or node.inode <= 0
        or node.nlink <= 0
        or node.size < 0
    ):
        _refuse("output fixture directory is unsafe")
    return node


def _validate_present_stat(details: os.stat_result) -> FixtureNode:
    node = _node_from_stat(details)
    if (
        not stat.S_ISREG(details.st_mode)
        or node.uid != _EXPECTED_UID
        or node.gid != _EXPECTED_GID
        or node.mode != 0o600
        or node.nlink != 1
        or node.device <= 0
        or node.inode <= 0
        or node.size < 1
        or node.size > _MAXIMUM_FILE_BYTES
    ):
        _refuse("output fixture present file is unsafe")
    return node


def _open_directory(path: Path) -> int:
    try:
        parent = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise OutputFixtureError("output fixture parent is unavailable") from error
    try:
        try:
            descriptor = os.open(
                path.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=parent,
            )
        except OSError as error:
            raise OutputFixtureError(
                "output fixture directory is unavailable"
            ) from error
    finally:
        os.close(parent)
    return descriptor


def _read_bounded(descriptor: int, *, maximum_size: int, label: str) -> bytes:
    chunks: list[bytes] = []
    remaining = maximum_size + 1
    while remaining > 0:
        try:
            chunk = os.read(descriptor, remaining)
        except OSError as error:
            raise OutputFixtureError(
                f"output fixture {label} cannot be read"
            ) from error
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    contents = b"".join(chunks)
    if len(contents) > maximum_size:
        _refuse(f"output fixture {label} is oversized")
    return contents


def _observe_present(directory: int) -> PresentFixtureNode:
    try:
        descriptor = os.open(
            _PRESENT_NAME,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    except OSError as error:
        raise OutputFixtureError(
            "output fixture present file is unavailable"
        ) from error
    try:
        before = os.fstat(descriptor)
        node = _validate_present_stat(before)
        contents = _read_bounded(
            descriptor, maximum_size=_MAXIMUM_FILE_BYTES, label="present file"
        )
        after = os.fstat(descriptor)
    except OSError as error:
        raise OutputFixtureError(
            "output fixture present file cannot be observed"
        ) from error
    finally:
        os.close(descriptor)
    if (
        _node_from_stat(after) != node
        or len(contents) != node.size
        or contents != _PRESENT_CONTENTS
    ):
        _refuse("output fixture present file changed or has unexpected contents")
    return PresentFixtureNode(node=node, sha256=hashlib.sha256(contents).hexdigest())


def _require_absent(directory: int) -> Literal["enoent"]:
    try:
        descriptor = os.open(
            _ABSENT_NAME,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    except OSError as error:
        if error.errno == errno.ENOENT:
            return "enoent"
        raise OutputFixtureError("output fixture absent path is not ENOENT") from error
    os.close(descriptor)
    _refuse("output fixture absent path exists")


def _node_document(node: FixtureNode) -> dict[str, int]:
    return {
        "ctime_ns": node.ctime_ns,
        "device": node.device,
        "gid": node.gid,
        "inode": node.inode,
        "mode": node.mode,
        "mtime_ns": node.mtime_ns,
        "nlink": node.nlink,
        "size": node.size,
        "uid": node.uid,
    }


def _snapshot_document(snapshot: OutputFixtureSnapshot) -> dict[str, object]:
    return {
        "absent": snapshot.absent,
        "captured_monotonic_ns": snapshot.captured_monotonic_ns,
        "directory": _node_document(snapshot.directory),
        "present": {
            "node": _node_document(snapshot.present.node),
            "sha256": snapshot.present.sha256,
        },
        "version": _SNAPSHOT_VERSION,
    }


def _encode_snapshot(snapshot: OutputFixtureSnapshot) -> bytes:
    return (
        json.dumps(
            _snapshot_document(snapshot),
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


def _node_from_document(value: object, *, label: str) -> FixtureNode:
    if not _json_object(value) or set(value) != {
        "ctime_ns",
        "device",
        "gid",
        "inode",
        "mode",
        "mtime_ns",
        "nlink",
        "size",
        "uid",
    }:
        _refuse(f"output fixture {label} node is invalid")
    return FixtureNode(
        device=_checked_positive(value["device"], field=f"{label} device"),
        inode=_checked_positive(value["inode"], field=f"{label} inode"),
        uid=_checked_nonnegative(value["uid"], field=f"{label} UID"),
        gid=_checked_nonnegative(value["gid"], field=f"{label} GID"),
        mode=_checked_nonnegative(value["mode"], field=f"{label} mode"),
        nlink=_checked_positive(value["nlink"], field=f"{label} link count"),
        size=_checked_nonnegative(value["size"], field=f"{label} size"),
        mtime_ns=_checked_nonnegative(value["mtime_ns"], field=f"{label} mtime"),
        ctime_ns=_checked_nonnegative(value["ctime_ns"], field=f"{label} ctime"),
    )


def _validate_snapshot(snapshot: OutputFixtureSnapshot) -> None:
    directory = snapshot.directory
    present = snapshot.present.node
    if (
        snapshot.captured_monotonic_ns <= 0
        or snapshot.absent != "enoent"
        or directory.uid != _EXPECTED_UID
        or directory.gid != _EXPECTED_GID
        or directory.mode != 0o700
        or directory.size < 0
        or present.uid != _EXPECTED_UID
        or present.gid != _EXPECTED_GID
        or present.mode != 0o600
        or present.nlink != 1
        or present.size != len(_PRESENT_CONTENTS)
        or present.device <= 0
        or present.inode <= 0
        or snapshot.present.sha256 != hashlib.sha256(_PRESENT_CONTENTS).hexdigest()
    ):
        _refuse("output fixture snapshot is invalid")


def _validate_observation(observation: OutputFixtureObservation) -> None:
    """Keep a typed snapshot inseparable from its canonical retained bytes."""
    _validate_snapshot(observation.snapshot)
    if (
        observation.raw_bytes != _encode_snapshot(observation.snapshot)
        or observation.raw_sha256 != hashlib.sha256(observation.raw_bytes).hexdigest()
    ):
        _refuse("output fixture observation bytes are invalid")


def _decode_snapshot(raw_bytes: bytes) -> OutputFixtureSnapshot:
    if not raw_bytes or len(raw_bytes) > _MAXIMUM_SNAPSHOT_BYTES:
        _refuse("output fixture snapshot size is invalid")
    try:
        decoded: object = json.loads(raw_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise OutputFixtureError("output fixture snapshot is invalid JSON") from error
    if not _json_object(decoded) or set(decoded) != {
        "absent",
        "captured_monotonic_ns",
        "directory",
        "present",
        "version",
    }:
        _refuse("output fixture snapshot shape is invalid")
    if decoded["version"] != _SNAPSHOT_VERSION or type(decoded["version"]) is not int:
        _refuse("output fixture snapshot version is invalid")
    present = decoded["present"]
    if not _json_object(present) or set(present) != {"node", "sha256"}:
        _refuse("output fixture snapshot present is invalid")
    absent = decoded["absent"]
    if absent != "enoent":
        _refuse("output fixture snapshot absent state is invalid")
    snapshot = OutputFixtureSnapshot(
        captured_monotonic_ns=_checked_positive(
            decoded["captured_monotonic_ns"], field="capture time"
        ),
        directory=_node_from_document(decoded["directory"], label="directory"),
        present=PresentFixtureNode(
            node=_node_from_document(present["node"], label="present"),
            sha256=_checked_sha256(present["sha256"], field="present SHA-256"),
        ),
        absent="enoent",
    )
    _validate_snapshot(snapshot)
    if _encode_snapshot(snapshot) != raw_bytes:
        _refuse("output fixture snapshot is not canonical")
    return snapshot


def _snapshot_parent(path: Path) -> tuple[int, str]:
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        _refuse("output fixture snapshot path is invalid")
    try:
        parent = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise OutputFixtureError(
            "output fixture snapshot parent is unavailable"
        ) from error
    return parent, path.name


def capture_current() -> OutputFixtureObservation:
    """Read the fixed fixture through root-owned no-follow descriptors."""
    _require_root()
    directory = _open_directory(_FIXTURE_DIRECTORY)
    try:
        directory_node = _validate_directory(os.fstat(directory))
        present = _observe_present(directory)
        absent = _require_absent(directory)
    except OSError as error:
        raise OutputFixtureError("output fixture cannot be observed") from error
    finally:
        os.close(directory)
    snapshot = OutputFixtureSnapshot(
        captured_monotonic_ns=time.monotonic_ns(),
        directory=directory_node,
        present=present,
        absent=absent,
    )
    raw_bytes = _encode_snapshot(snapshot)
    observation = OutputFixtureObservation(
        snapshot=snapshot,
        raw_bytes=raw_bytes,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )
    _validate_observation(observation)
    return observation


def write_snapshot(observation: OutputFixtureObservation) -> None:
    """Create the one root-only pre-profile witness without replacing an old file."""
    _require_root()
    _validate_observation(observation)
    parent, name = _snapshot_parent(_SNAPSHOT_PATH)
    created = False
    try:
        try:
            descriptor = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent,
            )
            created = True
        except OSError as error:
            raise OutputFixtureError(
                "output fixture snapshot cannot be created"
            ) from error
        try:
            os.fchmod(descriptor, 0o600)
            written = 0
            while written < len(observation.raw_bytes):
                count = os.write(descriptor, observation.raw_bytes[written:])
                if count <= 0:
                    _refuse("output fixture snapshot write was partial")
                written += count
            os.fsync(descriptor)
            details = os.fstat(descriptor)
        except OSError as error:
            raise OutputFixtureError(
                "output fixture snapshot cannot be written"
            ) from error
        finally:
            os.close(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != _EXPECTED_UID
            or details.st_gid != _EXPECTED_GID
            or stat.S_IMODE(details.st_mode) != 0o600
            or details.st_nlink != 1
            or details.st_size != len(observation.raw_bytes)
        ):
            _refuse("output fixture snapshot metadata is unsafe")
    except BaseException as error:
        if created:
            try:
                os.unlink(name, dir_fd=parent)
            except OSError as cleanup_error:
                error.add_note(
                    f"output fixture snapshot cleanup also failed: {cleanup_error}"
                )
        raise
    finally:
        os.close(parent)


def read_snapshot() -> OutputFixtureObservation:
    """Read the one canonical root-written pre-profile fixture witness."""
    _require_root()
    parent, name = _snapshot_parent(_SNAPSHOT_PATH)
    try:
        try:
            descriptor = os.open(
                name,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent,
            )
        except OSError as error:
            raise OutputFixtureError(
                "output fixture snapshot is unavailable"
            ) from error
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != _EXPECTED_UID
                or before.st_gid != _EXPECTED_GID
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1
                or before.st_size < 1
                or before.st_size > _MAXIMUM_SNAPSHOT_BYTES
            ):
                _refuse("output fixture snapshot metadata is unsafe")
            raw_bytes = _read_bounded(
                descriptor,
                maximum_size=_MAXIMUM_SNAPSHOT_BYTES,
                label="snapshot",
            )
            after = os.fstat(descriptor)
        except OSError as error:
            raise OutputFixtureError(
                "output fixture snapshot cannot be read"
            ) from error
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
    if len(raw_bytes) != before.st_size or _node_from_stat(before) != _node_from_stat(
        after
    ):
        _refuse("output fixture snapshot changed while being read")
    snapshot = _decode_snapshot(raw_bytes)
    observation = OutputFixtureObservation(
        snapshot=snapshot,
        raw_bytes=raw_bytes,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )
    _validate_observation(observation)
    return observation


def require_unchanged(
    initial: OutputFixtureObservation, current: OutputFixtureObservation
) -> None:
    """Reject a final fixture observation that differs from the pre-profile witness."""
    _validate_observation(initial)
    _validate_observation(current)
    if current.snapshot.captured_monotonic_ns < initial.snapshot.captured_monotonic_ns:
        _refuse("output fixture capture time is not ordered")
    initial_facts = replace(initial.snapshot, captured_monotonic_ns=0)
    current_facts = replace(current.snapshot, captured_monotonic_ns=0)
    if initial_facts != current_facts:
        _refuse("output fixture changed after pre-profile capture")


def snapshot_report(observation: OutputFixtureObservation) -> dict[str, object]:
    """Render retained public fixture facts without relaxing the checked bytes."""
    _validate_observation(observation)
    snapshot = observation.snapshot
    return {
        "raw_base64": base64.b64encode(observation.raw_bytes).decode("ascii"),
        "raw_sha256": observation.raw_sha256,
        "snapshot": _snapshot_document(snapshot),
    }


def main(argv: tuple[str, ...]) -> int:
    """Create the fixed pre-profile fixture witness for the guest harness."""
    if argv:
        _refuse("output fixture witness accepts no arguments")
    observation = capture_current()
    write_snapshot(observation)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(tuple(sys.argv[1:])))
