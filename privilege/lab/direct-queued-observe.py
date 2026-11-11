#!/usr/bin/python3 -I
"""Descriptor-bound, read-only native evidence for direct queued guest proofs.

This module observes durable files only.  It neither contacts the Broker nor
acquires its locks, so callers must still bind these observations to their
signed result and independently observed kernel owner.
"""

from __future__ import annotations

import os
import stat
import time
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Final

_OUTCOMES_ROOT: Final = Path("/var/lib/omarchy-privilege/outcomes")
_AUTHENTICATION_ROOT: Final = Path(
    "/var/lib/omarchy-privilege/authentication-settlement-v1"
)
_ROOT_MODE: Final = 0o700
_RECORD_MODE: Final = 0o600
_ROOT_UID: Final = 0
_OUTCOME_MAXIMUM_BYTES: Final = 8_192
_OUTCOME_MINIMUM_BYTES: Final = 79
_AUTHENTICATION_MAXIMUM_BYTES: Final = 1_024
_REQUEST_ID_BYTES: Final = 16
_BOOT_ID_BYTES: Final = 16
_AUTHENTICATION_BOOT_BYTES: Final = 32
_MAXIMUM_REQUESTER_KEY_BYTES: Final = 4_096


class ObserverError(RuntimeError):
    """A durable native record cannot safely be used as evidence."""


class NativeOutcomeState(Enum):
    """The exact state codes written by ``OutcomeStore`` OAPR v3 records."""

    PREPARED = 1
    CANCELLED = 2
    COMMITTED = 3
    EXITED = 4
    SIGNALED = 5
    UNKNOWN = 7


class AuthenticationSettlementState(Enum):
    """The exact version-one authentication settlement states."""

    PREPARED = "prepared"
    AUTHENTICATING = "authenticating"
    SETTLED = "settled"


@dataclass(frozen=True)
class NativeOwner:
    """The optional request-owner block from an OAPR v3 record."""

    route_id: bytes
    scope_id: bytes
    scope_cgroup: int
    requester_key: bytes
    caller_uid: int
    original_caller_uid: int
    original_caller_pid: int
    original_caller_start_identity: int


@dataclass(frozen=True)
class NativeCommittedChild:
    """The committed child identity retained only in a committed OAPR record."""

    pid: int
    start_identity: int
    pid_namespace_device: int | None
    pid_namespace_inode: int | None


@dataclass(frozen=True)
class NativeOutcome:
    """One pure decoded OAPR v3 record, without an observation timestamp."""

    request_id: bytes
    state: NativeOutcomeState
    code: int
    boot_id: bytes
    recorded_monotonic_ns: int
    expiry_monotonic_ns: int
    recorded_wall_ns: int
    expiry_wall_ns: int
    owner: NativeOwner | None
    committed_child: NativeCommittedChild | None


@dataclass(frozen=True)
class ObservedOutcome:
    """A parsed OAPR v3 record tied to the raw bytes consumed from one FD."""

    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    state: NativeOutcomeState
    code: int
    boot_id: bytes
    recorded_monotonic_ns: int
    expiry_monotonic_ns: int
    recorded_wall_ns: int
    expiry_wall_ns: int
    owner: NativeOwner | None
    committed_child: NativeCommittedChild | None


@dataclass(frozen=True)
class NativeAuthentication:
    """One pure decoded authentication-settlement-v1 record."""

    request_id: bytes
    route_id: bytes
    scope_id: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    caller_cgroup: int
    broker_pid: int
    broker_start_identity: int
    boot_id: bytes
    profile_epoch: int
    policy_generation: int
    state: AuthenticationSettlementState


@dataclass(frozen=True)
class ObservedAuthentication:
    """A parsed settlement record tied to its descriptor's consumed bytes."""

    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    route_id: bytes
    scope_id: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    caller_cgroup: int
    broker_pid: int
    broker_start_identity: int
    boot_id: bytes
    profile_epoch: int
    policy_generation: int
    state: AuthenticationSettlementState


def _error(message: str) -> ObserverError:
    return ObserverError(message)


def _nonzero_id(value: bytes, *, field: str, size: int = _REQUEST_ID_BYTES) -> bytes:
    if len(value) != size or not any(value):
        raise _error(f"{field} must be a nonzero {size}-byte identifier")
    return value


def _u32(contents: bytes, offset: int) -> int:
    if len(contents) - offset < 4:
        raise _error("OAPR v3 record is truncated")
    return int.from_bytes(contents[offset : offset + 4], "big", signed=False)


def _i32(contents: bytes, offset: int) -> int:
    if len(contents) - offset < 4:
        raise _error("OAPR v3 record is truncated")
    return int.from_bytes(contents[offset : offset + 4], "big", signed=True)


def _u64(contents: bytes, offset: int) -> int:
    if len(contents) - offset < 8:
        raise _error("OAPR v3 record is truncated")
    return int.from_bytes(contents[offset : offset + 8], "big", signed=False)


def _fnv1a_checksum(contents: bytes) -> int:
    value = 2_166_136_261
    for byte in contents[:-4]:
        value = (value ^ byte) * 16_777_619 & 0xFFFFFFFF
    return value


def _native_owner(contents: bytes, offset: int) -> tuple[NativeOwner, int]:
    if len(contents) - offset < 44:
        raise _error("OAPR v3 owner is truncated")
    route_id = _nonzero_id(contents[offset : offset + 16], field="OAPR route ID")
    offset += 16
    scope_id = _nonzero_id(contents[offset : offset + 16], field="OAPR scope ID")
    offset += 16
    scope_cgroup = _u64(contents, offset)
    offset += 8
    key_size = _u32(contents, offset)
    offset += 4
    if key_size == 0 or key_size > _MAXIMUM_REQUESTER_KEY_BYTES:
        raise _error("OAPR requester key length is invalid")
    if len(contents) - offset < key_size + 20:
        raise _error("OAPR owner is truncated")
    requester_key = contents[offset : offset + key_size]
    offset += key_size
    caller_uid = _u32(contents, offset)
    offset += 4
    original_caller_uid = _u32(contents, offset)
    offset += 4
    original_caller_pid = _i32(contents, offset)
    offset += 4
    original_caller_start_identity = _u64(contents, offset)
    offset += 8
    if (
        scope_cgroup == 0
        or caller_uid != original_caller_uid
        or original_caller_pid <= 0
        or original_caller_start_identity == 0
    ):
        raise _error("OAPR owner is invalid")
    return (
        NativeOwner(
            route_id=route_id,
            scope_id=scope_id,
            scope_cgroup=scope_cgroup,
            requester_key=requester_key,
            caller_uid=caller_uid,
            original_caller_uid=original_caller_uid,
            original_caller_pid=original_caller_pid,
            original_caller_start_identity=original_caller_start_identity,
        ),
        offset,
    )


def _native_child(
    contents: bytes, offset: int, state: NativeOutcomeState
) -> NativeCommittedChild | None:
    trailing = len(contents) - 4 - offset
    if trailing == 0:
        return None
    if state is not NativeOutcomeState.COMMITTED or trailing not in (12, 28):
        raise _error("OAPR committed child is invalid")
    pid = _i32(contents, offset)
    start_identity = _u64(contents, offset + 4)
    if pid <= 0 or start_identity == 0:
        raise _error("OAPR committed child is invalid")
    if trailing == 12:
        return NativeCommittedChild(
            pid=pid,
            start_identity=start_identity,
            pid_namespace_device=None,
            pid_namespace_inode=None,
        )
    device = _u64(contents, offset + 12)
    inode = _u64(contents, offset + 20)
    if device == 0 or inode == 0:
        raise _error("OAPR committed child PID namespace is invalid")
    return NativeCommittedChild(
        pid=pid,
        start_identity=start_identity,
        pid_namespace_device=device,
        pid_namespace_inode=inode,
    )


def _validate_outcome_code(state: NativeOutcomeState, code: int) -> None:
    if state is NativeOutcomeState.EXITED and not 0 <= code <= 255:
        raise _error("OAPR exited state has an invalid code")
    if state is NativeOutcomeState.SIGNALED and not 1 <= code <= 64:
        raise _error("OAPR signaled state has an invalid code")
    if (
        state not in (NativeOutcomeState.EXITED, NativeOutcomeState.SIGNALED)
        and code != 0
    ):
        raise _error("OAPR nonterminal state has a nonzero code")


def decode_outcome(contents: bytes) -> NativeOutcome:
    """Decode one exact OAPR version-three record without performing I/O."""
    if not _OUTCOME_MINIMUM_BYTES <= len(contents) <= _OUTCOME_MAXIMUM_BYTES:
        raise _error("OAPR v3 record size is invalid")
    if contents[:4] != b"OAPR":
        raise _error("OAPR magic is invalid")
    if contents[4] != 3:
        raise _error("OAPR version is unsupported")
    try:
        state = NativeOutcomeState(contents[5])
    except ValueError as error:
        raise _error("OAPR state is invalid") from error
    if _u32(contents, len(contents) - 4) != _fnv1a_checksum(contents):
        raise _error("OAPR checksum is invalid")
    request_id = _nonzero_id(contents[6:22], field="OAPR request ID")
    code = _i32(contents, 22)
    boot_id = _nonzero_id(contents[26:42], field="OAPR boot ID")
    recorded_monotonic_ns = _u64(contents, 42)
    expiry_monotonic_ns = _u64(contents, 50)
    recorded_wall_ns = _u64(contents, 58)
    expiry_wall_ns = _u64(contents, 66)
    if (
        expiry_monotonic_ns <= recorded_monotonic_ns
        or expiry_wall_ns <= recorded_wall_ns
    ):
        raise _error("OAPR expiry timestamps are invalid")
    _validate_outcome_code(state, code)
    owner_present = contents[74]
    if owner_present not in (0, 1):
        raise _error("OAPR owner marker is invalid")
    offset = 75
    owner: NativeOwner | None = None
    if owner_present == 1:
        owner, offset = _native_owner(contents, offset)
    child = _native_child(contents, offset, state)
    return NativeOutcome(
        request_id=request_id,
        state=state,
        code=code,
        boot_id=boot_id,
        recorded_monotonic_ns=recorded_monotonic_ns,
        expiry_monotonic_ns=expiry_monotonic_ns,
        recorded_wall_ns=recorded_wall_ns,
        expiry_wall_ns=expiry_wall_ns,
        owner=owner,
        committed_child=child,
    )


def _hex_identifier(value: bytes, *, field: str, size: int) -> bytes:
    if len(value) != size * 2:
        raise _error(f"{field} hex length is invalid")
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise _error(f"{field} is not ASCII") from error
    if any(character not in "0123456789abcdef" for character in text):
        raise _error(f"{field} is not lowercase hexadecimal")
    return _nonzero_id(bytes.fromhex(text), field=field, size=size)


def _positive_decimal(value: bytes, *, field: str, maximum: int) -> int:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise _error(f"{field} is not ASCII") from error
    if not text or not text.isdecimal() or (len(text) > 1 and text.startswith("0")):
        raise _error(f"{field} decimal is invalid")
    parsed = int(text)
    if parsed == 0 or parsed > maximum:
        raise _error(f"{field} decimal is invalid")
    return parsed


def decode_authentication(contents: bytes) -> NativeAuthentication:
    """Decode one canonical authentication-settlement version-one record."""
    if not 1 <= len(contents) <= _AUTHENTICATION_MAXIMUM_BYTES:
        raise _error("authentication settlement size is invalid")
    fields = (
        b"version",
        b"request_id",
        b"route_id",
        b"scope_id",
        b"caller_uid",
        b"caller_pid",
        b"caller_start_identity",
        b"caller_cgroup",
        b"broker_pid",
        b"broker_start_identity",
        b"boot_sha256",
        b"profile_epoch",
        b"policy_generation",
        b"state",
    )
    lines = contents.split(b"\n")
    if len(lines) != len(fields) + 1 or lines[-1] != b"":
        raise _error("authentication settlement is not canonical newline text")
    values: list[bytes] = []
    for expected, line in zip(fields, lines[:-1], strict=True):
        prefix = expected + b"="
        if not line.startswith(prefix):
            raise _error("authentication settlement field order is invalid")
        values.append(line[len(prefix) :])
    if values[0] != b"1":
        raise _error("authentication settlement version is unsupported")
    request_id = _hex_identifier(values[1], field="request ID", size=16)
    route_id = _hex_identifier(values[2], field="route ID", size=16)
    scope_id = _hex_identifier(values[3], field="scope ID", size=16)
    caller_uid = _positive_decimal(values[4], field="caller UID", maximum=0xFFFFFFFF)
    caller_pid = _positive_decimal(values[5], field="caller PID", maximum=0x7FFFFFFF)
    caller_start_identity = _positive_decimal(
        values[6], field="caller start identity", maximum=0xFFFFFFFFFFFFFFFF
    )
    caller_cgroup = _positive_decimal(
        values[7], field="caller cgroup", maximum=0xFFFFFFFFFFFFFFFF
    )
    broker_pid = _positive_decimal(values[8], field="broker PID", maximum=0x7FFFFFFF)
    broker_start_identity = _positive_decimal(
        values[9], field="broker start identity", maximum=0xFFFFFFFFFFFFFFFF
    )
    boot_id = _hex_identifier(
        values[10], field="boot SHA-256", size=_AUTHENTICATION_BOOT_BYTES
    )
    profile_epoch = _positive_decimal(
        values[11], field="profile epoch", maximum=0xFFFFFFFFFFFFFFFF
    )
    policy_generation = _positive_decimal(
        values[12], field="policy generation", maximum=0xFFFFFFFFFFFFFFFF
    )
    try:
        state_text = values[13].decode("ascii")
        state = AuthenticationSettlementState(state_text)
    except (UnicodeDecodeError, ValueError) as error:
        raise _error("authentication settlement state is invalid") from error
    return NativeAuthentication(
        request_id=request_id,
        route_id=route_id,
        scope_id=scope_id,
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        caller_cgroup=caller_cgroup,
        broker_pid=broker_pid,
        broker_start_identity=broker_start_identity,
        boot_id=boot_id,
        profile_epoch=profile_epoch,
        policy_generation=policy_generation,
        state=state,
    )


def _expected_root_uid() -> int:
    return _ROOT_UID


def _open_root(root: Path, *, label: str, expected_uid: int) -> int:
    try:
        descriptor = os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except OSError as error:
        raise _error(f"cannot open {label} root: {error.strerror or error}") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != _ROOT_MODE
        ):
            raise _error(f"{label} root is not owner-bound mode 0700 directory")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_record(
    root: Path, *, label: str, name: str, maximum_size: int, expected_uid: int
) -> tuple[bytes, int]:
    directory = _open_root(root, label=label, expected_uid=expected_uid)
    try:
        try:
            descriptor = os.open(
                name,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
        except FileNotFoundError:
            raise
        except OSError as error:
            raise _error(
                f"cannot open {label} record: {error.strerror or error}"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != expected_uid
                or stat.S_IMODE(metadata.st_mode) != _RECORD_MODE
                or metadata.st_nlink != 1
                or metadata.st_size < 0
                or metadata.st_size > maximum_size
            ):
                raise _error(f"{label} record is not a bound mode 0600 regular file")
            expected_size = metadata.st_size
            chunks: list[bytes] = []
            remaining = expected_size
            while remaining:
                chunk = os.read(descriptor, remaining)
                if not chunk:
                    raise _error(f"{label} record was truncated during read")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise _error(f"{label} record grew during read")
            return b"".join(chunks), time.monotonic_ns()
        except OSError as error:
            raise _error(
                f"cannot read {label} record: {error.strerror or error}"
            ) from error
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def _request_id_for_path(request_id: bytes) -> bytes:
    return _nonzero_id(request_id, field="request ID")


def observe_outcome(request_id: bytes) -> ObservedOutcome:
    """Read one fixed-path OAPR record without opening an outcome-store lock."""
    expected_request_id = _request_id_for_path(request_id)
    raw_bytes, captured_monotonic_ns = _read_record(
        _OUTCOMES_ROOT,
        label="outcomes",
        name=f"o-{expected_request_id.hex()}",
        maximum_size=_OUTCOME_MAXIMUM_BYTES,
        expected_uid=_expected_root_uid(),
    )
    parsed = decode_outcome(raw_bytes)
    if parsed.request_id != expected_request_id:
        raise _error("OAPR request ID does not match its fixed filename")
    return ObservedOutcome(
        raw_bytes=raw_bytes,
        raw_sha256=sha256(raw_bytes).hexdigest(),
        captured_monotonic_ns=captured_monotonic_ns,
        request_id=parsed.request_id,
        state=parsed.state,
        code=parsed.code,
        boot_id=parsed.boot_id,
        recorded_monotonic_ns=parsed.recorded_monotonic_ns,
        expiry_monotonic_ns=parsed.expiry_monotonic_ns,
        recorded_wall_ns=parsed.recorded_wall_ns,
        expiry_wall_ns=parsed.expiry_wall_ns,
        owner=parsed.owner,
        committed_child=parsed.committed_child,
    )


def observe_authentication(request_id: bytes) -> ObservedAuthentication:
    """Read one fixed-path authentication settlement without its ledger lock."""
    expected_request_id = _request_id_for_path(request_id)
    raw_bytes, captured_monotonic_ns = _read_record(
        _AUTHENTICATION_ROOT,
        label="authentication settlement",
        name=expected_request_id.hex(),
        maximum_size=_AUTHENTICATION_MAXIMUM_BYTES,
        expected_uid=_expected_root_uid(),
    )
    parsed = decode_authentication(raw_bytes)
    if parsed.request_id != expected_request_id:
        raise _error("authentication request ID does not match its fixed filename")
    return ObservedAuthentication(
        raw_bytes=raw_bytes,
        raw_sha256=sha256(raw_bytes).hexdigest(),
        captured_monotonic_ns=captured_monotonic_ns,
        request_id=parsed.request_id,
        route_id=parsed.route_id,
        scope_id=parsed.scope_id,
        caller_uid=parsed.caller_uid,
        caller_pid=parsed.caller_pid,
        caller_start_identity=parsed.caller_start_identity,
        caller_cgroup=parsed.caller_cgroup,
        broker_pid=parsed.broker_pid,
        broker_start_identity=parsed.broker_start_identity,
        boot_id=parsed.boot_id,
        profile_epoch=parsed.profile_epoch,
        policy_generation=parsed.policy_generation,
        state=parsed.state,
    )
