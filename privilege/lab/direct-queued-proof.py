#!/usr/bin/python3 -I
"""Uninstalled composition for one verified direct queued seat approval.

This module has no CLI and does not establish guest authority.  The later
guest driver supplies production channels, identities, process roles, and
observation.  This narrow seam only preserves one already verified preparation
through the existing seat-approval API.
"""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import select
import socket
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, final

from privilege_origin_v2 import OriginProofSidecar

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from privilege_direct_queued_controller import (
        DirectQueuedControllerClient,
        PreparedDirectQueuedCommand,
    )
    from privilege_protocol import Invocation
    from privilege_seat_approval_session import (
        SeatApprovalOperation,
        SeatApprovalSession,
    )
    from privilege_target_client import TargetExchangeClient


_LEAF_FRAME_MAGIC = b"DQLF\x01"
_LEAF_HELLO = 1
_LEAF_PREPARED = 2
_LEAF_TURN_ATTACHED = 3
_LEAF_RECEIPT = 4
_LEAF_OUTPUT = 5
_NONCE_BYTES = 32
_IDENTIFIER_BYTES = 16
_DIGEST_BYTES = 32
_MAX_LEAF_FRAME_BYTES = 128
_MAX_OBSERVED_STREAM_BYTES = 8_192
_OUTPUT_DEADLINE_SECONDS = 180.0
_LEAF_ATTEMPT_TIMEOUT_SECONDS = 180.0
_SHA256_HEX_BYTES = 64
_MAX_ROOT_ASSET_BYTES = 65_536
_MAX_ROOT_HASH_BYTES = 256
_PIPE_METADATA_BYTES = 20
_LEAF_RECEIPT_FRAME_BYTES = (
    len(_LEAF_FRAME_MAGIC)
    + 1
    + 2 * _IDENTIFIER_BYTES
    + _DIGEST_BYTES
    + 2 * _PIPE_METADATA_BYTES
)
_LEAF_OUTPUT_FRAME_BYTES = (
    len(_LEAF_FRAME_MAGIC)
    + 1
    + 2 * _IDENTIFIER_BYTES
    + _DIGEST_BYTES
    + 16
    + 2 * (2 + _MAX_OBSERVED_STREAM_BYTES + 8 + _DIGEST_BYTES + 1)
    + 2
)


@dataclass(frozen=True, slots=True)
class FrozenProofAssets:
    """Root-validated private proof inputs; this record never reaches UID 1000."""

    proof_root: Path
    route_id: str
    target_broker_pin: str
    seat_broker_pin: str
    profile_boot_sha256: str
    profile_generation: int
    seat_private_key: bytes


def _same_inode(left: os.stat_result, right: os.stat_result) -> bool:
    return left.st_dev == right.st_dev and left.st_ino == right.st_ino


def _open_root_asset_directory(proof_root: Path, *, uid: int, gid: int) -> int:
    """Open and retain the exact checked root directory for all asset reads."""
    if not proof_root.is_absolute():
        raise DirectQueuedProofRuntimeError("proof asset root is unsafe")
    try:
        before = proof_root.lstat()
        directory_fd = os.open(
            proof_root,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise DirectQueuedProofRuntimeError(
            "proof asset root is unavailable"
        ) from error
    if (
        not stat.S_ISDIR(before.st_mode)
        or before.st_uid != uid
        or before.st_gid != gid
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        os.close(directory_fd)
        raise DirectQueuedProofRuntimeError("proof asset root is unsafe")
    try:
        opened = os.fstat(directory_fd)
        after = proof_root.lstat()
    except OSError as error:
        os.close(directory_fd)
        raise DirectQueuedProofRuntimeError(
            "proof asset root is unavailable"
        ) from error
    if not _same_inode(before, opened) or not _same_inode(opened, after):
        os.close(directory_fd)
        raise DirectQueuedProofRuntimeError("proof asset root changed identity")
    return directory_fd


def _regular_root_asset(
    directory_fd: int,
    name: str,
    *,
    uid: int,
    gid: int,
    mode: int,
    maximum_bytes: int,
) -> bytes:
    """Read one bounded root asset from the already checked directory descriptor."""
    try:
        asset_fd = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
    except OSError as error:
        raise DirectQueuedProofRuntimeError("proof asset is unavailable") from error
    try:
        details = os.fstat(asset_fd)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_nlink != 1
            or details.st_uid != uid
            or details.st_gid != gid
            or stat.S_IMODE(details.st_mode) != mode
            or details.st_size < 0
            or details.st_size > maximum_bytes
        ):
            raise DirectQueuedProofRuntimeError("proof asset is unsafe")
        remaining = details.st_size
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(asset_fd, remaining)
            if not chunk:
                raise DirectQueuedProofRuntimeError("proof asset changed while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(asset_fd, 1):
            raise DirectQueuedProofRuntimeError("proof asset changed while reading")
        return b"".join(chunks)
    except OSError as error:
        raise DirectQueuedProofRuntimeError("proof asset is unavailable") from error
    finally:
        os.close(asset_fd)


def validate_frozen_proof_assets(
    *,
    proof_root: Path,
    plan_sha256: str,
    expected_public_enrollment_sha256: str,
    expected_route_id: str,
    expected_target_broker_pin: str,
    expected_seat_broker_pin: str,
    expected_profile_source_sha256: str,
    expected_profile_review_sha256: str,
    expected_profile_boot_sha256: str,
    expected_profile_generation: int,
    expected_owner_handles_sha256: Mapping[str, str],
    expected_uid: int,
    expected_gid: int,
) -> FrozenProofAssets:
    """Validate root-only target fixture assets before any UID-1000 actor starts."""
    if (
        len(plan_sha256) != _SHA256_HEX_BYTES
        or len(expected_public_enrollment_sha256) != _SHA256_HEX_BYTES
        or len(expected_route_id) != 32
        or expected_profile_generation <= 0
        or expected_uid < 0
        or expected_gid < 0
    ):
        raise DirectQueuedProofRuntimeError("proof asset expectations are invalid")
    directory_fd = _open_root_asset_directory(
        proof_root, uid=expected_uid, gid=expected_gid
    )
    try:
        manifest = _regular_root_asset(
            directory_fd,
            "proof-assets.json",
            uid=expected_uid,
            gid=expected_gid,
            mode=0o600,
            maximum_bytes=_MAX_ROOT_ASSET_BYTES,
        )
        expected_hash = hashlib.sha256(manifest).hexdigest()
        hash_file = _regular_root_asset(
            directory_fd,
            "proof-assets.sha256",
            uid=expected_uid,
            gid=expected_gid,
            mode=0o600,
            maximum_bytes=_MAX_ROOT_HASH_BYTES,
        )
        if hash_file != f"{expected_hash}  proof-assets.json\n".encode():
            raise DirectQueuedProofRuntimeError("proof asset manifest hash is invalid")
        try:
            document: dict[str, object] = json.loads(manifest)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise DirectQueuedProofRuntimeError(
                "proof asset manifest is invalid"
            ) from error
        canonical = (
            json.dumps(document, separators=(",", ":"), sort_keys=True).encode("ascii")
            + b"\n"
        )
        if manifest != canonical:
            raise DirectQueuedProofRuntimeError("proof asset manifest is not canonical")
        required = {
            "version",
            "enrollment_plan_sha256",
            "public_enrollment_sha256",
            "route_id",
            "target_broker_pin",
            "seat_broker_pin",
            "profile_source_sha256",
            "profile_review_sha256",
            "profile_boot_sha256",
            "profile_generation",
            "owner_handles_sha256",
            "seat_private_key_sha256",
        }
        if set(document) != required or document.get("version") != 1:
            raise DirectQueuedProofRuntimeError(
                "proof asset manifest fields are invalid"
            )
        if (
            document.get("enrollment_plan_sha256") != plan_sha256
            or document.get("public_enrollment_sha256")
            != expected_public_enrollment_sha256
            or document.get("route_id") != expected_route_id
        ):
            raise DirectQueuedProofRuntimeError(
                "proof asset manifest changed frozen bindings"
            )
        expected_fields: dict[str, object] = {
            "target_broker_pin": expected_target_broker_pin,
            "seat_broker_pin": expected_seat_broker_pin,
            "profile_source_sha256": expected_profile_source_sha256,
            "profile_review_sha256": expected_profile_review_sha256,
            "profile_boot_sha256": expected_profile_boot_sha256,
            "profile_generation": expected_profile_generation,
            "owner_handles_sha256": expected_owner_handles_sha256,
        }
        if any(
            document.get(name) != expected for name, expected in expected_fields.items()
        ):
            raise DirectQueuedProofRuntimeError(
                "proof asset manifest changed public facts"
            )
        key = _regular_root_asset(
            directory_fd,
            "seat-broker-ed25519",
            uid=expected_uid,
            gid=expected_gid,
            mode=0o600,
            maximum_bytes=_MAX_ROOT_ASSET_BYTES,
        )
        key_hash = document.get("seat_private_key_sha256")
        if not isinstance(key_hash, str) or hashlib.sha256(key).hexdigest() != key_hash:
            raise DirectQueuedProofRuntimeError("proof asset seat key hash is invalid")
        target_pin, seat_pin, profile_boot, generation = (
            document.get("target_broker_pin"),
            document.get("seat_broker_pin"),
            document.get("profile_boot_sha256"),
            document.get("profile_generation"),
        )
        if (
            not isinstance(target_pin, str)
            or not isinstance(seat_pin, str)
            or not isinstance(profile_boot, str)
            or not isinstance(generation, int)
        ):
            raise DirectQueuedProofRuntimeError(
                "proof asset manifest values are invalid"
            )
        return FrozenProofAssets(
            proof_root=proof_root,
            route_id=expected_route_id,
            target_broker_pin=target_pin,
            seat_broker_pin=seat_pin,
            profile_boot_sha256=profile_boot,
            profile_generation=generation,
            seat_private_key=key,
        )
    finally:
        os.close(directory_fd)


_LEAF_UID = 1000
_CREDENTIAL_BYTES = struct.calcsize("3i")
_DEFAULT_LEAF_HELLO_TIMEOUT_SECONDS = 1.0
_MAX_LEAF_HELLO_TIMEOUT_SECONDS = 1.0


class DirectQueuedProofRuntimeError(RuntimeError):
    """The uninstalled guest runtime cannot establish one required local fact."""


def _fixed_bytes(
    value: object, *, size: int, label: str, nonempty: bool = True
) -> bytes:
    if (
        not isinstance(value, bytes)
        or len(value) != size
        or (nonempty and not any(value))
    ):
        raise DirectQueuedProofRuntimeError(f"leaf {label} is invalid")
    return value


def _leaf_frame(tag: int, fields: tuple[bytes, ...]) -> bytes:
    if tag not in {
        _LEAF_HELLO,
        _LEAF_PREPARED,
        _LEAF_TURN_ATTACHED,
        _LEAF_RECEIPT,
        _LEAF_OUTPUT,
    }:
        raise DirectQueuedProofRuntimeError("leaf frame role is invalid")
    return _LEAF_FRAME_MAGIC + bytes((tag,)) + b"".join(fields)


def _decode_leaf_frame(frame: object, *, tag: int, size: int) -> bytes:
    if not isinstance(frame, bytes) or len(frame) != size:
        raise DirectQueuedProofRuntimeError("leaf frame length is invalid")
    if frame[: len(_LEAF_FRAME_MAGIC)] != _LEAF_FRAME_MAGIC:
        raise DirectQueuedProofRuntimeError("leaf frame role is invalid")
    if frame[len(_LEAF_FRAME_MAGIC)] != tag:
        raise DirectQueuedProofRuntimeError("leaf frame role is invalid")
    return frame[len(_LEAF_FRAME_MAGIC) + 1 :]


def encode_leaf_hello(*, nonce: bytes, client_socket_inode: int) -> bytes:
    """Encode the leaf nonce and its own connected socket inode for one attempt."""
    if isinstance(client_socket_inode, bool) or not 0 < client_socket_inode < 1 << 64:
        raise DirectQueuedProofRuntimeError("leaf client socket inode is invalid")
    return _leaf_frame(
        _LEAF_HELLO,
        (
            _fixed_bytes(nonce, size=_NONCE_BYTES, label="nonce"),
            client_socket_inode.to_bytes(8, "big"),
        ),
    )


def decode_leaf_hello(frame: object, *, expected_nonce: bytes) -> int:
    """Return the leaf-owned socket inode only when its hello binds the attempt nonce."""
    payload = _decode_leaf_frame(
        frame,
        tag=_LEAF_HELLO,
        size=len(_LEAF_FRAME_MAGIC) + 1 + _NONCE_BYTES + 8,
    )
    nonce = payload[:_NONCE_BYTES]
    if nonce != _fixed_bytes(expected_nonce, size=_NONCE_BYTES, label="nonce"):
        raise DirectQueuedProofRuntimeError("leaf hello nonce does not match attempt")
    client_socket_inode = int.from_bytes(payload[_NONCE_BYTES:], "big")
    if client_socket_inode <= 0:
        raise DirectQueuedProofRuntimeError("leaf client socket inode is invalid")
    return client_socket_inode


def encode_leaf_prepared(
    *, request_id: bytes, route_id: bytes, challenge_digest: bytes
) -> bytes:
    """Encode the exact PIPB/PIPV preparation for the original leaf."""
    return _leaf_frame(
        _LEAF_PREPARED,
        (
            _fixed_bytes(request_id, size=_IDENTIFIER_BYTES, label="request ID"),
            _fixed_bytes(route_id, size=_IDENTIFIER_BYTES, label="route ID"),
            _fixed_bytes(
                challenge_digest,
                size=_DIGEST_BYTES,
                label="challenge digest",
                nonempty=False,
            ),
        ),
    )


def decode_leaf_prepared(
    frame: object,
    *,
    expected_request_id: bytes,
    expected_route_id: bytes,
    expected_challenge_digest: bytes,
) -> None:
    """Reject a prepared notification unless every prepared binding is exact."""
    payload = _decode_leaf_frame(
        frame,
        tag=_LEAF_PREPARED,
        size=len(_LEAF_FRAME_MAGIC) + 1 + 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES,
    )
    request_id = payload[:_IDENTIFIER_BYTES]
    route_id = payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES]
    digest = payload[2 * _IDENTIFIER_BYTES :]
    if (
        request_id
        != _fixed_bytes(expected_request_id, size=_IDENTIFIER_BYTES, label="request ID")
        or route_id
        != _fixed_bytes(expected_route_id, size=_IDENTIFIER_BYTES, label="route ID")
        or digest
        != _fixed_bytes(
            expected_challenge_digest,
            size=_DIGEST_BYTES,
            label="challenge digest",
            nonempty=False,
        )
    ):
        raise DirectQueuedProofRuntimeError(
            "leaf prepared notification changed binding"
        )


def _leaf_prepared_values(frame: object) -> tuple[bytes, bytes, bytes]:
    payload = _decode_leaf_frame(
        frame,
        tag=_LEAF_PREPARED,
        size=len(_LEAF_FRAME_MAGIC) + 1 + 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES,
    )
    return (
        _fixed_bytes(
            payload[:_IDENTIFIER_BYTES], size=_IDENTIFIER_BYTES, label="request ID"
        ),
        _fixed_bytes(
            payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES],
            size=_IDENTIFIER_BYTES,
            label="route ID",
        ),
        _fixed_bytes(
            payload[2 * _IDENTIFIER_BYTES :],
            size=_DIGEST_BYTES,
            label="challenge digest",
            nonempty=False,
        ),
    )


def encode_leaf_turn_attached(*, request_id: bytes, route_id: bytes) -> bytes:
    """Encode the leaf's observation that its own TATQ completed."""
    return _leaf_frame(
        _LEAF_TURN_ATTACHED,
        (
            _fixed_bytes(request_id, size=_IDENTIFIER_BYTES, label="request ID"),
            _fixed_bytes(route_id, size=_IDENTIFIER_BYTES, label="route ID"),
        ),
    )


def decode_leaf_turn_attached(
    frame: object, *, expected_request_id: bytes, expected_route_id: bytes
) -> None:
    """Require a TATQ acknowledgement for the one prepared request and route."""
    payload = _decode_leaf_frame(
        frame,
        tag=_LEAF_TURN_ATTACHED,
        size=len(_LEAF_FRAME_MAGIC) + 1 + 2 * _IDENTIFIER_BYTES,
    )
    request_id = payload[:_IDENTIFIER_BYTES]
    route_id = payload[_IDENTIFIER_BYTES:]
    if request_id != _fixed_bytes(
        expected_request_id, size=_IDENTIFIER_BYTES, label="request ID"
    ) or route_id != _fixed_bytes(
        expected_route_id, size=_IDENTIFIER_BYTES, label="route ID"
    ):
        raise DirectQueuedProofRuntimeError("leaf turn acknowledgement changed binding")


@dataclass(frozen=True, slots=True)
class LeafReceiptObservation:
    """PIRA's receipt binding and the leaf's original pipe-reader identities."""

    request_id: bytes
    route_id: bytes
    ticket_digest: bytes
    stdout_read_fd: int
    stdout_pipe_device: int
    stdout_pipe_inode: int
    stderr_read_fd: int
    stderr_pipe_device: int
    stderr_pipe_inode: int


def _pipe_metadata(
    *, read_fd: object, device: object, inode: object, label: str
) -> tuple[int, int, int]:
    if (
        isinstance(read_fd, bool)
        or not isinstance(read_fd, int)
        or read_fd < 0
        or isinstance(device, bool)
        or not isinstance(device, int)
        or not 0 < device < 1 << 64
        or isinstance(inode, bool)
        or not isinstance(inode, int)
        or not 0 < inode < 1 << 64
    ):
        raise DirectQueuedProofRuntimeError(f"leaf {label} pipe metadata is invalid")
    return read_fd, device, inode


def encode_leaf_receipt(
    *,
    request_id: bytes,
    route_id: bytes,
    ticket_digest: bytes,
    stdout_read_fd: int,
    stdout_pipe_device: int,
    stdout_pipe_inode: int,
    stderr_read_fd: int,
    stderr_pipe_device: int,
    stderr_pipe_inode: int,
) -> bytes:
    """Encode PIRA with early reader metadata, never the receipt ticket."""
    stdout = _pipe_metadata(
        read_fd=stdout_read_fd,
        device=stdout_pipe_device,
        inode=stdout_pipe_inode,
        label="stdout",
    )
    stderr = _pipe_metadata(
        read_fd=stderr_read_fd,
        device=stderr_pipe_device,
        inode=stderr_pipe_inode,
        label="stderr",
    )
    if stdout[1:] == stderr[1:]:
        raise DirectQueuedProofRuntimeError("leaf pipe metadata aliases both streams")
    return _leaf_frame(
        _LEAF_RECEIPT,
        (
            _fixed_bytes(request_id, size=_IDENTIFIER_BYTES, label="request ID"),
            _fixed_bytes(route_id, size=_IDENTIFIER_BYTES, label="route ID"),
            _fixed_bytes(ticket_digest, size=_DIGEST_BYTES, label="ticket digest"),
            stdout[0].to_bytes(4, "big"),
            stdout[1].to_bytes(8, "big"),
            stdout[2].to_bytes(8, "big"),
            stderr[0].to_bytes(4, "big"),
            stderr[1].to_bytes(8, "big"),
            stderr[2].to_bytes(8, "big"),
        ),
    )


def decode_leaf_receipt(
    frame: object,
    *,
    expected_request_id: bytes,
    expected_route_id: bytes,
    expected_ticket_digest: bytes,
) -> LeafReceiptObservation:
    """Require the PIRA binding and retain early leaf reader metadata."""
    payload = _decode_leaf_frame(
        frame,
        tag=_LEAF_RECEIPT,
        size=_LEAF_RECEIPT_FRAME_BYTES,
    )
    ticket_offset = 2 * _IDENTIFIER_BYTES
    metadata_offset = ticket_offset + _DIGEST_BYTES
    if (
        payload[:_IDENTIFIER_BYTES]
        != _fixed_bytes(expected_request_id, size=_IDENTIFIER_BYTES, label="request ID")
        or payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES]
        != _fixed_bytes(expected_route_id, size=_IDENTIFIER_BYTES, label="route ID")
        or payload[ticket_offset:metadata_offset]
        != _fixed_bytes(
            expected_ticket_digest, size=_DIGEST_BYTES, label="ticket digest"
        )
    ):
        raise DirectQueuedProofRuntimeError("leaf receipt observation changed binding")
    stdout = _pipe_metadata(
        read_fd=int.from_bytes(payload[metadata_offset : metadata_offset + 4], "big"),
        device=int.from_bytes(
            payload[metadata_offset + 4 : metadata_offset + 12], "big"
        ),
        inode=int.from_bytes(
            payload[metadata_offset + 12 : metadata_offset + 20], "big"
        ),
        label="stdout",
    )
    stderr_offset = metadata_offset + _PIPE_METADATA_BYTES
    stderr = _pipe_metadata(
        read_fd=int.from_bytes(payload[stderr_offset : stderr_offset + 4], "big"),
        device=int.from_bytes(payload[stderr_offset + 4 : stderr_offset + 12], "big"),
        inode=int.from_bytes(payload[stderr_offset + 12 : stderr_offset + 20], "big"),
        label="stderr",
    )
    if stdout[1:] == stderr[1:]:
        raise DirectQueuedProofRuntimeError("leaf pipe metadata aliases both streams")
    return LeafReceiptObservation(
        request_id=payload[:_IDENTIFIER_BYTES],
        route_id=payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES],
        ticket_digest=payload[ticket_offset:metadata_offset],
        stdout_read_fd=stdout[0],
        stdout_pipe_device=stdout[1],
        stdout_pipe_inode=stdout[2],
        stderr_read_fd=stderr[0],
        stderr_pipe_device=stderr[1],
        stderr_pipe_inode=stderr[2],
    )


@dataclass(frozen=True, slots=True)
class LeafOutputObservation:
    """Bounded original-leaf output evidence, never a replacement native outcome."""

    stdout: bytes
    stderr: bytes
    stdout_sha256: bytes
    stderr_sha256: bytes
    stdout_eof: bool
    stderr_eof: bool
    stdout_pipe_inode: int
    stderr_pipe_inode: int
    terminal_status: int
    terminal_code: int | None


def _output_stream(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) > _MAX_OBSERVED_STREAM_BYTES:
        raise DirectQueuedProofRuntimeError(f"leaf {label} observation is invalid")
    return value


def _terminal_fields(status: object, code: object) -> tuple[int, int]:
    if not isinstance(status, int) or isinstance(status, bool) or not 0 <= status <= 5:
        raise DirectQueuedProofRuntimeError("leaf terminal status is invalid")
    if status in {3, 4}:
        if not isinstance(code, int) or isinstance(code, bool) or not 0 <= code <= 255:
            raise DirectQueuedProofRuntimeError("leaf terminal code is invalid")
        return status, code
    if code is not None:
        raise DirectQueuedProofRuntimeError(
            "leaf nonterminal observation carries a code"
        )
    return status, 255


def encode_leaf_output(
    *,
    request_id: bytes,
    route_id: bytes,
    ticket_digest: bytes,
    stdout_pipe_inode: int,
    stderr_pipe_inode: int,
    stdout: bytes,
    stderr: bytes,
    terminal_status: int,
    terminal_code: int | None,
) -> bytes:
    """Encode bounded stream observations and PIRX fields without any ticket or FD."""
    checked_stdout = _output_stream(stdout, label="stdout")
    checked_stderr = _output_stream(stderr, label="stderr")
    status, code = _terminal_fields(terminal_status, terminal_code)
    if (
        isinstance(stdout_pipe_inode, bool)
        or isinstance(stderr_pipe_inode, bool)
        or not 0 < stdout_pipe_inode < 1 << 64
        or not 0 < stderr_pipe_inode < 1 << 64
        or stdout_pipe_inode == stderr_pipe_inode
    ):
        raise DirectQueuedProofRuntimeError("leaf pipe metadata is invalid")
    return _leaf_frame(
        _LEAF_OUTPUT,
        (
            _fixed_bytes(request_id, size=_IDENTIFIER_BYTES, label="request ID"),
            _fixed_bytes(route_id, size=_IDENTIFIER_BYTES, label="route ID"),
            _fixed_bytes(ticket_digest, size=_DIGEST_BYTES, label="ticket digest"),
            stdout_pipe_inode.to_bytes(8, "big"),
            stderr_pipe_inode.to_bytes(8, "big"),
            len(checked_stdout).to_bytes(2, "big"),
            checked_stdout,
            len(checked_stdout).to_bytes(8, "big"),
            hashlib.sha256(checked_stdout).digest(),
            b"\1",
            len(checked_stderr).to_bytes(2, "big"),
            checked_stderr,
            len(checked_stderr).to_bytes(8, "big"),
            hashlib.sha256(checked_stderr).digest(),
            b"\1",
            bytes((status, code)),
        ),
    )


def decode_leaf_output(
    frame: object,
    *,
    expected_request_id: bytes,
    expected_route_id: bytes,
    expected_ticket_digest: bytes,
) -> LeafOutputObservation:
    """Decode one bounded report while retaining it as observational evidence only."""
    if not isinstance(frame, bytes) or not 0 < len(frame) <= _LEAF_OUTPUT_FRAME_BYTES:
        raise DirectQueuedProofRuntimeError("leaf output frame length is invalid")
    payload = _decode_leaf_frame(frame, tag=_LEAF_OUTPUT, size=len(frame))
    fixed = 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES + 16
    if len(payload) < fixed + 88:
        raise DirectQueuedProofRuntimeError("leaf output frame is truncated")
    if (
        payload[:_IDENTIFIER_BYTES]
        != _fixed_bytes(expected_request_id, size=_IDENTIFIER_BYTES, label="request ID")
        or payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES]
        != _fixed_bytes(expected_route_id, size=_IDENTIFIER_BYTES, label="route ID")
        or payload[2 * _IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES]
        != _fixed_bytes(
            expected_ticket_digest, size=_DIGEST_BYTES, label="ticket digest"
        )
    ):
        raise DirectQueuedProofRuntimeError("leaf output observation changed binding")
    stdout_pipe_inode = int.from_bytes(payload[64:72], "big")
    stderr_pipe_inode = int.from_bytes(payload[72:80], "big")
    if (
        not 0 < stdout_pipe_inode < 1 << 64
        or not 0 < stderr_pipe_inode < 1 << 64
        or stdout_pipe_inode == stderr_pipe_inode
    ):
        raise DirectQueuedProofRuntimeError("leaf pipe metadata is invalid")
    offset = fixed
    stdout_size = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    if stdout_size > _MAX_OBSERVED_STREAM_BYTES or offset + stdout_size + 47 > len(
        payload
    ):
        raise DirectQueuedProofRuntimeError("leaf stdout observation is invalid")
    stdout = payload[offset : offset + stdout_size]
    offset += stdout_size
    stdout_count = int.from_bytes(payload[offset : offset + 8], "big")
    offset += 8
    stdout_sha256 = payload[offset : offset + _DIGEST_BYTES]
    offset += _DIGEST_BYTES
    stdout_eof = payload[offset] == 1
    offset += 1
    stderr_size = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    if stderr_size > _MAX_OBSERVED_STREAM_BYTES or offset + stderr_size + 43 != len(
        payload
    ):
        raise DirectQueuedProofRuntimeError("leaf stderr observation is invalid")
    stderr = payload[offset : offset + stderr_size]
    offset += stderr_size
    stderr_count = int.from_bytes(payload[offset : offset + 8], "big")
    offset += 8
    stderr_sha256 = payload[offset : offset + _DIGEST_BYTES]
    offset += _DIGEST_BYTES
    stderr_eof = payload[offset] == 1
    offset += 1
    status_byte = payload[offset]
    code_byte = payload[offset + 1]
    status, code = _terminal_fields(
        status_byte,
        code_byte if status_byte in {3, 4} else None if code_byte == 255 else code_byte,
    )
    if (
        not stdout_eof
        or not stderr_eof
        or stdout_count != len(stdout)
        or stderr_count != len(stderr)
        or stdout_sha256 != hashlib.sha256(stdout).digest()
        or stderr_sha256 != hashlib.sha256(stderr).digest()
    ):
        raise DirectQueuedProofRuntimeError("leaf output observation is inconsistent")
    return LeafOutputObservation(
        stdout=stdout,
        stderr=stderr,
        stdout_sha256=stdout_sha256,
        stderr_sha256=stderr_sha256,
        stdout_eof=stdout_eof,
        stderr_eof=stderr_eof,
        stdout_pipe_inode=stdout_pipe_inode,
        stderr_pipe_inode=stderr_pipe_inode,
        terminal_status=status,
        terminal_code=code if status in {3, 4} else None,
    )


def _leaf_peer_credentials(connected: socket.socket) -> tuple[int, int, int]:
    """Read one accepted Unix peer's kernel identity without trusting frame bytes."""
    raw = connected.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIAL_BYTES)
    if len(raw) != _CREDENTIAL_BYTES:
        raise DirectQueuedProofRuntimeError("leaf peer credentials are invalid")
    return struct.unpack("3i", raw)


def _checked_hello_timeout(timeout_seconds: float) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, float)
        or not 0.0 < timeout_seconds <= _MAX_LEAF_HELLO_TIMEOUT_SECONDS
    ):
        raise DirectQueuedProofRuntimeError("leaf hello timeout is invalid")
    return timeout_seconds


@dataclass(frozen=True, slots=True)
class LeafPeer:
    """Kernel facts about the one original leaf accepted by the outside-S2 driver."""

    pid: int
    uid: int
    gid: int
    accepted_socket_inode: int
    client_socket_inode: int


@final
class LeafNotificationListener:
    """One UID-1000 SeqPacket listener for a leaf report, never an FD proxy."""

    def __init__(
        self,
        *,
        path: Path,
        nonce: bytes,
        listener: socket.socket,
        hello_timeout_seconds: float,
    ) -> None:
        self._path = path
        self._nonce = nonce
        self._listener = listener
        self._hello_timeout_seconds = hello_timeout_seconds
        self._leaf: socket.socket | None = None
        self._attempt_deadline: float | None = None
        self._accepted = False

    @property
    def path(self) -> Path:
        """Return the pre-release leaf argv notification path."""
        return self._path

    @classmethod
    def create(
        cls,
        *,
        directory: Path,
        nonce: bytes,
        timeout_seconds: float = _DEFAULT_LEAF_HELLO_TIMEOUT_SECONDS,
    ) -> LeafNotificationListener:
        """Bind one mode-0600 socket under a root-checked UID-1000 runtime directory."""
        checked_nonce = _fixed_bytes(nonce, size=_NONCE_BYTES, label="nonce")
        checked_timeout = _checked_hello_timeout(timeout_seconds)
        try:
            details = directory.lstat()
        except OSError as error:
            raise DirectQueuedProofRuntimeError(
                "leaf runtime directory is unavailable"
            ) from error
        if (
            not directory.is_absolute()
            or not stat.S_ISDIR(details.st_mode)
            or stat.S_IMODE(details.st_mode) != 0o700
            or details.st_uid != _LEAF_UID
        ):
            raise DirectQueuedProofRuntimeError("leaf runtime directory is unsafe")
        path = directory / "leaf-notification.sock"
        listener: socket.socket | None = None
        try:
            listener = socket.socket(
                socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
            )
            listener.bind(os.fspath(path))
            path.chmod(0o600)
            listener.listen(1)
        except OSError as error:
            if listener is not None:
                listener.close()
            raise DirectQueuedProofRuntimeError("leaf listener cannot bind") from error
        return cls(
            path=path,
            nonce=checked_nonce,
            listener=listener,
            hello_timeout_seconds=checked_timeout,
        )

    @staticmethod
    def _close_failed_leaf(
        connected: socket.socket | None, error: BaseException
    ) -> None:
        if connected is None:
            return
        try:
            connected.close()
        except OSError as close_error:
            error.add_note(f"leaf notification cleanup failed: {close_error}")

    @staticmethod
    def _remaining_hello_deadline(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise DirectQueuedProofRuntimeError("leaf hello timed out")
        return remaining

    def accept_original_leaf(self) -> LeafPeer:
        """Accept one clean hello only from UID 1000 and retain no output descriptors."""
        if self._accepted:
            raise DirectQueuedProofRuntimeError(
                "leaf listener already accepted a connection"
            )
        self._accepted = True
        connected: socket.socket | None = None
        deadline = time.monotonic() + self._hello_timeout_seconds
        try:
            self._listener.settimeout(self._remaining_hello_deadline(deadline))
            connected, _address = self._listener.accept()
            connected.settimeout(self._remaining_hello_deadline(deadline))
            pid, uid, gid = _leaf_peer_credentials(connected)
            if pid <= 1 or uid != _LEAF_UID:
                raise DirectQueuedProofRuntimeError("leaf peer is not UID 1000")
            packet, ancillary, flags, _address = connected.recvmsg(
                _MAX_LEAF_FRAME_BYTES, 0
            )
            if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise DirectQueuedProofRuntimeError("leaf hello transport is unsafe")
            client_socket_inode = decode_leaf_hello(packet, expected_nonce=self._nonce)
            self._leaf = connected
            self._attempt_deadline = time.monotonic() + _LEAF_ATTEMPT_TIMEOUT_SECONDS
            return LeafPeer(
                pid=pid,
                uid=uid,
                gid=gid,
                accepted_socket_inode=os.fstat(connected.fileno()).st_ino,
                client_socket_inode=client_socket_inode,
            )
        except TimeoutError as error:
            self._close_failed_leaf(connected, error)
            raise DirectQueuedProofRuntimeError("leaf hello timed out") from error
        except OSError as error:
            self._close_failed_leaf(connected, error)
            raise DirectQueuedProofRuntimeError(
                "leaf listener accept failed"
            ) from error
        except BaseException as error:
            self._close_failed_leaf(connected, error)
            raise

    def _remaining_attempt_deadline(self) -> float:
        """Return the one bounded post-hello allowance shared by all leaf frames."""
        deadline = self._attempt_deadline
        if deadline is None:
            raise DirectQueuedProofRuntimeError("leaf attempt deadline is unavailable")
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise DirectQueuedProofRuntimeError("leaf attempt timed out")
        return remaining

    def _abandon_attempt(self, error: BaseException) -> None:
        """Close the one accepted leaf socket after an attempt transport failure."""
        connected = self._leaf
        self._leaf = None
        self._close_failed_leaf(connected, error)

    def _send_attempt_frame(self, frame: bytes) -> None:
        """Send one post-hello frame within the shared bounded attempt deadline."""
        connected = self._connected()
        try:
            connected.settimeout(self._remaining_attempt_deadline())
            _send_leaf_frame(connected, frame)
        except BaseException as error:
            self._abandon_attempt(error)
            raise

    def _receive_attempt_frame(self) -> bytes:
        """Receive one post-hello frame within the shared bounded attempt deadline."""
        connected = self._connected()
        try:
            connected.settimeout(self._remaining_attempt_deadline())
            return _receive_leaf_frame(connected)
        except BaseException as error:
            self._abandon_attempt(error)
            raise

    def close(self) -> None:
        """Close only the notification endpoints created by this listener."""
        close_error: OSError | None = None
        for endpoint in (self._leaf, self._listener):
            if endpoint is None:
                continue
            try:
                endpoint.close()
            except OSError as error:
                close_error = error
        try:
            self._path.unlink(missing_ok=True)
        except OSError as error:
            close_error = error
        if close_error is not None:
            raise DirectQueuedProofRuntimeError(
                "leaf listener cleanup failed"
            ) from close_error

    def receive_receipt(
        self, *, expected_request_id: bytes, expected_route_id: bytes
    ) -> LeafReceiptObservation:
        """Return the verified PIRA binding and original reader identities."""
        frame = self._receive_attempt_frame()
        payload = _decode_leaf_frame(
            frame,
            tag=_LEAF_RECEIPT,
            size=_LEAF_RECEIPT_FRAME_BYTES,
        )
        return decode_leaf_receipt(
            frame,
            expected_request_id=expected_request_id,
            expected_route_id=expected_route_id,
            expected_ticket_digest=payload[
                2 * _IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES
            ],
        )

    def receive_receipt_unbound(self) -> LeafReceiptObservation:
        """Receive PIRA before PIPB with its bounded reader identities."""
        frame = self._receive_attempt_frame()
        payload = _decode_leaf_frame(
            frame,
            tag=_LEAF_RECEIPT,
            size=_LEAF_RECEIPT_FRAME_BYTES,
        )
        request_id = _fixed_bytes(
            payload[:_IDENTIFIER_BYTES], size=_IDENTIFIER_BYTES, label="request ID"
        )
        route_id = _fixed_bytes(
            payload[_IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES],
            size=_IDENTIFIER_BYTES,
            label="route ID",
        )
        ticket_digest = _fixed_bytes(
            payload[2 * _IDENTIFIER_BYTES : 2 * _IDENTIFIER_BYTES + _DIGEST_BYTES],
            size=_DIGEST_BYTES,
            label="ticket digest",
        )
        return decode_leaf_receipt(
            frame,
            expected_request_id=request_id,
            expected_route_id=route_id,
            expected_ticket_digest=ticket_digest,
        )

    def send_prepared(
        self, *, request_id: bytes, route_id: bytes, challenge_digest: bytes
    ) -> None:
        """Notify the original leaf of exactly the verified PIPB binding."""
        self._send_attempt_frame(
            encode_leaf_prepared(
                request_id=request_id,
                route_id=route_id,
                challenge_digest=challenge_digest,
            ),
        )

    def receive_turn_attached(
        self, *, expected_request_id: bytes, expected_route_id: bytes
    ) -> None:
        """Require the original leaf's native TATQ acknowledgement before seat open."""
        decode_leaf_turn_attached(
            self._receive_attempt_frame(),
            expected_request_id=expected_request_id,
            expected_route_id=expected_route_id,
        )

    def receive_output(
        self,
        *,
        expected_request_id: bytes,
        expected_route_id: bytes,
        expected_ticket_digest: bytes,
    ) -> LeafOutputObservation:
        """Receive bounded structured leaf evidence after its PIRX terminal poll."""
        return decode_leaf_output(
            self._receive_attempt_frame(),
            expected_request_id=expected_request_id,
            expected_route_id=expected_route_id,
            expected_ticket_digest=expected_ticket_digest,
        )

    def _connected(self) -> socket.socket:
        connected = self._leaf
        if connected is None:
            raise DirectQueuedProofRuntimeError("leaf notification is not connected")
        return connected


def _connect_leaf_notification(path: Path, *, nonce: bytes) -> socket.socket:
    """Connect the S2 leaf to its pre-existing UID-1000 observer listener."""
    connected: socket.socket | None = None
    try:
        connected = socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
        connected.settimeout(_DEFAULT_LEAF_HELLO_TIMEOUT_SECONDS)
        connected.connect(os.fspath(path))
        _pid, uid, _gid = _leaf_peer_credentials(connected)
        if uid != _LEAF_UID:
            raise DirectQueuedProofRuntimeError("leaf observer peer is not UID 1000")
        hello = encode_leaf_hello(
            nonce=nonce, client_socket_inode=os.fstat(connected.fileno()).st_ino
        )
        if connected.send(hello) != len(hello):
            raise DirectQueuedProofRuntimeError("leaf hello was not sent completely")
        connected.settimeout(None)
        return connected
    except OSError as error:
        if connected is not None:
            connected.close()
        raise DirectQueuedProofRuntimeError(
            "leaf notification connection failed"
        ) from error
    except BaseException:
        if connected is not None:
            connected.close()
        raise


def _send_leaf_frame(connected: socket.socket, frame: bytes) -> None:
    try:
        if connected.send(frame) != len(frame):
            raise DirectQueuedProofRuntimeError("leaf notification frame was partial")
    except OSError as error:
        raise DirectQueuedProofRuntimeError("leaf notification send failed") from error


def _receive_leaf_frame(connected: socket.socket) -> bytes:
    try:
        frame, ancillary, flags, _address = connected.recvmsg(
            _LEAF_OUTPUT_FRAME_BYTES, 0
        )
    except (OSError, TimeoutError) as error:
        raise DirectQueuedProofRuntimeError(
            "leaf notification receive failed"
        ) from error
    if not frame or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise DirectQueuedProofRuntimeError("leaf notification receive is unsafe")
    return frame


def _read_leaf_output(stdout_fd: int, stderr_fd: int) -> tuple[bytes, bytes]:
    """Drain the leaf's two owned pipe readers concurrently, bounded to proof output."""
    contents = {stdout_fd: bytearray(), stderr_fd: bytearray()}
    active = set(contents)
    for descriptor in active:
        os.set_blocking(descriptor, False)
    deadline = time.monotonic() + _OUTPUT_DEADLINE_SECONDS
    try:
        while active:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise DirectQueuedProofRuntimeError("leaf output did not reach EOF")
            readable, _, _ = select.select(tuple(active), (), (), remaining)
            if not readable:
                raise DirectQueuedProofRuntimeError("leaf output did not reach EOF")
            for descriptor in readable:
                chunk = os.read(descriptor, 4_096)
                if not chunk:
                    os.close(descriptor)
                    active.remove(descriptor)
                    continue
                stream = contents[descriptor]
                if len(stream) + len(chunk) > _MAX_OBSERVED_STREAM_BYTES:
                    raise DirectQueuedProofRuntimeError(
                        "leaf output exceeds proof bound"
                    )
                stream.extend(chunk)
    except BaseException as error:
        for descriptor in active:
            try:
                os.close(descriptor)
            except OSError as close_error:
                error.add_note(f"leaf output reader cleanup failed: {close_error}")
        raise
    return bytes(contents[stdout_fd]), bytes(contents[stderr_fd])


def _remaining_attempt_deadline(deadline: float) -> float:
    """Return the one remaining PREPARED-phase allowance for this leaf attempt."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise DirectQueuedProofRuntimeError("leaf prepared attempt deadline elapsed")
    return remaining


def run_original_leaf(
    *, notification_path: Path, nonce: bytes, route_id: bytes, invocation: Invocation
) -> None:
    """Run the original UID-1000 requester path with production broker clients only.

    The caller supplies the exact invocation obtained from the installed
    invocation inspector.  This function never constructs an invocation,
    exposes its pipe readers, or obtains a ticket from the leaf.
    """
    if os.getuid() != _LEAF_UID or os.geteuid() != _LEAF_UID:
        raise DirectQueuedProofRuntimeError("original leaf must run as UID 1000")
    from privilege_local_channel import (
        BrokerSocketEndpoint,
        open_verified_broker_socket,
    )
    from privilege_queued_requester_client import QueuedRequesterClient
    from privilege_queued_requester_wire import QueuedCommandStatus
    from privilege_scoped_relay import (
        acquire_authentication_turn_lock,
        attach_authentication_turn,
    )

    checked_route_id = _fixed_bytes(route_id, size=_IDENTIFIER_BYTES, label="route ID")
    connected = _connect_leaf_notification(notification_path, nonce=nonce)
    stdout_read = stdout_write = stderr_read = stderr_write = -1
    try:
        stdout_read, stdout_write = os.pipe2(os.O_CLOEXEC)
        stderr_read, stderr_write = os.pipe2(os.O_CLOEXEC)
        stdout_pipe = os.fstat(stdout_read)
        stderr_pipe = os.fstat(stderr_read)
        stdout_pipe_inode = stdout_pipe.st_ino
        stderr_pipe_inode = stderr_pipe.st_ino
        prepared_deadline = time.monotonic() + _OUTPUT_DEADLINE_SECONDS
        requester = QueuedRequesterClient(checked_route_id)
        receipt = requester.submit(
            invocation, stdout_fd=stdout_write, stderr_fd=stderr_write
        )
        os.close(stdout_write)
        os.close(stderr_write)
        stdout_write = -1
        stderr_write = -1
        ticket_digest = hashlib.sha256(receipt.ticket).digest()
        _send_leaf_frame(
            connected,
            encode_leaf_receipt(
                request_id=receipt.request_id,
                route_id=receipt.route_id,
                ticket_digest=ticket_digest,
                stdout_read_fd=stdout_read,
                stdout_pipe_device=stdout_pipe.st_dev,
                stdout_pipe_inode=stdout_pipe_inode,
                stderr_read_fd=stderr_read,
                stderr_pipe_device=stderr_pipe.st_dev,
                stderr_pipe_inode=stderr_pipe_inode,
            ),
        )
        connected.settimeout(_remaining_attempt_deadline(prepared_deadline))
        request_id, prepared_route, _challenge_digest = _leaf_prepared_values(
            _receive_leaf_frame(connected)
        )
        if request_id != receipt.request_id or prepared_route != receipt.route_id:
            raise DirectQueuedProofRuntimeError(
                "leaf prepared request changed receipt binding"
            )
        lock = acquire_authentication_turn_lock()
        try:
            attach_authentication_turn(
                request_id,
                prepared_route,
                lock,
                connect=lambda: open_verified_broker_socket(
                    BrokerSocketEndpoint.production()
                ),
            )
            _send_leaf_frame(
                connected,
                encode_leaf_turn_attached(
                    request_id=request_id, route_id=prepared_route
                ),
            )
            try:
                stdout, stderr = _read_leaf_output(stdout_read, stderr_read)
            finally:
                stdout_read = -1
                stderr_read = -1
            deadline = time.monotonic() + _OUTPUT_DEADLINE_SECONDS
            while True:
                terminal = requester.query()
                if (
                    terminal.request_id != request_id
                    or terminal.route_id != prepared_route
                ):
                    raise DirectQueuedProofRuntimeError(
                        "leaf PIRX changed receipt binding"
                    )
                if terminal.status in {
                    QueuedCommandStatus.exited,
                    QueuedCommandStatus.signaled,
                }:
                    break
                if terminal.status is QueuedCommandStatus.unknown:
                    raise DirectQueuedProofRuntimeError("leaf PIRX outcome is unknown")
                if terminal.status not in {
                    QueuedCommandStatus.pending,
                    QueuedCommandStatus.not_started,
                    QueuedCommandStatus.committed,
                }:
                    raise DirectQueuedProofRuntimeError("leaf PIRX status is invalid")
                if time.monotonic() >= deadline:
                    raise DirectQueuedProofRuntimeError(
                        "leaf PIRX did not become terminal"
                    )
                time.sleep(0.1)
        finally:
            lock.close()
        _send_leaf_frame(
            connected,
            encode_leaf_output(
                request_id=request_id,
                route_id=prepared_route,
                ticket_digest=ticket_digest,
                stdout_pipe_inode=stdout_pipe_inode,
                stderr_pipe_inode=stderr_pipe_inode,
                stdout=stdout,
                stderr=stderr,
                terminal_status=int(terminal.status),
                terminal_code=terminal.code,
            ),
        )
    finally:
        for descriptor in (stdout_read, stdout_write, stderr_read, stderr_write):
            if descriptor >= 0:
                os.close(descriptor)
        connected.close()


def open_verified_seat_approval(
    *,
    controller: DirectQueuedControllerClient,
    session: SeatApprovalSession,
    target: TargetExchangeClient,
    after_prepare: Callable[[PreparedDirectQueuedCommand], None] | None = None,
) -> SeatApprovalOperation:
    """Open seat approval from one controller-verified direct preparation.

    ``prepare_next`` verifies that the target challenge contains the exact
    origin record, signature, and signer accepted from the queued proof before
    this function receives it.  When supplied, ``after_prepare`` runs after
    that verified one-shot preparation and before the seat session opens.  The
    future guest driver uses it to require the original owner's turn
    acknowledgement before requesting a seat proof.

    The signed challenge itself remains intact for the seat session; this
    wrapper supplies only its exact sidecar bytes.  A callback exception is
    deliberately propagated: the consumed controller cannot retry or open a
    seat request through this seam.
    """
    prepared = controller.prepare_next()
    if after_prepare is not None:
        after_prepare(prepared)
    challenge = prepared.challenge
    origin = OriginProofSidecar(
        record=challenge.origin_record,
        signature=challenge.origin_signature,
    )
    return session.open(challenge=challenge, origin=origin, target=target)


if __name__ == "__main__":
    coordinator = Path(__file__).with_name("direct-queued-coordinator.py")
    if not coordinator.is_file():
        raise SystemExit(69)
    runpy.run_path(os.fspath(coordinator), run_name="__main__")
