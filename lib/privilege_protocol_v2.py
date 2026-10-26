"""Canonical version-two onward-approval records with a bound origin proof.

The module only encodes and decodes detached records.  It neither verifies a
broker signature nor opens a PIN, transport, or execution path.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING

from privilege_protocol import (
    MAX_AGGREGATE_ARGUMENT_BYTES,
    MAX_APPROVAL_DEADLINE_NS,
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENTS,
    MAX_FRAME_BYTES,
    Invocation,
)

if TYPE_CHECKING:
    from typing import TypeGuard

_VERSION = 2
_CHALLENGE_PURPOSE = 6
_APPROVAL_PURPOSE = 7
_ORIGIN_PROOF_BINDING_MAGIC = b"POB\x02"
_APPROVAL_MAGIC = b"PAP\x02"
_DIGEST_BYTES = 32


class ProtocolV2Error(ValueError):
    """A version-two challenge, approval, or origin binding is invalid."""


class SignaturePurposeV2(IntEnum):
    """The two v2 signing purposes; purpose five remains reserved for status."""

    CHALLENGE_V2 = _CHALLENGE_PURPOSE
    APPROVAL_V2 = _APPROVAL_PURPOSE

    @property
    def namespace(self) -> bytes:
        """Return the fixed SSH signature namespace for this purpose."""
        return {
            SignaturePurposeV2.CHALLENGE_V2: b"omarchy-privilege-challenge-v2",
            SignaturePurposeV2.APPROVAL_V2: b"omarchy-privilege-approval-v2",
        }[self]


@dataclass(frozen=True, slots=True)
class ChallengeV2:
    """The signed v2 challenge for an onward request after origin verification."""

    protocol_version: int
    purpose: SignaturePurposeV2
    request_id: bytes
    target_preflight_nonce: bytes
    broker_boot_identity: bytes
    policy_generation: int
    route_id: bytes
    approval_deadline_ns: int
    requester: bytes
    target: bytes
    seat: bytes
    attested_original_caller_uid: int
    attested_original_caller_pid: int
    attested_original_caller_start_identity: int
    execution_uid: int
    selected_key: bytes
    administrator_policy: bytes
    origin_proof_binding: bytes
    invocation: Invocation


@dataclass(frozen=True, slots=True)
class ApprovalRecordV2:
    """The hardware-signed v2 approval record bound to one exact challenge."""

    protocol_version: int
    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    selected_key: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class _Reader:
    contents: bytes
    offset: int = 0

    def take(self, count: int) -> tuple[bytes, _Reader]:
        if count < 0 or count > len(self.contents) - self.offset:
            raise ProtocolV2Error("truncated version-two record")
        end = self.offset + count
        return self.contents[self.offset:end], _Reader(self.contents, end)

    def u32(self) -> tuple[int, _Reader]:
        value, following = self.take(4)
        return struct.unpack(">I", value)[0], following

    def i32(self) -> tuple[int, _Reader]:
        value, following = self.take(4)
        return struct.unpack(">i", value)[0], following

    def u64(self) -> tuple[int, _Reader]:
        value, following = self.take(8)
        return struct.unpack(">Q", value)[0], following

    def field(self, *, label: str, nonempty: bool = True) -> tuple[bytes, _Reader]:
        size, following = self.u32()
        value, following = following.take(size)
        _field(value, label=label, nonempty=nonempty)
        return value, following

    def binary_field(self, *, label: str) -> tuple[bytes, _Reader]:
        size, following = self.u32()
        value, following = following.take(size)
        _binary_field(value, label=label)
        return value, following

    def done(self) -> bool:
        return self.offset == len(self.contents)


def _bytes(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes):
        raise ProtocolV2Error(f"{label} must be bytes")
    return value


def _is_integer(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _identifier(value: object, *, size: int, label: str) -> bytes:
    identifier = _bytes(value, label=label)
    if len(identifier) != size or not any(identifier):
        raise ProtocolV2Error(f"{label} must be a nonzero {size}-byte identifier")
    return identifier


def _field(value: object, *, label: str, nonempty: bool = True) -> bytes:
    field = _bytes(value, label=label)
    if (nonempty and not field) or len(field) > MAX_FRAME_BYTES or b"\0" in field:
        raise ProtocolV2Error(f"{label} is not a bounded non-NUL field")
    return field


def _binary_field(value: object, *, label: str) -> bytes:
    field = _bytes(value, label=label)
    if not field or len(field) > MAX_FRAME_BYTES:
        raise ProtocolV2Error(f"{label} is not a bounded nonempty binary field")
    return field


def _u32(value: object, *, label: str) -> bytes:
    if not _is_integer(value) or not 0 <= value <= 0xFFFF_FFFF:
        raise ProtocolV2Error(f"{label} is outside uint32")
    return struct.pack(">I", value)


def _i32(value: object, *, label: str) -> bytes:
    if not _is_integer(value) or not -(2**31) <= value <= 2**31 - 1:
        raise ProtocolV2Error(f"{label} is outside int32")
    return struct.pack(">i", value)


def _u64(value: object, *, label: str) -> bytes:
    if not _is_integer(value) or not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF:
        raise ProtocolV2Error(f"{label} is outside uint64")
    return struct.pack(">Q", value)


def _length_field(value: object, *, label: str, nonempty: bool = True) -> bytes:
    field = _field(value, label=label, nonempty=nonempty)
    return _u32(len(field), label=f"{label} length") + field


def _binary_length_field(value: object, *, label: str) -> bytes:
    field = _binary_field(value, label=label)
    return _u32(len(field), label=f"{label} length") + field


def _validate_invocation(invocation: object) -> Invocation:
    if not isinstance(invocation, Invocation) or type(invocation.argv) is not tuple:
        raise ProtocolV2Error("invocation is invalid")
    if not 1 <= len(invocation.argv) <= MAX_ARGUMENTS:
        raise ProtocolV2Error("invocation has an invalid argument count")
    aggregate = 0
    for index, argument in enumerate(invocation.argv):
        argument_bytes = _field(argument, label=f"argument {index}", nonempty=False)
        if len(argument_bytes) > MAX_ARGUMENT_BYTES:
            raise ProtocolV2Error(f"argument {index} exceeds the byte limit")
        aggregate += len(argument_bytes)
    if aggregate > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise ProtocolV2Error("invocation arguments exceed the aggregate byte limit")
    _field(invocation.executable_path, label="executable path")
    _field(invocation.executable_identity, label="executable identity")
    _field(invocation.working_directory, label="working directory")
    _binary_field(invocation.environment_policy, label="environment policy")
    _field(invocation.output_machine, label="output machine")
    _u32(invocation.output_uid, label="output UID")
    return invocation


def _validate_challenge(challenge: object) -> ChallengeV2:
    if not isinstance(challenge, ChallengeV2):
        raise ProtocolV2Error("challenge has an invalid type")
    if challenge.protocol_version != _VERSION or challenge.purpose is not SignaturePurposeV2.CHALLENGE_V2:
        raise ProtocolV2Error("challenge has an unsupported version or purpose")
    _identifier(challenge.request_id, size=16, label="request ID")
    _identifier(challenge.target_preflight_nonce, size=32, label="target preflight nonce")
    _binary_field(challenge.broker_boot_identity, label="broker boot identity")
    _u64(challenge.policy_generation, label="policy generation")
    _identifier(challenge.route_id, size=16, label="route ID")
    if not _is_integer(challenge.approval_deadline_ns) or not 0 <= challenge.approval_deadline_ns <= MAX_APPROVAL_DEADLINE_NS:
        raise ProtocolV2Error("approval deadline is outside signed int64 nanoseconds")
    _field(challenge.requester, label="requester")
    _field(challenge.target, label="target")
    _field(challenge.seat, label="seat")
    if not _is_integer(challenge.attested_original_caller_uid) or challenge.attested_original_caller_uid <= 0:
        raise ProtocolV2Error("attested caller UID is invalid")
    if not _is_integer(challenge.attested_original_caller_pid) or challenge.attested_original_caller_pid <= 0:
        raise ProtocolV2Error("attested caller PID is invalid")
    if not _is_integer(challenge.attested_original_caller_start_identity) or challenge.attested_original_caller_start_identity <= 0:
        raise ProtocolV2Error("attested caller start identity is invalid")
    _u32(challenge.attested_original_caller_uid, label="attested caller UID")
    _i32(challenge.attested_original_caller_pid, label="attested caller PID")
    _u64(challenge.attested_original_caller_start_identity, label="attested caller start identity")
    _u32(challenge.execution_uid, label="execution UID")
    _field(challenge.selected_key, label="selected key")
    _field(challenge.administrator_policy, label="administrator policy")
    if len(_bytes(challenge.origin_proof_binding, label="origin proof binding")) != _DIGEST_BYTES:
        raise ProtocolV2Error("origin proof binding must be a 32-byte digest")
    _validate_invocation(challenge.invocation)
    return challenge


def _validate_approval(record: object) -> ApprovalRecordV2:
    if not isinstance(record, ApprovalRecordV2) or record.protocol_version != _VERSION:
        raise ProtocolV2Error("approval record has an unsupported version")
    _identifier(record.request_id, size=16, label="approval request ID")
    _identifier(record.route_id, size=16, label="approval route ID")
    _identifier(record.target_preflight_nonce, size=32, label="approval target preflight nonce")
    _field(record.selected_key, label="approval selected key")
    if len(_bytes(record.challenge_digest, label="approval challenge digest")) != _DIGEST_BYTES:
        raise ProtocolV2Error("approval challenge digest must be a 32-byte digest")
    return record


def origin_proof_binding_digest(origin_record: object, origin_signature: object) -> bytes:
    """Hash exact binary POR bytes and its signature under the POB v2 domain."""
    record = _binary_field(origin_record, label="origin record")
    signature = _binary_field(origin_signature, label="origin signature")
    preimage = (
        _ORIGIN_PROOF_BINDING_MAGIC
        + _u32(len(record), label="origin record length")
        + record
        + _u32(len(signature), label="origin signature length")
        + signature
    )
    if len(preimage) > MAX_FRAME_BYTES:
        raise ProtocolV2Error("origin proof binding preimage exceeds the frame limit")
    return hashlib.sha256(preimage).digest()


def encode_challenge_v2(challenge: object) -> bytes:
    """Encode one canonical v2 challenge without requesting a hardware signature."""
    value = _validate_challenge(challenge)
    invocation = value.invocation
    payload = b"".join(
        (
            _u32(value.protocol_version, label="protocol version"),
            bytes((int(value.purpose),)),
            value.request_id,
            value.target_preflight_nonce,
            _binary_length_field(value.broker_boot_identity, label="broker boot identity"),
            _u64(value.policy_generation, label="policy generation"),
            value.route_id,
            _u64(value.approval_deadline_ns, label="approval deadline"),
            _length_field(value.requester, label="requester"),
            _length_field(value.target, label="target"),
            _length_field(value.seat, label="seat"),
            _u32(value.attested_original_caller_uid, label="attested caller UID"),
            _i32(value.attested_original_caller_pid, label="attested caller PID"),
            _u64(value.attested_original_caller_start_identity, label="attested caller start identity"),
            _u32(value.execution_uid, label="execution UID"),
            _length_field(value.selected_key, label="selected key"),
            _length_field(value.administrator_policy, label="administrator policy"),
            value.origin_proof_binding,
            _u32(len(invocation.argv), label="argument count"),
            *(_length_field(argument, label="argument", nonempty=False) for argument in invocation.argv),
            _length_field(invocation.executable_path, label="executable path"),
            _length_field(invocation.executable_identity, label="executable identity"),
            _length_field(invocation.working_directory, label="working directory"),
            _binary_length_field(invocation.environment_policy, label="environment policy"),
            b"\x00",
            _length_field(invocation.output_machine, label="output machine"),
            _u32(invocation.output_uid, label="output UID"),
        )
    )
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolV2Error("challenge exceeds the frame limit")
    return _u32(len(payload), label="challenge frame length") + payload


def decode_challenge_v2(frame: object) -> ChallengeV2:
    """Decode one complete canonical v2 challenge and reject every other version."""
    encoded = _bytes(frame, label="challenge frame")
    reader = _Reader(encoded)
    payload_size, reader = reader.u32()
    if payload_size > MAX_FRAME_BYTES or payload_size != len(encoded) - 4:
        raise ProtocolV2Error("challenge frame length is invalid")
    payload, reader = reader.take(payload_size)
    if not reader.done():
        raise ProtocolV2Error("challenge frame has trailing bytes")
    reader = _Reader(payload)
    version, reader = reader.u32()
    purpose_raw, reader = reader.take(1)
    if version != _VERSION or purpose_raw != bytes((SignaturePurposeV2.CHALLENGE_V2,)):
        raise ProtocolV2Error("challenge has an unsupported version or purpose")
    request_id, reader = reader.take(16)
    nonce, reader = reader.take(32)
    boot, reader = reader.binary_field(label="broker boot identity")
    policy_generation, reader = reader.u64()
    route_id, reader = reader.take(16)
    deadline, reader = reader.u64()
    requester, reader = reader.field(label="requester")
    target, reader = reader.field(label="target")
    seat, reader = reader.field(label="seat")
    caller_uid, reader = reader.u32()
    caller_pid, reader = reader.i32()
    caller_start, reader = reader.u64()
    execution_uid, reader = reader.u32()
    selected_key, reader = reader.field(label="selected key")
    administrator_policy, reader = reader.field(label="administrator policy")
    origin_binding, reader = reader.take(_DIGEST_BYTES)
    argument_count, reader = reader.u32()
    if argument_count > MAX_ARGUMENTS:
        raise ProtocolV2Error("challenge has an invalid argument count")
    argv: list[bytes] = []
    for _ in range(argument_count):
        argument, reader = reader.field(label="argument", nonempty=False)
        argv.append(argument)
    executable_path, reader = reader.field(label="executable path")
    executable_identity, reader = reader.field(label="executable identity")
    working_directory, reader = reader.field(label="working directory")
    environment_policy, reader = reader.binary_field(label="environment policy")
    stdin_policy, reader = reader.take(1)
    output_machine, reader = reader.field(label="output machine")
    output_uid, reader = reader.u32()
    if stdin_policy != b"\x00" or not reader.done():
        raise ProtocolV2Error("challenge is noncanonical")
    challenge = ChallengeV2(
        protocol_version=version,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=request_id,
        target_preflight_nonce=nonce,
        broker_boot_identity=boot,
        policy_generation=policy_generation,
        route_id=route_id,
        approval_deadline_ns=deadline,
        requester=requester,
        target=target,
        seat=seat,
        attested_original_caller_uid=caller_uid,
        attested_original_caller_pid=caller_pid,
        attested_original_caller_start_identity=caller_start,
        execution_uid=execution_uid,
        selected_key=selected_key,
        administrator_policy=administrator_policy,
        origin_proof_binding=origin_binding,
        invocation=Invocation(
            argv=tuple(argv),
            executable_path=executable_path,
            executable_identity=executable_identity,
            working_directory=working_directory,
            environment_policy=environment_policy,
            output_machine=output_machine,
            output_uid=output_uid,
        ),
    )
    _validate_challenge(challenge)
    return challenge


def encode_approval_record_v2(record: object) -> bytes:
    """Encode one canonical PAP v2 approval record."""
    value = _validate_approval(record)
    encoded = b"".join(
        (
            _APPROVAL_MAGIC,
            _u32(value.protocol_version, label="approval version"),
            value.request_id,
            value.route_id,
            value.target_preflight_nonce,
            _length_field(value.selected_key, label="approval selected key"),
            value.challenge_digest,
        )
    )
    if len(encoded) > MAX_FRAME_BYTES:
        raise ProtocolV2Error("approval record exceeds the frame limit")
    return encoded


def decode_approval_record_v2(record: object) -> ApprovalRecordV2:
    """Decode one canonical PAP v2 approval record and reject PAP v1."""
    encoded = _bytes(record, label="approval record")
    if len(encoded) > MAX_FRAME_BYTES:
        raise ProtocolV2Error("approval record exceeds the frame limit")
    reader = _Reader(encoded)
    magic, reader = reader.take(4)
    version, reader = reader.u32()
    request_id, reader = reader.take(16)
    route_id, reader = reader.take(16)
    nonce, reader = reader.take(32)
    selected_key, reader = reader.field(label="approval selected key")
    challenge_digest, reader = reader.take(_DIGEST_BYTES)
    if magic != _APPROVAL_MAGIC or version != _VERSION or not reader.done():
        raise ProtocolV2Error("approval record is noncanonical or has the wrong version")
    result = ApprovalRecordV2(
        protocol_version=version,
        request_id=request_id,
        route_id=route_id,
        target_preflight_nonce=nonce,
        selected_key=selected_key,
        challenge_digest=challenge_digest,
    )
    _validate_approval(result)
    return result


def approval_record_v2_for_challenge(challenge: object) -> ApprovalRecordV2:
    """Bind one PAP v2 record to the exact canonical framed v2 challenge."""
    value = _validate_challenge(challenge)
    frame = encode_challenge_v2(value)
    return ApprovalRecordV2(
        protocol_version=_VERSION,
        request_id=value.request_id,
        route_id=value.route_id,
        target_preflight_nonce=value.target_preflight_nonce,
        selected_key=value.selected_key,
        challenge_digest=hashlib.sha256(frame).digest(),
    )
