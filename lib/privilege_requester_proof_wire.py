"""Canonical PRPQ/PRPA v1 records for requester-origin proof submission.

The module only encodes and decodes bounded records.  It does not open a
socket, identify a local process, access a signing key, or verify signatures.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum

from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import (
    MAX_AGGREGATE_ARGUMENT_BYTES,
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENTS,
    MAX_FRAME_BYTES,
    Invocation,
    PublicKey,
)

_REQUEST_MAGIC = b"PRPQ\x01"
_RESPONSE_MAGIC = b"PRPA\x01"
_INVOCATION_MAGIC = b"PIV\x01"
_ORIGIN_MAGIC = b"POR\x01"
_SUCCESS_TAG = 0
_REFUSAL_TAG = 0xFF
_IDENTIFIER_BYTES = 16
_NONCE_BYTES = 32
_DIGEST_BYTES = hashlib.sha256().digest_size
_MAX_BOOT_IDENTITY_BYTES = 32
_MAX_ORIGIN_RECORD_BYTES = 2_048


class RequesterProofProtocolError(ValueError):
    """A PRPQ, PRPA, PIV, or POR record is malformed or noncanonical."""


class RequesterProofError(IntEnum):
    """The closed native error set carried by one PRPA refusal."""

    INVALID_INPUT = 0
    UNSUPPORTED_OPERATION = 1
    DENIED = 2
    EXPIRED = 3
    CANCELLED = 4
    UNAVAILABLE = 5
    UNKNOWN_EXECUTION_OUTCOME = 6


class RequesterProofRefusal(RequesterProofProtocolError):
    """The requester broker explicitly refused one proof submission."""

    error: RequesterProofError

    def __init__(self, error: RequesterProofError) -> None:
        super().__init__(f"requester proof refused ({error.name.lower()})")
        self.error = error


@dataclass(frozen=True, slots=True)
class RequesterProofRequest:
    """One target-issued notice plus the complete canonical invocation."""

    notice: OriginRelayPreflightSuccess
    invocation: Invocation


@dataclass(frozen=True, slots=True)
class RequesterProofSuccess:
    """One root-broker-issued canonical origin proof and detached signature."""

    proof: OriginProof
    sidecar: OriginProofSidecar


RequesterProofResponse = RequesterProofSuccess


@dataclass(frozen=True, slots=True)
class _Reader:
    contents: bytes
    offset: int = 0

    def take(self, count: int) -> tuple[bytes, _Reader]:
        if count < 0 or count > len(self.contents) - self.offset:
            raise RequesterProofProtocolError("requester proof record is truncated")
        end = self.offset + count
        return self.contents[self.offset : end], _Reader(self.contents, end)

    def byte(self) -> tuple[int, _Reader]:
        value, following = self.take(1)
        return value[0], following

    def u32(self) -> tuple[int, _Reader]:
        value, following = self.take(4)
        return int.from_bytes(value, "big"), following

    def u64(self) -> tuple[int, _Reader]:
        value, following = self.take(8)
        return int.from_bytes(value, "big"), following

    def blob(self, *, maximum: int, nonempty: bool = True) -> tuple[bytes, _Reader]:
        size, following = self.u32()
        if size > maximum or (nonempty and size == 0):
            raise RequesterProofProtocolError("requester proof field has an invalid length")
        return following.take(size)

    def done(self) -> bool:
        return self.offset == len(self.contents)


def _bounded_bytes(value: object, *, label: str, maximum: int, nonempty: bool = True) -> bytes:
    if not isinstance(value, bytes) or len(value) > maximum or (nonempty and not value):
        raise RequesterProofProtocolError(f"{label} is not a bounded byte field")
    return value


def _identifier(value: object, *, label: str, size: int) -> bytes:
    identifier = _bounded_bytes(value, label=label, maximum=size)
    if len(identifier) != size or not any(identifier):
        raise RequesterProofProtocolError(f"{label} is not a nonzero {size}-byte identifier")
    return identifier


def _boot_identity(value: object) -> bytes:
    return _identifier(
        value,
        label="target boot identity",
        size=_MAX_BOOT_IDENTITY_BYTES,
    )


def _policy_generation(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF
    ):
        raise RequesterProofProtocolError("target policy generation is invalid")
    return value


def _u32(value: object, *, label: str) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFF_FFFF:
        raise RequesterProofProtocolError(f"{label} is outside the unsigned 32-bit range")
    return struct.pack(">I", value)


def _u64(value: object, *, label: str) -> bytes:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF
    ):
        raise RequesterProofProtocolError(f"{label} is outside the unsigned 64-bit range")
    return struct.pack(">Q", value)


def _blob(value: object, *, label: str, maximum: int, nonempty: bool = True) -> bytes:
    field = _bounded_bytes(value, label=label, maximum=maximum, nonempty=nonempty)
    return _u32(len(field), label=f"{label} length") + field


def encode_invocation_record(invocation: object) -> bytes:
    """Encode the exact PIV v1 record accepted by the native requester service."""
    if not isinstance(invocation, Invocation):
        raise RequesterProofProtocolError("PIV invocation has an unsupported type")
    if not 1 <= len(invocation.argv) <= MAX_ARGUMENTS:
        raise RequesterProofProtocolError("PIV argument count is invalid")
    arguments = tuple(
        _bounded_bytes(
            argument,
            label="PIV argument",
            maximum=MAX_ARGUMENT_BYTES,
            nonempty=False,
        )
        for argument in invocation.argv
    )
    if any(b"\0" in argument for argument in arguments) or sum(
        len(argument) for argument in arguments
    ) > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise RequesterProofProtocolError("PIV arguments exceed their aggregate bound")
    invocation_fields = (
        invocation.executable_path,
        invocation.executable_identity,
        invocation.working_directory,
        invocation.output_machine,
    )
    if any(b"\0" in field for field in invocation_fields):
        raise RequesterProofProtocolError("PIV field contains NUL")
    environment_policy = _bounded_bytes(
        invocation.environment_policy,
        label="PIV environment policy",
        maximum=MAX_FRAME_BYTES,
    )
    encoded = b"".join(
        (
            _INVOCATION_MAGIC,
            _u32(len(arguments), label="PIV argument count"),
            *(
                _blob(
                    argument,
                    label="PIV argument",
                    maximum=MAX_ARGUMENT_BYTES,
                    nonempty=False,
                )
                for argument in arguments
            ),
            _blob(invocation.executable_path, label="PIV executable path", maximum=MAX_FRAME_BYTES),
            _blob(
                invocation.executable_identity,
                label="PIV executable identity",
                maximum=MAX_FRAME_BYTES,
            ),
            _blob(
                invocation.working_directory,
                label="PIV working directory",
                maximum=MAX_FRAME_BYTES,
            ),
            _blob(
                environment_policy,
                label="PIV environment policy",
                maximum=MAX_FRAME_BYTES,
            ),
            b"\0",
            _blob(
                invocation.output_machine,
                label="PIV output machine",
                maximum=MAX_FRAME_BYTES,
            ),
            _u32(invocation.output_uid, label="PIV output UID"),
        )
    )
    if len(encoded) > MAX_FRAME_BYTES:
        raise RequesterProofProtocolError("PIV record exceeds the frame bound")
    return encoded


def invocation_digest(invocation: object) -> bytes:
    """Return the SHA-256 digest that binds a native PIV record into PRPQ."""
    return hashlib.sha256(encode_invocation_record(invocation)).digest()


def decode_invocation_record(record: bytes) -> Invocation:
    """Decode one complete canonical PIV record with the closed stdin policy."""
    if not 5 <= len(record) <= MAX_FRAME_BYTES:
        raise RequesterProofProtocolError("PIV record has an invalid length")
    reader = _Reader(record)
    magic, reader = reader.take(len(_INVOCATION_MAGIC))
    if magic != _INVOCATION_MAGIC:
        raise RequesterProofProtocolError("PIV record has the wrong magic")
    count, reader = reader.u32()
    if not 1 <= count <= MAX_ARGUMENTS:
        raise RequesterProofProtocolError("PIV record has an invalid argument count")
    arguments: list[bytes] = []
    for _ in range(count):
        argument, reader = reader.blob(maximum=MAX_ARGUMENT_BYTES, nonempty=False)
        if b"\0" in argument:
            raise RequesterProofProtocolError("PIV argument contains NUL")
        arguments.append(argument)
    if sum(len(argument) for argument in arguments) > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise RequesterProofProtocolError("PIV arguments exceed their aggregate bound")
    executable_path, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    executable_identity, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    working_directory, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    environment_policy, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    stdin_policy, reader = reader.byte()
    output_machine, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    output_uid, reader = reader.u32()
    invocation = Invocation(
        argv=tuple(arguments),
        executable_path=executable_path,
        executable_identity=executable_identity,
        working_directory=working_directory,
        environment_policy=environment_policy,
        output_machine=output_machine,
        output_uid=output_uid,
    )
    if stdin_policy != 0 or not reader.done() or encode_invocation_record(invocation) != record:
        raise RequesterProofProtocolError("PIV record is noncanonical")
    return invocation


def encode_origin_record(proof: OriginProof) -> bytes:
    caller_uid = _u64(proof.caller_uid, label="POR caller UID")
    caller_pid = _u64(proof.caller_pid, label="POR caller PID")
    caller_start = _u64(proof.caller_start_identity, label="POR caller start identity")
    if not 1 <= proof.caller_uid <= 0xFFFF_FFFF or not 1 <= proof.caller_pid <= 0x7FFF_FFFF:
        raise RequesterProofProtocolError("POR caller identity is invalid")
    if proof.caller_start_identity == 0:
        raise RequesterProofProtocolError("POR caller start identity is invalid")
    encoded = b"".join(
        (
            _ORIGIN_MAGIC,
            _identifier(proof.route_id, label="POR route ID", size=_IDENTIFIER_BYTES),
            _identifier(proof.request_id, label="POR request ID", size=_IDENTIFIER_BYTES),
            _identifier(proof.target_preflight_nonce, label="POR target nonce", size=_NONCE_BYTES),
            caller_uid,
            caller_pid,
            caller_start,
            _blob(proof.invocation_digest, label="POR invocation digest", maximum=_DIGEST_BYTES),
            _blob(proof.requester_broker.value, label="POR requester broker", maximum=MAX_FRAME_BYTES),
        )
    )
    if len(proof.invocation_digest) != _DIGEST_BYTES or len(encoded) > _MAX_ORIGIN_RECORD_BYTES:
        raise RequesterProofProtocolError("POR record is invalid")
    return encoded


def _decode_origin_record(record: bytes) -> OriginProof:
    if not 5 <= len(record) <= _MAX_ORIGIN_RECORD_BYTES:
        raise RequesterProofProtocolError("POR record has an invalid length")
    reader = _Reader(record)
    magic, reader = reader.take(len(_ORIGIN_MAGIC))
    if magic != _ORIGIN_MAGIC:
        raise RequesterProofProtocolError("POR record has the wrong magic")
    route_id, reader = reader.take(_IDENTIFIER_BYTES)
    request_id, reader = reader.take(_IDENTIFIER_BYTES)
    nonce, reader = reader.take(_NONCE_BYTES)
    caller_uid, reader = reader.u64()
    caller_pid, reader = reader.u64()
    caller_start_identity, reader = reader.u64()
    digest, reader = reader.blob(maximum=_DIGEST_BYTES)
    requester_broker, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    proof = OriginProof(
        route_id=_identifier(route_id, label="POR route ID", size=_IDENTIFIER_BYTES),
        request_id=_identifier(request_id, label="POR request ID", size=_IDENTIFIER_BYTES),
        target_preflight_nonce=_identifier(nonce, label="POR target nonce", size=_NONCE_BYTES),
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        invocation_digest=digest,
        requester_broker=PublicKey(requester_broker),
    )
    if (
        not reader.done()
        or len(digest) != _DIGEST_BYTES
        or encode_origin_record(proof) != record
    ):
        raise RequesterProofProtocolError("POR record is noncanonical")
    return proof


def _notice_bytes(notice: OriginRelayPreflightSuccess, *, digest: bytes) -> bytes:
    return b"".join(
        (
            _identifier(notice.request_id, label="request ID", size=_IDENTIFIER_BYTES),
            _identifier(notice.route_id, label="route ID", size=_IDENTIFIER_BYTES),
            _identifier(notice.target_nonce, label="target nonce", size=_NONCE_BYTES),
            _blob(_boot_identity(notice.target_boot_identity), label="target boot identity", maximum=_MAX_BOOT_IDENTITY_BYTES),
            _u64(_policy_generation(notice.policy_generation), label="target policy generation"),
            _identifier(digest, label="invocation digest", size=_DIGEST_BYTES),
        )
    )


def encode_requester_proof_request(request: object) -> bytes:
    """Encode one PRPQ request with a canonical PIV record and matching digest."""
    if not isinstance(request, RequesterProofRequest):
        raise RequesterProofProtocolError("requester proof request has an unsupported type")
    invocation_record = encode_invocation_record(request.invocation)
    digest = hashlib.sha256(invocation_record).digest()
    if request.notice.invocation_digest != digest:
        raise RequesterProofProtocolError("target preflight does not bind the invocation")
    encoded = _REQUEST_MAGIC + _notice_bytes(request.notice, digest=digest) + _blob(
        invocation_record,
        label="canonical invocation",
        maximum=MAX_FRAME_BYTES,
    )
    if len(encoded) > MAX_FRAME_BYTES:
        raise RequesterProofProtocolError("PRPQ request exceeds the broker byte limit")
    return encoded


def decode_requester_proof_request(frame: bytes) -> RequesterProofRequest:
    """Decode one canonical PRPQ request without trusting caller identity metadata."""
    if not 5 <= len(frame) <= MAX_FRAME_BYTES or not frame.startswith(_REQUEST_MAGIC):
        raise RequesterProofProtocolError("PRPQ request has the wrong magic or length")
    reader = _Reader(frame, len(_REQUEST_MAGIC))
    request_id, reader = reader.take(_IDENTIFIER_BYTES)
    route_id, reader = reader.take(_IDENTIFIER_BYTES)
    target_nonce, reader = reader.take(_NONCE_BYTES)
    boot_identity, reader = reader.blob(maximum=_MAX_BOOT_IDENTITY_BYTES)
    policy_generation, reader = reader.u64()
    digest, reader = reader.take(_DIGEST_BYTES)
    invocation_record, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    invocation = decode_invocation_record(invocation_record)
    notice = OriginRelayPreflightSuccess(
        request_id=_identifier(request_id, label="request ID", size=_IDENTIFIER_BYTES),
        route_id=_identifier(route_id, label="route ID", size=_IDENTIFIER_BYTES),
        target_nonce=_identifier(target_nonce, label="target nonce", size=_NONCE_BYTES),
        target_boot_identity=_boot_identity(boot_identity),
        policy_generation=_policy_generation(policy_generation),
        invocation_digest=_identifier(digest, label="invocation digest", size=_DIGEST_BYTES),
    )
    request = RequesterProofRequest(notice=notice, invocation=invocation)
    if not reader.done() or encode_requester_proof_request(request) != frame:
        raise RequesterProofProtocolError("PRPQ request is noncanonical")
    return request


def encode_requester_proof_response(response: object) -> bytes:
    """Encode one canonical PRPA success or typed refusal."""
    if isinstance(response, RequesterProofSuccess):
        record = encode_origin_record(response.proof)
        if response.sidecar.record != record:
            raise RequesterProofProtocolError("PRPA origin record does not match its proof")
        return _RESPONSE_MAGIC + bytes((_SUCCESS_TAG,)) + _blob(
            record, label="PRPA origin record", maximum=_MAX_ORIGIN_RECORD_BYTES
        ) + _blob(response.sidecar.signature, label="PRPA origin signature", maximum=MAX_FRAME_BYTES)
    if isinstance(response, RequesterProofRefusal):
        return _RESPONSE_MAGIC + bytes((_REFUSAL_TAG, response.error))
    raise RequesterProofProtocolError("PRPA response has an unsupported type")


def decode_requester_proof_response(frame: bytes) -> RequesterProofResponse:
    """Decode one PRPA response, raising a typed exception for a refusal."""
    if not 6 <= len(frame) <= MAX_FRAME_BYTES or not frame.startswith(_RESPONSE_MAGIC):
        raise RequesterProofProtocolError("PRPA response has the wrong magic or length")
    tag = frame[len(_RESPONSE_MAGIC)]
    reader = _Reader(frame, len(_RESPONSE_MAGIC) + 1)
    if tag == _REFUSAL_TAG:
        code, reader = reader.byte()
        if not reader.done():
            raise RequesterProofProtocolError("PRPA refusal has trailing bytes")
        try:
            error = RequesterProofError(code)
        except ValueError as exception:
            raise RequesterProofProtocolError("PRPA refusal has an unknown error") from exception
        raise RequesterProofRefusal(error)
    if tag != _SUCCESS_TAG:
        raise RequesterProofProtocolError("PRPA response has an unsupported tag")
    record, reader = reader.blob(maximum=_MAX_ORIGIN_RECORD_BYTES)
    signature, reader = reader.blob(maximum=MAX_FRAME_BYTES)
    proof = _decode_origin_record(record)
    response = RequesterProofSuccess(
        proof=proof, sidecar=OriginProofSidecar(record=record, signature=signature)
    )
    if not reader.done() or encode_requester_proof_response(response) != frame:
        raise RequesterProofProtocolError("PRPA response is noncanonical")
    return response
