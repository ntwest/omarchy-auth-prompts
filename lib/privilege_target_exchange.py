"""Canonical detached PTXQ/PTXA records for target-exchange orchestration.

This module is deliberately transport-only.  It does not contact SSH, open a
security key, verify signatures, perform authorization, or run a command.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, final

from privilege_origin_v2 import OriginProof
from privilege_protocol import (
    MAX_AGGREGATE_ARGUMENT_BYTES,
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENTS,
    MAX_FRAME_BYTES,
    Invocation,
    PublicKey,
)
from privilege_protocol_v2 import (
    ApprovalRecordV2,
    ChallengeV2,
    ProtocolV2Error,
    decode_approval_record_v2,
    decode_challenge_v2,
    encode_approval_record_v2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_seat_wire import (
    SeatFreshnessChallenge,
    SeatWireProtocolError,
    SignedSeatBootProof,
    SignedSeatObservation,
    decode_seat_boot_proof_record,
    decode_seat_freshness_challenge,
    decode_seat_observation_record,
    encode_seat_boot_proof_record,
    encode_seat_freshness_challenge,
    encode_seat_observation_record,
)
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbeError,
    TargetAdmissionProbeRequest,
    decode_target_admission_probe,
    decode_target_admission_probe_request,
    encode_target_admission_probe,
    encode_target_admission_probe_request,
)

if TYPE_CHECKING:
    from typing import TypeGuard

_REQUEST_MAGIC = b"PTXQ\x01"
_RESPONSE_MAGIC = b"PTXA\x01"
_RESULT_MAGIC = b"PTXR\x01"
_ORIGIN_MAGIC = b"POR\x01"
_INVOCATION_MAGIC = b"PIV\x01"
_STATUS_MAGIC = b"PST\x01"
_STATUS_OUTCOME_TAG = 3
_RESULT_PURPOSE = 0xB8
_SUCCESS_TAG = 0
_REFUSAL_TAG = 0xFF
_MAX_MACHINE_IDENTITY_BYTES = 512
_MAX_ORIGIN_RECORD_BYTES = 2_048
_MAX_APPROVAL_RECORD_BYTES = 2_048
_MAX_STATUS_OUTCOME_RECORD_BYTES = 2_048
_MAX_RESULT_RECORD_BYTES = 4_096
_MAX_SEAT_RECORD_BYTES = 4_096
_DIGEST_BYTES = hashlib.sha256().digest_size


class TargetExchangeProtocolError(ValueError):
    """A PTXQ, PTXA, PTXR, PIV, POR, or embedded PST record is malformed."""


class TargetExchangeOperation(IntEnum):
    """The closed target-exchange operation set encoded in PTX records."""

    PREPARE = 1
    APPROVE = 2
    CANCEL = 3
    ACTIVE_RESULT = 4
    SEAT_BOOT_PROOF = 5
    SEAT_OBSERVATION = 6
    ADMISSION_PROBE = 7


class TargetExchangeError(IntEnum):
    """The native refusal values that can appear in a PTXA refusal."""

    INVALID_INPUT = 0
    UNSUPPORTED_OPERATION = 1
    DENIED = 2
    EXPIRED = 3
    CANCELLED = 4
    UNAVAILABLE = 5
    UNKNOWN_EXECUTION_OUTCOME = 6


class TargetOutcomeKind(IntEnum):
    """The closed native PST execution-state set embedded in PTXR."""

    UNKNOWN = 0
    NOT_STARTED = 1
    COMMITTED = 2
    EXITED = 3
    SIGNALED = 4


@dataclass(frozen=True, slots=True)
class TargetExchangePacketMetadata:
    """Kernel packet facts that a local SOCK_SEQPACKET receiver must supply."""

    received_file_descriptors: int = 0
    packet_truncated: bool = False
    control_truncated: bool = False


@dataclass(frozen=True, slots=True)
class TargetPrepareRequest:
    """A canonical PIV invocation and its retained requester POR proof."""

    invocation: Invocation
    attestation: OriginProof
    origin_record: bytes
    origin_signature: bytes


@dataclass(frozen=True, slots=True)
class TargetAdmissionProbeSuccess:
    """A target-signed proof that the prepared request is still pre-commit."""

    probe: SignedTargetAdmissionProbe


@dataclass(frozen=True, slots=True)
class TargetApproval:
    """A complete canonical PAP v2 approval plus its hardware signature facts."""

    record: ApprovalRecordV2
    signature: bytes
    user_present: bool = True
    user_verified: bool = True


@dataclass(frozen=True, slots=True)
class TargetApproveRequest:
    """The fixed hardware approval request accepted by the target."""

    approval: TargetApproval


@dataclass(frozen=True, slots=True)
class TargetCancelRequest:
    """A cancellation request bound solely to one nonzero request identifier."""

    request_id: bytes


@dataclass(frozen=True, slots=True)
class TargetActiveResultRequest:
    """A query for the active result bound solely to one request identifier."""

    request_id: bytes


@dataclass(frozen=True, slots=True)
class TargetSeatBootProofRequest:
    """A signed canonical SBP v1 proof submitted by the approval seat."""

    proof: SignedSeatBootProof


@dataclass(frozen=True, slots=True)
class TargetSeatObservationRequest:
    """A signed canonical SOB v1 observation submitted by the approval seat."""

    observation: SignedSeatObservation


@dataclass(frozen=True, slots=True)
class TargetExecutionOutcome:
    """The exact PST outcome bindings retained by a target execution result."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes
    kind: TargetOutcomeKind
    code: int | None = None


@dataclass(frozen=True, slots=True)
class TargetExecutionResult:
    """An operation-bound target result before it receives a target signature."""

    operation: TargetExchangeOperation
    outcome: TargetExecutionOutcome


@dataclass(frozen=True, slots=True)
class SignedTargetExecutionResult:
    """A target-signed canonical PTXR record and its enrolled signing identity."""

    state: TargetExecutionResult
    record: bytes
    signature: bytes
    signer: PublicKey


@dataclass(frozen=True, slots=True)
class SignedTargetChallenge:
    """A target-signed ChallengeV2 and the exact requester POR that bound it."""

    challenge: ChallengeV2
    frame: bytes
    signature: bytes
    signer: PublicKey
    origin_record: bytes
    origin_signature: bytes
    origin_signer: PublicKey


@dataclass(frozen=True, slots=True)
class TargetPrepareSuccess:
    """The response to PREPARE, containing a signed target challenge."""

    challenge: SignedTargetChallenge


@dataclass(frozen=True, slots=True)
class TargetApproveSuccess:
    """The response to APPROVE, containing a signed target result."""

    result: SignedTargetExecutionResult


@dataclass(frozen=True, slots=True)
class TargetCancelSuccess:
    """The response to CANCEL, containing a signed target result."""

    result: SignedTargetExecutionResult


@dataclass(frozen=True, slots=True)
class TargetActiveResultSuccess:
    """The response to ACTIVE_RESULT, containing a signed target result."""

    result: SignedTargetExecutionResult


@dataclass(frozen=True, slots=True)
class TargetSeatBootProofSuccess:
    """The next SOFQ challenge after a verified seat boot proof."""

    challenge: SeatFreshnessChallenge


@dataclass(frozen=True, slots=True)
class TargetSeatObservationSuccess:
    """The next SOFQ challenge after a verified unlocked observation."""

    next_challenge: SeatFreshnessChallenge


@dataclass(frozen=True, slots=True)
class TargetExchangeRefusal:
    """An unsigned target-exchange refusal whose operation stays explicit."""

    operation: TargetExchangeOperation
    error: TargetExchangeError


type TargetExchangeRequest = (
    TargetPrepareRequest
    | TargetApproveRequest
    | TargetCancelRequest
    | TargetActiveResultRequest
    | TargetSeatBootProofRequest
    | TargetSeatObservationRequest
    | TargetAdmissionProbeRequest
)
type TargetExchangeResponse = (
    TargetPrepareSuccess
    | TargetApproveSuccess
    | TargetCancelSuccess
    | TargetActiveResultSuccess
    | TargetSeatBootProofSuccess
    | TargetSeatObservationSuccess
    | TargetAdmissionProbeSuccess
    | TargetExchangeRefusal
)


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise TargetExchangeProtocolError("truncated target-exchange record")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def byte(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def blob(self, *, maximum: int) -> bytes:
        length = self.u32()
        if not 0 < length <= maximum:
            raise TargetExchangeProtocolError(
                "target-exchange blob has an invalid length"
            )
        return self.take(length)

    def field(self, *, maximum: int, nonempty: bool = True) -> bytes:
        length = self.u32()
        if length > maximum or (nonempty and length == 0):
            raise TargetExchangeProtocolError(
                "target-exchange field has an invalid length"
            )
        return self.take(length)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _is_integer(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _bounded_bytes(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise TargetExchangeProtocolError(
            f"{label} is not a bounded nonempty byte string"
        )
    return value


def _wire_bytes(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes):
        raise TargetExchangeProtocolError(f"{label} is not a byte string")
    return value


def _identifier(value: object, *, label: str, size: int) -> bytes:
    identifier = _bounded_bytes(value, label=label, maximum=size)
    if len(identifier) != size or not any(identifier):
        raise TargetExchangeProtocolError(
            f"{label} is not a nonzero {size}-byte identifier"
        )
    return identifier


def _field(value: object, *, label: str, maximum: int, nonempty: bool = True) -> bytes:
    if (
        not isinstance(value, bytes)
        or len(value) > maximum
        or (nonempty and not value)
        or b"\0" in value
    ):
        raise TargetExchangeProtocolError(f"{label} is not a bounded non-NUL field")
    return value


def _blob(value: object, *, label: str, maximum: int) -> bytes:
    field = _bounded_bytes(value, label=label, maximum=maximum)
    return len(field).to_bytes(4, "big") + field


def _length_field(
    value: object, *, label: str, maximum: int, nonempty: bool = True
) -> bytes:
    field = _field(value, label=label, maximum=maximum, nonempty=nonempty)
    return len(field).to_bytes(4, "big") + field


def _binary_length_field(value: object, *, label: str, maximum: int) -> bytes:
    field = _bounded_bytes(value, label=label, maximum=maximum)
    return len(field).to_bytes(4, "big") + field


def _u32(value: object, *, label: str) -> bytes:
    if not _is_integer(value) or not 0 <= value <= 0xFFFF_FFFF:
        raise TargetExchangeProtocolError(f"{label} is outside uint32")
    return struct.pack(">I", value)


def _valid_metadata(metadata: TargetExchangePacketMetadata) -> bool:
    return (
        _is_integer(metadata.received_file_descriptors)
        and metadata.received_file_descriptors == 0
        and metadata.packet_truncated is False
        and metadata.control_truncated is False
    )


def _operation(value: object) -> TargetExchangeOperation:
    if not isinstance(value, TargetExchangeOperation):
        raise TargetExchangeProtocolError("target-exchange operation is invalid")
    return value


def _exchange_error(value: object) -> TargetExchangeError:
    if not isinstance(value, TargetExchangeError):
        raise TargetExchangeProtocolError("PTXA refusal error is invalid")
    return value


def _result_operation(operation: TargetExchangeOperation) -> TargetExchangeOperation:
    if operation not in {
        TargetExchangeOperation.APPROVE,
        TargetExchangeOperation.CANCEL,
        TargetExchangeOperation.ACTIVE_RESULT,
    }:
        raise TargetExchangeProtocolError("PTXR cannot carry the requested operation")
    return operation


def _frame_has_header(frame: object, magic: bytes) -> bool:
    return (
        isinstance(frame, bytes)
        and len(frame) <= MAX_FRAME_BYTES
        and len(frame) >= len(magic) + 1
        and frame.startswith(magic)
    )


def _encode_invocation_record(invocation: object) -> bytes:
    if not isinstance(invocation, Invocation) or type(invocation.argv) is not tuple:
        raise TargetExchangeProtocolError("PIV invocation is invalid")
    if not 1 <= len(invocation.argv) <= MAX_ARGUMENTS:
        raise TargetExchangeProtocolError("PIV has an invalid argument count")
    arguments: list[bytes] = []
    aggregate = 0
    for index, argument in enumerate(invocation.argv):
        validated = _field(
            argument,
            label=f"PIV argument {index}",
            maximum=MAX_ARGUMENT_BYTES,
            nonempty=False,
        )
        aggregate += len(validated)
        arguments.append(validated)
    if aggregate > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise TargetExchangeProtocolError("PIV arguments exceed their aggregate bound")
    executable_path = _field(
        invocation.executable_path,
        label="PIV executable path",
        maximum=MAX_FRAME_BYTES,
    )
    executable_identity = _field(
        invocation.executable_identity,
        label="PIV executable identity",
        maximum=MAX_FRAME_BYTES,
    )
    working_directory = _field(
        invocation.working_directory,
        label="PIV working directory",
        maximum=MAX_FRAME_BYTES,
    )
    environment_policy = _bounded_bytes(
        invocation.environment_policy,
        label="PIV environment policy",
        maximum=MAX_FRAME_BYTES,
    )
    output_machine = _field(
        invocation.output_machine,
        label="PIV output machine",
        maximum=MAX_FRAME_BYTES,
    )
    encoded = b"".join(
        (
            _INVOCATION_MAGIC,
            _u32(len(arguments), label="PIV argument count"),
            *(
                _length_field(
                    argument,
                    label="PIV argument",
                    maximum=MAX_ARGUMENT_BYTES,
                    nonempty=False,
                )
                for argument in arguments
            ),
            _length_field(
                executable_path, label="PIV executable path", maximum=MAX_FRAME_BYTES
            ),
            _length_field(
                executable_identity,
                label="PIV executable identity",
                maximum=MAX_FRAME_BYTES,
            ),
            _length_field(
                working_directory,
                label="PIV working directory",
                maximum=MAX_FRAME_BYTES,
            ),
            _binary_length_field(
                environment_policy,
                label="PIV environment policy",
                maximum=MAX_FRAME_BYTES,
            ),
            b"\0",
            _length_field(
                output_machine, label="PIV output machine", maximum=MAX_FRAME_BYTES
            ),
            _u32(invocation.output_uid, label="PIV output UID"),
        )
    )
    if len(encoded) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError("PIV record exceeds the frame bound")
    return encoded


def _decode_invocation_record(record: bytes) -> Invocation:
    if not 5 <= len(record) <= MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError("PIV record has an invalid length")
    reader = _Reader(record)
    if reader.take(len(_INVOCATION_MAGIC)) != _INVOCATION_MAGIC:
        raise TargetExchangeProtocolError("PIV record has the wrong magic")
    count = reader.u32()
    if not 1 <= count <= MAX_ARGUMENTS:
        raise TargetExchangeProtocolError("PIV record has an invalid argument count")
    arguments = tuple(
        reader.field(maximum=MAX_ARGUMENT_BYTES, nonempty=False) for _ in range(count)
    )
    if (
        any(b"\0" in argument for argument in arguments)
        or sum(map(len, arguments)) > MAX_AGGREGATE_ARGUMENT_BYTES
    ):
        raise TargetExchangeProtocolError("PIV arguments are invalid")
    invocation = Invocation(
        argv=arguments,
        executable_path=reader.blob(maximum=MAX_FRAME_BYTES),
        executable_identity=reader.blob(maximum=MAX_FRAME_BYTES),
        working_directory=reader.blob(maximum=MAX_FRAME_BYTES),
        environment_policy=reader.blob(maximum=MAX_FRAME_BYTES),
        output_machine=b"",
        output_uid=0,
    )
    if reader.byte() != 0:
        raise TargetExchangeProtocolError("PIV stdin policy is not closed")
    invocation = Invocation(
        argv=invocation.argv,
        executable_path=invocation.executable_path,
        executable_identity=invocation.executable_identity,
        working_directory=invocation.working_directory,
        environment_policy=invocation.environment_policy,
        output_machine=reader.blob(maximum=MAX_FRAME_BYTES),
        output_uid=reader.u32(),
    )
    if not reader.done() or _encode_invocation_record(invocation) != record:
        raise TargetExchangeProtocolError("PIV record is noncanonical")
    return invocation


def _decode_origin_record(record: bytes) -> OriginProof:
    if not 5 <= len(record) <= _MAX_ORIGIN_RECORD_BYTES:
        raise TargetExchangeProtocolError("POR record has an invalid length")
    reader = _Reader(record)
    if reader.take(len(_ORIGIN_MAGIC)) != _ORIGIN_MAGIC:
        raise TargetExchangeProtocolError("POR record has the wrong magic")
    route_id = _identifier(reader.take(16), label="POR route ID", size=16)
    request_id = _identifier(reader.take(16), label="POR request ID", size=16)
    nonce = _identifier(reader.take(32), label="POR nonce", size=32)
    caller_uid = reader.u64()
    caller_pid = reader.u64()
    caller_start_identity = reader.u64()
    invocation_digest = reader.blob(maximum=MAX_FRAME_BYTES)
    requester_broker = reader.blob(maximum=MAX_FRAME_BYTES)
    if (
        not reader.done()
        or caller_uid == 0
        or caller_uid > 0xFFFF_FFFF
        or caller_pid == 0
        or caller_pid > 0x7FFF_FFFF
        or caller_start_identity == 0
        or len(invocation_digest) != _DIGEST_BYTES
    ):
        raise TargetExchangeProtocolError("POR record has invalid fields")
    proof = OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=nonce,
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        invocation_digest=invocation_digest,
        requester_broker=PublicKey(requester_broker),
    )
    if _encode_origin_record(proof) != record:
        raise TargetExchangeProtocolError("POR record is noncanonical")
    return proof


def decode_origin_proof_record(record: bytes) -> OriginProof:
    """Decode one complete canonical POR record for another wire-family wrapper."""
    return _decode_origin_record(_wire_bytes(record, label="POR record"))


def _encode_origin_record(proof: OriginProof) -> bytes:
    route_id = _identifier(proof.route_id, label="POR route ID", size=16)
    request_id = _identifier(proof.request_id, label="POR request ID", size=16)
    nonce = _identifier(proof.target_preflight_nonce, label="POR nonce", size=32)
    if not _is_integer(proof.caller_uid) or not 1 <= proof.caller_uid <= 0xFFFF_FFFF:
        raise TargetExchangeProtocolError("POR caller UID is invalid")
    if not _is_integer(proof.caller_pid) or not 1 <= proof.caller_pid <= 0x7FFF_FFFF:
        raise TargetExchangeProtocolError("POR caller PID is invalid")
    if not _is_integer(proof.caller_start_identity) or proof.caller_start_identity <= 0:
        raise TargetExchangeProtocolError("POR caller start identity is invalid")
    digest = _bounded_bytes(
        proof.invocation_digest, label="POR invocation digest", maximum=MAX_FRAME_BYTES
    )
    if len(digest) != _DIGEST_BYTES:
        raise TargetExchangeProtocolError("POR invocation digest is invalid")
    broker = _bounded_bytes(
        proof.requester_broker.value,
        label="POR requester broker",
        maximum=MAX_FRAME_BYTES,
    )
    encoded = b"".join(
        (
            _ORIGIN_MAGIC,
            route_id,
            request_id,
            nonce,
            struct.pack(">Q", proof.caller_uid),
            struct.pack(">Q", proof.caller_pid),
            struct.pack(">Q", proof.caller_start_identity),
            _blob(digest, label="POR invocation digest", maximum=MAX_FRAME_BYTES),
            _blob(broker, label="POR requester broker", maximum=MAX_FRAME_BYTES),
        )
    )
    if len(encoded) > _MAX_ORIGIN_RECORD_BYTES:
        raise TargetExchangeProtocolError(
            "POR record exceeds the target-exchange bound"
        )
    return encoded


def _canonical_prepare(request: TargetPrepareRequest) -> None:
    invocation_record = _encode_invocation_record(request.invocation)
    attestation = _decode_origin_record(request.origin_record)
    signature = _bounded_bytes(
        request.origin_signature, label="POR signature", maximum=MAX_FRAME_BYTES
    )
    if (
        attestation != request.attestation
        or attestation.invocation_digest != hashlib.sha256(invocation_record).digest()
        or _encode_origin_record(attestation) != request.origin_record
        or not signature
    ):
        raise TargetExchangeProtocolError(
            "prepare request has noncanonical or mismatched POR data"
        )


def _canonical_approval(approval: TargetApproval) -> None:
    try:
        encoded = encode_approval_record_v2(approval.record)
    except ProtocolV2Error as error:
        raise TargetExchangeProtocolError("approval record is invalid") from error
    if len(encoded) > _MAX_APPROVAL_RECORD_BYTES:
        raise TargetExchangeProtocolError(
            "approval record exceeds the target-exchange bound"
        )
    _bounded_bytes(
        approval.signature, label="approval signature", maximum=MAX_FRAME_BYTES
    )
    if approval.user_present is not True or approval.user_verified is not True:
        raise TargetExchangeProtocolError(
            "approval lacks required user-presence and verification flags"
        )


def _canonical_seat_signature(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError(
            f"{label} is not a bounded nonempty signature"
        )
    return value


def _seat_boot_blobs(value: SignedSeatBootProof) -> bytes:
    try:
        record = encode_seat_boot_proof_record(value.proof)
    except SeatWireProtocolError as error:
        raise TargetExchangeProtocolError("SBP record is invalid") from error
    signature = _canonical_seat_signature(value.signature, label="SBP signature")
    return _blob(record, label="SBP record", maximum=_MAX_SEAT_RECORD_BYTES) + _blob(
        signature, label="SBP signature", maximum=MAX_FRAME_BYTES
    )


def _seat_observation_blobs(value: SignedSeatObservation) -> bytes:
    try:
        record = encode_seat_observation_record(value.observation)
    except SeatWireProtocolError as error:
        raise TargetExchangeProtocolError("SOB record is invalid") from error
    signature = _canonical_seat_signature(value.signature, label="SOB signature")
    return _blob(record, label="SOB record", maximum=_MAX_SEAT_RECORD_BYTES) + _blob(
        signature, label="SOB signature", maximum=MAX_FRAME_BYTES
    )


def _freshness_blob(value: SeatFreshnessChallenge) -> bytes:
    try:
        record = encode_seat_freshness_challenge(value)
    except SeatWireProtocolError as error:
        raise TargetExchangeProtocolError("SOFQ freshness record is invalid") from error
    return _blob(record, label="SOFQ freshness record", maximum=_MAX_SEAT_RECORD_BYTES)


def _encode_status_outcome(outcome: TargetExecutionOutcome) -> bytes:
    request_id = _identifier(outcome.request_id, label="PST request ID", size=16)
    route_id = _identifier(outcome.route_id, label="PST route ID", size=16)
    nonce = _identifier(outcome.target_preflight_nonce, label="PST nonce", size=32)
    digest = _bounded_bytes(
        outcome.challenge_digest, label="PST challenge digest", maximum=_DIGEST_BYTES
    )
    if len(digest) != _DIGEST_BYTES:
        raise TargetExchangeProtocolError("PST outcome binding or kind is invalid")
    if outcome.kind in {
        TargetOutcomeKind.UNKNOWN,
        TargetOutcomeKind.NOT_STARTED,
        TargetOutcomeKind.COMMITTED,
    }:
        if outcome.code is not None:
            raise TargetExchangeProtocolError("PST nonterminal outcome carries a code")
        terminal = bytes((int(outcome.kind),))
    elif outcome.kind is TargetOutcomeKind.EXITED:
        code = outcome.code
        if not _is_integer(code) or not 0 <= code <= 255:
            raise TargetExchangeProtocolError("PST exit outcome has an invalid code")
        terminal = bytes((int(outcome.kind),)) + _u32(code, label="PST exit code")
    elif outcome.kind is TargetOutcomeKind.SIGNALED:
        code = outcome.code
        if not _is_integer(code) or not 1 <= code <= 64:
            raise TargetExchangeProtocolError("PST signal outcome has an invalid code")
        terminal = bytes((int(outcome.kind),)) + _u32(code, label="PST signal")
    else:
        raise TargetExchangeProtocolError("PST outcome kind is invalid")
    encoded = (
        _STATUS_MAGIC
        + bytes((_STATUS_OUTCOME_TAG,))
        + request_id
        + route_id
        + nonce
        + digest
        + terminal
    )
    if len(encoded) > _MAX_STATUS_OUTCOME_RECORD_BYTES:
        raise TargetExchangeProtocolError(
            "PST outcome exceeds the target-exchange bound"
        )
    return encoded


def _decode_status_outcome(record: bytes) -> TargetExecutionOutcome:
    if not 5 <= len(record) <= _MAX_STATUS_OUTCOME_RECORD_BYTES:
        raise TargetExchangeProtocolError("PST outcome has an invalid length")
    reader = _Reader(record)
    if (
        reader.take(len(_STATUS_MAGIC)) != _STATUS_MAGIC
        or reader.byte() != _STATUS_OUTCOME_TAG
    ):
        raise TargetExchangeProtocolError("PTXR does not contain a PST outcome")
    request_id = reader.take(16)
    route_id = reader.take(16)
    nonce = reader.take(32)
    digest = reader.take(_DIGEST_BYTES)
    raw_kind = reader.byte()
    try:
        kind = TargetOutcomeKind(raw_kind)
    except ValueError as error:
        raise TargetExchangeProtocolError("PST outcome kind is invalid") from error
    code: int | None
    if kind in {
        TargetOutcomeKind.UNKNOWN,
        TargetOutcomeKind.NOT_STARTED,
        TargetOutcomeKind.COMMITTED,
    }:
        code = None
    else:
        code = reader.u32()
    outcome = TargetExecutionOutcome(
        request_id=request_id,
        route_id=route_id,
        target_preflight_nonce=nonce,
        challenge_digest=digest,
        kind=kind,
        code=code,
    )
    if not reader.done() or _encode_status_outcome(outcome) != record:
        raise TargetExchangeProtocolError("PST outcome is noncanonical")
    return outcome


def encode_target_execution_result_record(result: TargetExecutionResult) -> bytes:
    """Encode one canonical operation-bound PTXR result record."""
    operation = _result_operation(_operation(result.operation))
    outcome = _encode_status_outcome(result.outcome)
    encoded = (
        _RESULT_MAGIC
        + bytes((_RESULT_PURPOSE, int(operation)))
        + _blob(
            outcome,
            label="PTXR status outcome",
            maximum=_MAX_STATUS_OUTCOME_RECORD_BYTES,
        )
    )
    if len(encoded) > _MAX_RESULT_RECORD_BYTES:
        raise TargetExchangeProtocolError("PTXR result exceeds the record bound")
    return encoded


def decode_target_execution_result_record(record: bytes) -> TargetExecutionResult:
    """Decode a complete canonical PTXR result record."""
    if not 11 <= len(record) <= _MAX_RESULT_RECORD_BYTES:
        raise TargetExchangeProtocolError("PTXR result has an invalid length")
    reader = _Reader(record)
    if (
        reader.take(len(_RESULT_MAGIC)) != _RESULT_MAGIC
        or reader.byte() != _RESULT_PURPOSE
    ):
        raise TargetExchangeProtocolError("PTXR result has the wrong magic or purpose")
    try:
        operation = TargetExchangeOperation(reader.byte())
    except ValueError as error:
        raise TargetExchangeProtocolError("PTXR result operation is invalid") from error
    outcome = _decode_status_outcome(
        reader.blob(maximum=_MAX_STATUS_OUTCOME_RECORD_BYTES)
    )
    result = TargetExecutionResult(
        operation=_result_operation(operation), outcome=outcome
    )
    if not reader.done() or encode_target_execution_result_record(result) != record:
        raise TargetExchangeProtocolError("PTXR result is noncanonical")
    return result


def _canonical_signed_result(value: SignedTargetExecutionResult) -> None:
    if encode_target_execution_result_record(value.state) != value.record:
        raise TargetExchangeProtocolError("signed PTXR record does not match its state")
    _bounded_bytes(value.signature, label="PTXR signature", maximum=MAX_FRAME_BYTES)
    _bounded_bytes(
        value.signer.value, label="PTXR signer", maximum=_MAX_MACHINE_IDENTITY_BYTES
    )


def _canonical_signed_challenge(value: SignedTargetChallenge) -> None:
    try:
        canonical_frame = encode_challenge_v2(value.challenge)
    except ProtocolV2Error as error:
        raise TargetExchangeProtocolError("signed challenge is invalid") from error
    origin = _decode_origin_record(value.origin_record)
    _bounded_bytes(
        value.signature, label="challenge signature", maximum=MAX_FRAME_BYTES
    )
    _bounded_bytes(
        value.origin_signature, label="origin signature", maximum=MAX_FRAME_BYTES
    )
    _bounded_bytes(
        value.signer.value,
        label="challenge signer",
        maximum=_MAX_MACHINE_IDENTITY_BYTES,
    )
    _bounded_bytes(
        value.origin_signer.value,
        label="origin signer",
        maximum=_MAX_MACHINE_IDENTITY_BYTES,
    )
    try:
        binding = origin_proof_binding_digest(
            value.origin_record, value.origin_signature
        )
    except ProtocolV2Error as error:
        raise TargetExchangeProtocolError("origin proof binding is invalid") from error
    if (
        value.frame != canonical_frame
        or origin.request_id != value.challenge.request_id
        or origin.route_id != value.challenge.route_id
        or origin.target_preflight_nonce != value.challenge.target_preflight_nonce
        or origin.invocation_digest
        != hashlib.sha256(
            _encode_invocation_record(value.challenge.invocation)
        ).digest()
        or origin.requester_broker != value.origin_signer
        or value.challenge.origin_proof_binding != binding
    ):
        raise TargetExchangeProtocolError("signed challenge fields do not bind its POR")


def _request_operation(request: TargetExchangeRequest) -> TargetExchangeOperation:
    if isinstance(request, TargetPrepareRequest):
        return TargetExchangeOperation.PREPARE
    if isinstance(request, TargetApproveRequest):
        return TargetExchangeOperation.APPROVE
    if isinstance(request, TargetSeatBootProofRequest):
        return TargetExchangeOperation.SEAT_BOOT_PROOF
    if isinstance(request, TargetSeatObservationRequest):
        return TargetExchangeOperation.SEAT_OBSERVATION
    if isinstance(request, TargetAdmissionProbeRequest):
        return TargetExchangeOperation.ADMISSION_PROBE
    if isinstance(request, TargetCancelRequest):
        return TargetExchangeOperation.CANCEL
    return TargetExchangeOperation.ACTIVE_RESULT


def encode_target_exchange_request(request: TargetExchangeRequest) -> bytes:
    """Encode one bounded canonical PTXQ request without doing any I/O."""
    operation = _request_operation(request)
    contents = _REQUEST_MAGIC + bytes((int(operation),))
    if isinstance(request, TargetPrepareRequest):
        _canonical_prepare(request)
        contents += (
            _blob(
                _encode_invocation_record(request.invocation),
                label="PIV record",
                maximum=MAX_FRAME_BYTES,
            )
            + _blob(
                request.origin_record,
                label="POR record",
                maximum=_MAX_ORIGIN_RECORD_BYTES,
            )
            + _blob(
                request.origin_signature, label="POR signature", maximum=MAX_FRAME_BYTES
            )
        )
    elif isinstance(request, TargetApproveRequest):
        _canonical_approval(request.approval)
        contents += (
            _blob(
                encode_approval_record_v2(request.approval.record),
                label="PAP record",
                maximum=_MAX_APPROVAL_RECORD_BYTES,
            )
            + b"\x03"
            + _blob(
                request.approval.signature,
                label="approval signature",
                maximum=MAX_FRAME_BYTES,
            )
        )
    elif isinstance(request, TargetSeatBootProofRequest):
        contents += _seat_boot_blobs(request.proof)
    elif isinstance(request, TargetSeatObservationRequest):
        contents += _seat_observation_blobs(request.observation)
    elif isinstance(request, TargetAdmissionProbeRequest):
        try:
            contents += encode_target_admission_probe_request(request)
        except TargetAdmissionProbeError as error:
            raise TargetExchangeProtocolError(
                "PTXQ target admission probe is invalid"
            ) from error
    else:
        contents += _identifier(request.request_id, label="PTX request ID", size=16)
    if len(contents) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError("PTXQ request exceeds the frame bound")
    return contents


def decode_target_exchange_request(
    frame: bytes, metadata: TargetExchangePacketMetadata
) -> TargetExchangeRequest:
    """Decode one complete canonical PTXQ request using trusted packet metadata."""
    if not _valid_metadata(metadata) or not _frame_has_header(frame, _REQUEST_MAGIC):
        raise TargetExchangeProtocolError("PTXQ frame or packet metadata is invalid")
    reader = _Reader(frame[len(_REQUEST_MAGIC) :])
    try:
        operation = TargetExchangeOperation(reader.byte())
    except ValueError as error:
        raise TargetExchangeProtocolError("PTXQ operation is invalid") from error
    if operation is TargetExchangeOperation.PREPARE:
        invocation_record = reader.blob(maximum=MAX_FRAME_BYTES)
        origin_record = reader.blob(maximum=_MAX_ORIGIN_RECORD_BYTES)
        origin_signature = reader.blob(maximum=MAX_FRAME_BYTES)
        request: TargetExchangeRequest = TargetPrepareRequest(
            invocation=_decode_invocation_record(invocation_record),
            attestation=_decode_origin_record(origin_record),
            origin_record=origin_record,
            origin_signature=origin_signature,
        )
    elif operation is TargetExchangeOperation.APPROVE:
        record = reader.blob(maximum=_MAX_APPROVAL_RECORD_BYTES)
        if reader.byte() != 3:
            raise TargetExchangeProtocolError("PTXQ approval flags are not UP and UV")
        signature = reader.blob(maximum=MAX_FRAME_BYTES)
        try:
            approval_record = decode_approval_record_v2(record)
        except ProtocolV2Error as error:
            raise TargetExchangeProtocolError(
                "PTXQ approval record is invalid"
            ) from error
        request = TargetApproveRequest(
            approval=TargetApproval(record=approval_record, signature=signature),
        )
    elif operation is TargetExchangeOperation.SEAT_BOOT_PROOF:
        record = reader.blob(maximum=_MAX_SEAT_RECORD_BYTES)
        signature = reader.blob(maximum=MAX_FRAME_BYTES)
        try:
            proof = decode_seat_boot_proof_record(record)
        except SeatWireProtocolError as error:
            raise TargetExchangeProtocolError("PTXQ SBP record is invalid") from error
        request = TargetSeatBootProofRequest(
            proof=SignedSeatBootProof(
                proof=proof,
                signature=_canonical_seat_signature(signature, label="SBP signature"),
            )
        )
    elif operation is TargetExchangeOperation.SEAT_OBSERVATION:
        record = reader.blob(maximum=_MAX_SEAT_RECORD_BYTES)
        signature = reader.blob(maximum=MAX_FRAME_BYTES)
        try:
            observation = decode_seat_observation_record(record)
        except SeatWireProtocolError as error:
            raise TargetExchangeProtocolError("PTXQ SOB record is invalid") from error
        request = TargetSeatObservationRequest(
            observation=SignedSeatObservation(
                observation=observation,
                signature=_canonical_seat_signature(signature, label="SOB signature"),
            )
        )
    elif operation is TargetExchangeOperation.ADMISSION_PROBE:
        try:
            request = decode_target_admission_probe_request(reader.take(64))
        except TargetAdmissionProbeError as error:
            raise TargetExchangeProtocolError(
                "PTXQ target admission probe is invalid"
            ) from error
    elif operation in {
        TargetExchangeOperation.CANCEL,
        TargetExchangeOperation.ACTIVE_RESULT,
    }:
        request_id = reader.take(16)
        request = (
            TargetCancelRequest(request_id=request_id)
            if operation is TargetExchangeOperation.CANCEL
            else TargetActiveResultRequest(request_id=request_id)
        )
    else:
        raise TargetExchangeProtocolError("PTXQ operation is unsupported")
    if not reader.done() or encode_target_exchange_request(request) != frame:
        raise TargetExchangeProtocolError("PTXQ request is noncanonical")
    return request


def _response_operation(response: TargetExchangeResponse) -> TargetExchangeOperation:
    if isinstance(response, TargetExchangeRefusal):
        return _operation(response.operation)
    if isinstance(response, TargetPrepareSuccess):
        return TargetExchangeOperation.PREPARE
    if isinstance(response, TargetApproveSuccess):
        return TargetExchangeOperation.APPROVE
    if isinstance(response, TargetSeatBootProofSuccess):
        return TargetExchangeOperation.SEAT_BOOT_PROOF
    if isinstance(response, TargetSeatObservationSuccess):
        return TargetExchangeOperation.SEAT_OBSERVATION
    if isinstance(response, TargetAdmissionProbeSuccess):
        return TargetExchangeOperation.ADMISSION_PROBE
    if isinstance(response, TargetCancelSuccess):
        return TargetExchangeOperation.CANCEL
    return TargetExchangeOperation.ACTIVE_RESULT


def _signed_challenge_blobs(value: SignedTargetChallenge) -> bytes:
    _canonical_signed_challenge(value)
    return b"".join(
        (
            _blob(value.frame, label="challenge frame", maximum=MAX_FRAME_BYTES),
            _blob(
                value.signature, label="challenge signature", maximum=MAX_FRAME_BYTES
            ),
            _blob(
                value.signer.value,
                label="challenge signer",
                maximum=_MAX_MACHINE_IDENTITY_BYTES,
            ),
            _blob(
                value.origin_record,
                label="origin record",
                maximum=_MAX_ORIGIN_RECORD_BYTES,
            ),
            _blob(
                value.origin_signature,
                label="origin signature",
                maximum=MAX_FRAME_BYTES,
            ),
            _blob(
                value.origin_signer.value,
                label="origin signer",
                maximum=_MAX_MACHINE_IDENTITY_BYTES,
            ),
        )
    )


def encode_target_prepare_success_tuple(value: SignedTargetChallenge) -> bytes:
    """Encode the exact six-field signed-PREPARE success tuple."""
    contents = _signed_challenge_blobs(value)
    if len(contents) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError(
            "signed PREPARE tuple exceeds the frame bound"
        )
    return contents


def _signed_result_blobs(value: SignedTargetExecutionResult) -> bytes:
    _canonical_signed_result(value)
    return b"".join(
        (
            _blob(value.record, label="PTXR record", maximum=_MAX_RESULT_RECORD_BYTES),
            _blob(value.signature, label="PTXR signature", maximum=MAX_FRAME_BYTES),
            _blob(
                value.signer.value,
                label="PTXR signer",
                maximum=_MAX_MACHINE_IDENTITY_BYTES,
            ),
        )
    )


def _signed_admission_probe_blobs(value: SignedTargetAdmissionProbe) -> bytes:
    try:
        record = encode_target_admission_probe(value.probe)
    except TargetAdmissionProbeError as error:
        raise TargetExchangeProtocolError(
            "target admission proof is invalid"
        ) from error
    if (
        value.record != record
        or not value.signature
        or len(value.signature) > MAX_FRAME_BYTES
        or not value.signer.value
    ):
        raise TargetExchangeProtocolError("signed target admission proof is invalid")
    return b"".join(
        (
            _blob(record, label="target admission proof", maximum=MAX_FRAME_BYTES),
            _blob(
                value.signature,
                label="target admission signature",
                maximum=MAX_FRAME_BYTES,
            ),
            _blob(
                value.signer.value,
                label="target admission signer",
                maximum=_MAX_MACHINE_IDENTITY_BYTES,
            ),
        )
    )


def encode_target_exchange_response(response: TargetExchangeResponse) -> bytes:
    """Encode one bounded canonical PTXA response without doing any I/O."""
    operation = _response_operation(response)
    contents = _RESPONSE_MAGIC + bytes((int(operation),))
    if isinstance(response, TargetExchangeRefusal):
        contents += bytes((_REFUSAL_TAG, int(_exchange_error(response.error))))
    elif isinstance(response, TargetPrepareSuccess):
        contents += bytes((_SUCCESS_TAG,)) + _signed_challenge_blobs(response.challenge)
    elif isinstance(response, TargetApproveSuccess):
        if response.result.state.operation is not TargetExchangeOperation.APPROVE:
            raise TargetExchangeProtocolError(
                "PTXA approval result has the wrong operation"
            )
        contents += bytes((_SUCCESS_TAG,)) + _signed_result_blobs(response.result)
    elif isinstance(response, TargetSeatBootProofSuccess):
        contents += bytes((_SUCCESS_TAG,)) + _freshness_blob(response.challenge)
    elif isinstance(response, TargetSeatObservationSuccess):
        contents += bytes((_SUCCESS_TAG,)) + _freshness_blob(response.next_challenge)
    elif isinstance(response, TargetAdmissionProbeSuccess):
        contents += bytes((_SUCCESS_TAG,)) + _signed_admission_probe_blobs(
            response.probe
        )
    elif isinstance(response, TargetCancelSuccess):
        if response.result.state.operation is not TargetExchangeOperation.CANCEL:
            raise TargetExchangeProtocolError(
                "PTXA cancellation result has the wrong operation"
            )
        contents += bytes((_SUCCESS_TAG,)) + _signed_result_blobs(response.result)
    else:
        if response.result.state.operation is not TargetExchangeOperation.ACTIVE_RESULT:
            raise TargetExchangeProtocolError(
                "PTXA active-result has the wrong operation"
            )
        contents += bytes((_SUCCESS_TAG,)) + _signed_result_blobs(response.result)
    if len(contents) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError("PTXA response exceeds the frame bound")
    return contents


def _read_signed_challenge(reader: _Reader) -> SignedTargetChallenge:
    frame = reader.blob(maximum=MAX_FRAME_BYTES)
    signature = reader.blob(maximum=MAX_FRAME_BYTES)
    signer = PublicKey(reader.blob(maximum=_MAX_MACHINE_IDENTITY_BYTES))
    origin_record = reader.blob(maximum=_MAX_ORIGIN_RECORD_BYTES)
    origin_signature = reader.blob(maximum=MAX_FRAME_BYTES)
    origin_signer = PublicKey(reader.blob(maximum=_MAX_MACHINE_IDENTITY_BYTES))
    try:
        challenge = decode_challenge_v2(frame)
    except ProtocolV2Error as error:
        raise TargetExchangeProtocolError("PTXA challenge frame is invalid") from error
    value = SignedTargetChallenge(
        challenge=challenge,
        frame=frame,
        signature=signature,
        signer=signer,
        origin_record=origin_record,
        origin_signature=origin_signature,
        origin_signer=origin_signer,
    )
    _canonical_signed_challenge(value)
    return value


def decode_target_prepare_success_tuple(frame: bytes) -> SignedTargetChallenge:
    """Decode one complete canonical six-field signed-PREPARE success tuple."""
    contents = _wire_bytes(frame, label="signed PREPARE tuple")
    if not contents or len(contents) > MAX_FRAME_BYTES:
        raise TargetExchangeProtocolError("signed PREPARE tuple has an invalid length")
    reader = _Reader(contents)
    value = _read_signed_challenge(reader)
    if not reader.done():
        raise TargetExchangeProtocolError("signed PREPARE tuple has trailing bytes")
    return value


def _read_signed_result(
    reader: _Reader, expected: TargetExchangeOperation
) -> SignedTargetExecutionResult:
    record = reader.blob(maximum=_MAX_RESULT_RECORD_BYTES)
    signature = reader.blob(maximum=MAX_FRAME_BYTES)
    signer = PublicKey(reader.blob(maximum=_MAX_MACHINE_IDENTITY_BYTES))
    state = decode_target_execution_result_record(record)
    if state.operation is not expected:
        raise TargetExchangeProtocolError(
            "PTXA result operation does not match its wrapper"
        )
    value = SignedTargetExecutionResult(
        state=state, record=record, signature=signature, signer=signer
    )
    _canonical_signed_result(value)
    return value


def _read_signed_admission_probe(reader: _Reader) -> SignedTargetAdmissionProbe:
    record = reader.blob(maximum=MAX_FRAME_BYTES)
    signature = reader.blob(maximum=MAX_FRAME_BYTES)
    signer = PublicKey(reader.blob(maximum=_MAX_MACHINE_IDENTITY_BYTES))
    try:
        probe = decode_target_admission_probe(record)
    except TargetAdmissionProbeError as error:
        raise TargetExchangeProtocolError(
            "PTXA target admission proof is invalid"
        ) from error
    value = SignedTargetAdmissionProbe(
        probe=probe, record=record, signature=signature, signer=signer
    )
    _signed_admission_probe_blobs(value)
    return value


def _read_freshness(reader: _Reader) -> SeatFreshnessChallenge:
    record = reader.blob(maximum=_MAX_SEAT_RECORD_BYTES)
    try:
        return decode_seat_freshness_challenge(record)
    except SeatWireProtocolError as error:
        raise TargetExchangeProtocolError(
            "PTXA SOFQ freshness record is invalid"
        ) from error


def decode_target_exchange_response(
    frame: bytes,
    metadata: TargetExchangePacketMetadata,
    expected: TargetExchangeOperation,
) -> TargetExchangeResponse:
    """Decode one complete canonical PTXA response for one pending operation."""
    if not _valid_metadata(metadata) or not _frame_has_header(frame, _RESPONSE_MAGIC):
        raise TargetExchangeProtocolError("PTXA frame or packet metadata is invalid")
    expected_operation = _operation(expected)
    reader = _Reader(frame[len(_RESPONSE_MAGIC) :])
    try:
        operation = TargetExchangeOperation(reader.byte())
    except ValueError as error:
        raise TargetExchangeProtocolError("PTXA operation is invalid") from error
    if operation is not expected_operation:
        raise TargetExchangeProtocolError(
            "PTXA operation does not match the pending request"
        )
    tag = reader.byte()
    if tag == _REFUSAL_TAG:
        try:
            response: TargetExchangeResponse = TargetExchangeRefusal(
                operation=operation,
                error=TargetExchangeError(reader.byte()),
            )
        except ValueError as error:
            raise TargetExchangeProtocolError(
                "PTXA refusal error is invalid"
            ) from error
    elif tag == _SUCCESS_TAG and operation is TargetExchangeOperation.PREPARE:
        response = TargetPrepareSuccess(challenge=_read_signed_challenge(reader))
    elif tag == _SUCCESS_TAG and operation is TargetExchangeOperation.SEAT_BOOT_PROOF:
        response = TargetSeatBootProofSuccess(challenge=_read_freshness(reader))
    elif tag == _SUCCESS_TAG and operation is TargetExchangeOperation.SEAT_OBSERVATION:
        response = TargetSeatObservationSuccess(next_challenge=_read_freshness(reader))
    elif tag == _SUCCESS_TAG and operation is TargetExchangeOperation.ADMISSION_PROBE:
        response = TargetAdmissionProbeSuccess(
            probe=_read_signed_admission_probe(reader)
        )
    elif tag == _SUCCESS_TAG:
        result = _read_signed_result(reader, operation)
        if operation is TargetExchangeOperation.APPROVE:
            response = TargetApproveSuccess(result=result)
        elif operation is TargetExchangeOperation.CANCEL:
            response = TargetCancelSuccess(result=result)
        else:
            response = TargetActiveResultSuccess(result=result)
    else:
        raise TargetExchangeProtocolError("PTXA response tag is invalid")
    if not reader.done() or encode_target_exchange_response(response) != frame:
        raise TargetExchangeProtocolError("PTXA response is noncanonical")
    return response


def is_target_exchange_request(frame: object) -> bool:
    """Return whether a bounded frame has the PTXQ header, without decoding it."""
    return _frame_has_header(frame, _REQUEST_MAGIC)


def is_target_exchange_response(frame: object) -> bool:
    """Return whether a bounded frame has the PTXA header, without decoding it."""
    return _frame_has_header(frame, _RESPONSE_MAGIC)
