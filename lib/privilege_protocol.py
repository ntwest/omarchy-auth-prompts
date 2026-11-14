"""Version-one privilege framing and the narrow native verifier adapter."""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from collections.abc import Sequence

MAX_FRAME_BYTES = 65_536
MAX_ARGUMENTS = 64
MAX_ARGUMENT_BYTES = 4_096
MAX_AGGREGATE_ARGUMENT_BYTES = 16_384
MAX_RENDERED_COMMAND_BYTES = 16_384
MAX_APPROVAL_DEADLINE_NS = 2**63 - 1
_VERSION = 1
_HELPER_MAGIC = b"PVFY"
_REQUEST_MAGIC = b"PVRQ"
_APPROVAL_MAGIC = b"PAP\x01"


class ProtocolError(ValueError):
    """The fixed version-one frame is malformed or unsupported."""


class CryptoError(ValueError):
    """The independently verified native result is malformed or mismatched."""


class BrokerPurpose(Enum):
    """The broker signature namespaces accepted by the native verifier."""

    CHALLENGE = 1
    ORIGIN = 2
    ROUTE = 3
    APPROVAL = 4
    CHALLENGE_V2 = 6
    CHALLENGE_V4 = 8
    POPUP_ADMISSION = 0xB7
    TARGET_EXCHANGE_RESULT_V1 = 0xB8
    TARGET_ADMISSION_PROBE_V1 = 0xBA
    SEAT_INBOX_CONTROLLER_V1 = 0xBB
    SEAT_OUTPUT_ROLE_V1 = 0xBC

    @property
    def namespace(self) -> bytes:
        return {
            BrokerPurpose.CHALLENGE: b"omarchy-privilege-challenge-v1",
            BrokerPurpose.ORIGIN: b"omarchy-privilege-origin-v1",
            BrokerPurpose.ROUTE: b"omarchy-privilege-route-v1",
            BrokerPurpose.APPROVAL: b"omarchy-privilege-approval-v1",
            BrokerPurpose.CHALLENGE_V2: b"omarchy-privilege-challenge-v2",
            BrokerPurpose.CHALLENGE_V4: b"omarchy-privilege-challenge-v4",
            BrokerPurpose.POPUP_ADMISSION: b"omarchy-privilege-popup-admission-v1",
            BrokerPurpose.TARGET_EXCHANGE_RESULT_V1: (
                b"omarchy-privilege-target-exchange-result-v1"
            ),
            BrokerPurpose.TARGET_ADMISSION_PROBE_V1: (
                b"omarchy-privilege-target-admission-probe-v1"
            ),
            BrokerPurpose.SEAT_INBOX_CONTROLLER_V1: (
                b"omarchy-privilege-seat-inbox-controller-v1"
            ),
            BrokerPurpose.SEAT_OUTPUT_ROLE_V1: (
                b"omarchy-privilege-seat-output-role-v1"
            ),
        }[self]

    @property
    def helper_label(self) -> str:
        """Return the fixed command-line name understood by the native verifier."""
        return {
            BrokerPurpose.CHALLENGE: "challenge",
            BrokerPurpose.ORIGIN: "origin",
            BrokerPurpose.ROUTE: "route",
            BrokerPurpose.APPROVAL: "approval",
            BrokerPurpose.CHALLENGE_V2: "challenge-v2",
            BrokerPurpose.CHALLENGE_V4: "challenge-v4",
            BrokerPurpose.POPUP_ADMISSION: "popup-admission-v1",
            BrokerPurpose.TARGET_EXCHANGE_RESULT_V1: "target-exchange-result-v1",
            BrokerPurpose.TARGET_ADMISSION_PROBE_V1: "target-admission-probe-v1",
            BrokerPurpose.SEAT_INBOX_CONTROLLER_V1: "seat-inbox-controller-v1",
            BrokerPurpose.SEAT_OUTPUT_ROLE_V1: "seat-output-role-v1",
        }[self]


@dataclass(frozen=True, slots=True)
class Invocation:
    """The complete, non-shell invocation bound by a challenge."""

    argv: tuple[bytes, ...]
    executable_path: bytes
    executable_identity: bytes
    working_directory: bytes
    environment_policy: bytes
    output_machine: bytes
    output_uid: int


@dataclass(frozen=True, slots=True)
class Challenge:
    """All version-one fields whose exact bytes are signed."""

    protocol_version: int
    purpose: BrokerPurpose
    request_id: bytes
    nonce: bytes
    broker_boot_identity: bytes
    policy_generation: int
    route_id: bytes
    approval_deadline_ns: int
    requester: bytes
    target: bytes
    seat: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    execution_uid: int
    selected_key: bytes
    administrator_policy: bytes
    invocation: Invocation


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """The distinct hardware-signed record bound to one broker challenge."""

    protocol_version: int
    request_id: bytes
    route_id: bytes
    nonce: bytes
    selected_key: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class PublicKey:
    """A pinned public-key blob, never a caller-selected identity string."""

    value: bytes


@dataclass(frozen=True, slots=True)
class VerifiedBrokerRecord:
    """A record returned only after the native verifier binds every input."""

    record: bytes
    key: PublicKey
    purpose: BrokerPurpose


@final
class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data: bytes = data
        self._position: int = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self._position + size > len(self._data):
            raise ProtocolError("truncated privilege frame")
        result = self._data[self._position : self._position + size]
        self._position += size
        return result

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack(">i", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def bytes(self) -> bytes:
        return self.take(self.u32())

    def finished(self) -> bool:
        return self._position == len(self._data)


def _u32(value: int, label: str) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ProtocolError(f"{label} is outside uint32")
    return struct.pack(">I", value)


def _i32(value: int, label: str) -> bytes:
    if not -(2**31) <= value <= 2**31 - 1:
        raise ProtocolError(f"{label} is outside int32")
    return struct.pack(">i", value)


def _u64(value: int, label: str) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ProtocolError(f"{label} is outside uint64")
    return struct.pack(">Q", value)


def _bytes(value: bytes, label: str, *, nonempty: bool = True) -> bytes:
    if nonempty and not value:
        raise ProtocolError(f"{label} must be nonempty bytes")
    if len(value) > MAX_FRAME_BYTES:
        raise ProtocolError(f"{label} exceeds the frame limit")
    return _u32(len(value), label) + value


def _purpose(value: int) -> BrokerPurpose:
    try:
        return BrokerPurpose(value)
    except ValueError as exc:
        raise ProtocolError("unsupported signature purpose") from exc


def _validate(challenge: Challenge) -> None:
    if challenge.protocol_version != _VERSION:
        raise ProtocolError("unsupported protocol version")
    if len(challenge.request_id) != 16 or len(challenge.route_id) != 16:
        raise ProtocolError("request and route identifiers must be 128-bit")
    if len(challenge.nonce) != 32:
        raise ProtocolError("nonce must be 256-bit")
    invocation = challenge.invocation
    if not 1 <= len(invocation.argv) <= MAX_ARGUMENTS:
        raise ProtocolError("invalid argument count")
    aggregate = 0
    for argument in invocation.argv:
        if b"\0" in argument or len(argument) > MAX_ARGUMENT_BYTES:
            raise ProtocolError("invalid argument bytes")
        aggregate += len(argument)
    if aggregate > MAX_AGGREGATE_ARGUMENT_BYTES:
        raise ProtocolError("aggregate argument bytes exceed the limit")
    if challenge.caller_pid <= 0:
        raise ProtocolError("caller PID must be positive")
    if not 0 <= challenge.approval_deadline_ns <= MAX_APPROVAL_DEADLINE_NS:
        raise ProtocolError("approval deadline is outside signed int64 nanoseconds")
    for field in (
        challenge.broker_boot_identity,
        challenge.requester,
        challenge.target,
        challenge.seat,
        challenge.selected_key,
        challenge.administrator_policy,
        invocation.executable_path,
        invocation.executable_identity,
        invocation.working_directory,
        invocation.output_machine,
    ):
        if not field or b"\0" in field:
            raise ProtocolError("invalid NUL or empty signed field")
    if not invocation.environment_policy:
        raise ProtocolError("environment policy must be nonempty")


def _validate_approval_record(record: ApprovalRecord) -> None:
    if record.protocol_version != _VERSION:
        raise ProtocolError("unsupported approval record version")
    if len(record.request_id) != 16 or len(record.route_id) != 16:
        raise ProtocolError("approval request and route identifiers must be 128-bit")
    if len(record.nonce) != 32 or len(record.challenge_digest) != 32:
        raise ProtocolError("approval nonce and challenge digest must be 256-bit")
    if not record.selected_key or b"\0" in record.selected_key:
        raise ProtocolError("invalid approval selected key")
    if len(record.selected_key) > MAX_FRAME_BYTES:
        raise ProtocolError("approval selected key exceeds frame limit")


def encode_approval_record(record: ApprovalRecord) -> bytes:
    """Encode one bounded hardware approval record with a distinct purpose magic."""
    _validate_approval_record(record)
    result = b"".join(
        (
            _APPROVAL_MAGIC,
            _u32(record.protocol_version, "approval record version"),
            record.request_id,
            record.route_id,
            record.nonce,
            _bytes(record.selected_key, "approval selected key"),
            record.challenge_digest,
        )
    )
    if len(result) > MAX_FRAME_BYTES:
        raise ProtocolError("approval record exceeds frame limit")
    return result


def decode_approval_record(data: bytes) -> ApprovalRecord:
    """Decode exactly one canonical hardware approval record."""
    if len(data) > MAX_FRAME_BYTES:
        raise ProtocolError("approval record exceeds frame limit")
    reader = _Reader(data)
    if reader.take(4) != _APPROVAL_MAGIC:
        raise ProtocolError("wrong approval record purpose")
    record = ApprovalRecord(
        protocol_version=reader.u32(),
        request_id=reader.take(16),
        route_id=reader.take(16),
        nonce=reader.take(32),
        selected_key=reader.bytes(),
        challenge_digest=reader.take(32),
    )
    if not reader.finished():
        raise ProtocolError("trailing approval record bytes")
    _validate_approval_record(record)
    if encode_approval_record(record) != data:
        raise ProtocolError("noncanonical approval record")
    return record


def approval_record_for_challenge(challenge: Challenge) -> ApprovalRecord:
    """Bind the exact canonical target challenge bytes to one hardware approval."""
    if challenge.purpose is not BrokerPurpose.CHALLENGE:
        raise ProtocolError("approval requires a target-broker challenge")
    frame = encode_challenge(challenge)
    return ApprovalRecord(
        protocol_version=_VERSION,
        request_id=challenge.request_id,
        route_id=challenge.route_id,
        nonce=challenge.nonce,
        selected_key=challenge.selected_key,
        challenge_digest=hashlib.sha256(frame).digest(),
    )


def encode_challenge(challenge: Challenge) -> bytes:
    """Encode the sole accepted fixed-order challenge representation."""
    _validate(challenge)
    invocation = challenge.invocation
    payload = b"".join(
        (
            _u32(challenge.protocol_version, "protocol version"),
            bytes((challenge.purpose.value,)),
            challenge.request_id,
            challenge.nonce,
            _bytes(challenge.broker_boot_identity, "broker boot identity"),
            _u64(challenge.policy_generation, "policy generation"),
            challenge.route_id,
            _u64(challenge.approval_deadline_ns, "approval deadline"),
            _bytes(challenge.requester, "requester"),
            _bytes(challenge.target, "target"),
            _bytes(challenge.seat, "seat"),
            _u32(challenge.caller_uid, "caller UID"),
            _i32(challenge.caller_pid, "caller PID"),
            _u64(challenge.caller_start_identity, "caller start identity"),
            _u32(challenge.execution_uid, "execution UID"),
            _bytes(challenge.selected_key, "selected key"),
            _bytes(challenge.administrator_policy, "administrator policy"),
            _u32(len(invocation.argv), "argument count"),
            *(
                _bytes(argument, "argument", nonempty=False)
                for argument in invocation.argv
            ),
            _bytes(invocation.executable_path, "executable path"),
            _bytes(invocation.executable_identity, "executable identity"),
            _bytes(invocation.working_directory, "working directory"),
            _bytes(invocation.environment_policy, "environment policy"),
            b"\x00",  # closed stdin is the only version-one value.
            _bytes(invocation.output_machine, "output machine"),
            _u32(invocation.output_uid, "output UID"),
        )
    )
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("challenge exceeds frame limit")
    return _u32(len(payload), "frame length") + payload


def decode_challenge(data: bytes) -> Challenge:
    """Decode one complete frame and reject every noncanonical variant."""
    if len(data) < 4:
        raise ProtocolError("missing frame length")
    reader = _Reader(data)
    length = reader.u32()
    if length > MAX_FRAME_BYTES or length != len(data) - 4:
        raise ProtocolError("invalid frame length")
    payload = _Reader(reader.take(length))
    version = payload.u32()
    purpose = _purpose(payload.take(1)[0])
    request_id = payload.take(16)
    nonce = payload.take(32)
    boot_identity = payload.bytes()
    policy_generation = payload.u64()
    route_id = payload.take(16)
    deadline = payload.u64()
    requester = payload.bytes()
    target = payload.bytes()
    seat = payload.bytes()
    caller_uid = payload.u32()
    caller_pid = payload.i32()
    caller_start_identity = payload.u64()
    execution_uid = payload.u32()
    selected_key = payload.bytes()
    administrator_policy = payload.bytes()
    argument_count = payload.u32()
    if argument_count > MAX_ARGUMENTS:
        raise ProtocolError("invalid argument count")
    argv = tuple(payload.bytes() for _ in range(argument_count))
    executable_path = payload.bytes()
    executable_identity = payload.bytes()
    working_directory = payload.bytes()
    environment_policy = payload.bytes()
    if payload.take(1) != b"\x00":
        raise ProtocolError("unsupported stdin policy")
    output_machine = payload.bytes()
    output_uid = payload.u32()
    if not payload.finished():
        raise ProtocolError("trailing challenge bytes")
    challenge = Challenge(
        protocol_version=version,
        purpose=purpose,
        request_id=request_id,
        nonce=nonce,
        broker_boot_identity=boot_identity,
        policy_generation=policy_generation,
        route_id=route_id,
        approval_deadline_ns=deadline,
        requester=requester,
        target=target,
        seat=seat,
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        execution_uid=execution_uid,
        selected_key=selected_key,
        administrator_policy=administrator_policy,
        invocation=Invocation(
            argv=argv,
            executable_path=executable_path,
            executable_identity=executable_identity,
            working_directory=working_directory,
            environment_policy=environment_policy,
            output_machine=output_machine,
            output_uid=output_uid,
        ),
    )
    _validate(challenge)
    return challenge


def numbered_argv(argv: Sequence[bytes]) -> tuple[str, ...]:
    """Render every command byte reversibly for the approval display."""

    def escaped(argument: bytes) -> str:
        return "".join(
            "\\\\"
            if byte == 0x5C
            else chr(byte)
            if 0x20 <= byte <= 0x7E
            else f"\\x{byte:02x}"
            for byte in argument
        )

    rendered = tuple(
        f"{index} [{len(argument)} {'byte' if len(argument) == 1 else 'bytes'}]: {escaped(argument)}"
        for index, argument in enumerate(argv)
    )
    if len("\n".join(rendered)) > MAX_RENDERED_COMMAND_BYTES:
        raise ProtocolError("numbered argument display exceeds the limit")
    return rendered


def validate_pkexec_strings(argv: Sequence[bytes], *, display_limit: int) -> None:
    """Refuse values stock pkexec cannot carry before a PIN is requested."""
    if not 1 <= display_limit <= MAX_RENDERED_COMMAND_BYTES:
        raise ProtocolError("invalid pkexec display limit")
    if not argv:
        raise ProtocolError("pkexec requires an executable")
    for argument in argv:
        if b"\0" in argument:
            raise ProtocolError("pkexec argument contains NUL")
        try:
            argument.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError("pkexec argument is not valid UTF-8") from exc
    rendered = b" ".join(argv)
    if len(rendered) > MAX_RENDERED_COMMAND_BYTES:
        raise ProtocolError("rendered command exceeds the limit")
    try:
        rendered[:display_limit].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("shortened pkexec display is not valid UTF-8") from exc
    # The approval card shows this reversible form before the PIN can be requested.
    numbered_argv(argv)


def _verify_helper() -> Path:
    if os.environ.get("OMARCHY_AUTH_PROMPTS_TEST") == "1":
        configured = os.environ.get("OMARCHY_PRIVILEGE_VERIFY_HELPER")
        if configured:
            return Path(configured)
    return Path("/usr/libexec/omarchy-privilege/privilege-verify")


def verify_broker_record(
    record: bytes, signature: bytes, key: PublicKey, purpose: BrokerPurpose
) -> VerifiedBrokerRecord:
    """Delegate broker verification to the pinned native binary without crypto in Python."""
    if not record or not signature or not key.value:
        raise CryptoError("broker verification input is empty")
    request = b"".join(
        (
            _REQUEST_MAGIC,
            bytes((_VERSION, purpose.value)),
            _bytes(key.value, "public key"),
            _bytes(record, "record"),
            _bytes(signature, "signature"),
        )
    )
    try:
        completed = subprocess.run(
            [_verify_helper(), "--role", "broker", "--purpose", purpose.helper_label],
            input=request,
            capture_output=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CryptoError("native broker verifier is unavailable") from exc
    if completed.returncode != 0:
        raise CryptoError("native broker verifier refused the signature")
    response = _Reader(completed.stdout)
    try:
        if response.take(4) != _HELPER_MAGIC or response.take(1) != bytes((_VERSION,)):
            raise CryptoError("native broker verifier returned malformed output")
        verified_purpose = _purpose(response.take(1)[0])
        verified_key = response.bytes()
        verified_record = response.bytes()
        if not response.finished():
            raise CryptoError("native broker verifier returned trailing bytes")
    except ProtocolError as exc:
        raise CryptoError("native broker verifier returned malformed output") from exc
    if (
        verified_purpose is not purpose
        or verified_key != key.value
        or verified_record != record
    ):
        raise CryptoError("native broker verifier returned substituted data")
    return VerifiedBrokerRecord(
        record=verified_record, key=PublicKey(verified_key), purpose=verified_purpose
    )
