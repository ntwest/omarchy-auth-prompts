"""Persistent target-exchange relay for the root-owned scoped child.

The native scope launcher gives this process only SSH standard input and output.
It opens one checked local broker connection for each bounded request, while the
same scoped process owns the full SSH stream. It neither opens SSH nor retries
any request.
"""

from __future__ import annotations

import fcntl
import os
import socket
import stat
import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, final

if TYPE_CHECKING:
    from collections.abc import Callable

from privilege_local_channel import (
    MAX_PACKET_BYTES,
    BrokerSocketEndpoint,
    LocalBrokerChannelError,
    open_verified_broker_socket,
)
from privilege_origin_wire import (
    OriginRelayActivateRequest,
    OriginRelayActivateSuccess,
    OriginRelayOperation,
    OriginRelayPreflightRequest,
    OriginRelayPreflightSuccess,
    OriginRelayProtocolError,
    OriginRelayRefusal,
    OriginRelayRequest,
    decode_origin_relay_request,
    decode_origin_relay_response,
)
from privilege_requester_proof_wire import (
    RequesterProofProtocolError,
    RequesterProofRefusal,
    RequesterProofRequest,
    decode_requester_proof_request,
    decode_requester_proof_response,
)
from privilege_target_exchange import (
    TargetApproveSuccess,
    TargetCancelSuccess,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetPrepareSuccess,
    decode_target_exchange_response,
)

_LENGTH_BYTES = 4
_REQUEST_MAGIC = b"PTXQ\x01"
_RESPONSE_MAGIC = b"PTXA\x01"
_ORIGIN_REQUEST_MAGIC = b"PRAQ\x01"
_REQUESTER_PROOF_MAGIC = b"PRPQ\x01"
_MINIMUM_REQUEST_BYTES = len(_REQUEST_MAGIC) + 1
_MINIMUM_RESPONSE_BYTES = len(_RESPONSE_MAGIC) + 2
_OPERATIONS = frozenset(range(1, 8))
_REFUSAL_TAG = 0xFF
_SUCCESS_TAG = 0
_ERRORS = frozenset(range(7))
_MAX_SEAT_RECORD_BYTES = 2_048
_FRESHNESS_MAGIC = b"SOFQ\x01"
_TURN_ATTACHMENT_REQUEST_MAGIC = b"TATQ\x01"
_TURN_ATTACHMENT_RESPONSE_MAGIC = b"TATA\x01"
_TURN_ATTACHMENT_SUCCESS = _TURN_ATTACHMENT_RESPONSE_MAGIC + b"\0"
_TURN_LOCK_PATH = Path("/run/user/1000/omarchy-auth-prompts/pkexec.lock")
_TURN_LOCK_OWNER_UID = 1000
_IDENTIFIER_BYTES = 16


class PrivilegeScopedRelayError(ValueError):
    """The persistent scoped relay saw an invalid stream or broker packet."""


class BinaryReader(Protocol):
    """Read at most one requested number of bytes from the SSH input stream."""

    def read(self, size: int, /) -> bytes:
        """Return bytes, or an empty value at end of the stream."""
        ...


class BinaryWriter(Protocol):
    """Write framed target-exchange replies to the SSH output stream."""

    def write(self, data: bytes, /) -> int:
        """Write part or all of ``data`` and return the count."""
        ...

    def flush(self) -> None:
        """Make a complete response frame visible to the remote caller."""
        ...


class BrokerSocket(Protocol):
    """One verified local SOCK_SEQPACKET connection for exactly one exchange."""

    def send(self, data: bytes, /) -> int:
        """Send exactly one target-exchange packet."""
        ...

    def sendmsg(
        self, buffers: list[bytes], ancillary: list[tuple[int, int, bytes]], /
    ) -> int:
        """Send one local control packet and its descriptors."""
        ...

    def recvmsg(
        self, buffer_size: int, ancillary_buffer_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, object]:
        """Receive exactly one broker response packet and kernel control data."""
        ...

    def close(self) -> None:
        """Close the persistent local broker connection."""
        ...


class BrokerConnector(Protocol):
    """Open a local broker connection for one bounded relay exchange."""

    def __call__(self) -> BrokerSocket:
        """Return the already authenticated local broker socket."""
        ...


@final
class AuthenticationTurnLock:
    """One locally held authenticated-turn OFD, released exactly once."""

    def __init__(self, descriptor: int) -> None:
        self._descriptor = descriptor

    @property
    def descriptor(self) -> int:
        return self._descriptor

    def close(self) -> None:
        if self._descriptor >= 0:
            descriptor = self._descriptor
            self._descriptor = -1
            os.close(descriptor)


def acquire_authentication_turn_lock(
    path: Path = _TURN_LOCK_PATH, *, owner_uid: int = _TURN_LOCK_OWNER_UID
) -> AuthenticationTurnLock:
    """Open and exclusively hold the fixed authenticated-turn lock without following links."""
    if not path.is_absolute() or owner_uid < 0:
        raise PrivilegeScopedRelayError("authentication turn lock configuration is invalid")
    try:
        parent = os.open(
            path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except FileNotFoundError:
        try:
            path.parent.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as error:
            raise PrivilegeScopedRelayError(
                "authentication turn lock directory is unsafe"
            ) from error
        try:
            parent = os.open(
                path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
        except OSError as error:
            raise PrivilegeScopedRelayError(
                "authentication turn lock directory is unsafe"
            ) from error
    except OSError as error:
        raise PrivilegeScopedRelayError("authentication turn lock directory is unsafe") from error
    try:
        parent_details = os.fstat(parent)
        if (
            not stat.S_ISDIR(parent_details.st_mode)
            or parent_details.st_uid != owner_uid
            or stat.S_IMODE(parent_details.st_mode) != 0o700
        ):
            raise PrivilegeScopedRelayError("authentication turn lock directory is unsafe")
        try:
            descriptor = os.open(
                path.name, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent
            )
        except FileNotFoundError:
            descriptor = os.open(
                path.name,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent,
            )
    except OSError as error:
        raise PrivilegeScopedRelayError("authentication turn lock cannot be opened") from error
    finally:
        os.close(parent)
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != owner_uid
            or stat.S_IMODE(details.st_mode) != 0o600
        ):
            raise PrivilegeScopedRelayError("authentication turn lock is unsafe")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(descriptor)
        raise
    return AuthenticationTurnLock(descriptor)


def attach_authentication_turn(
    request_id: bytes,
    route_id: bytes,
    lock: AuthenticationTurnLock,
    *,
    connect: BrokerConnector,
) -> None:
    """Attach one already-held local lock OFD to exactly one prepared target job."""
    if (
        len(request_id) != _IDENTIFIER_BYTES
        or not any(request_id)
        or len(route_id) != _IDENTIFIER_BYTES
        or not any(route_id)
        or lock.descriptor < 0
    ):
        raise PrivilegeScopedRelayError("authentication turn attachment is invalid")
    packet = _TURN_ATTACHMENT_REQUEST_MAGIC + request_id + route_id
    channel = connect()
    try:
        sent = channel.sendmsg(
            [packet],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", lock.descriptor))],
        )
        if sent != len(packet):
            raise PrivilegeScopedRelayError("broker accepted only part of a turn attachment")
        response, control, flags, _address = channel.recvmsg(
            MAX_PACKET_BYTES, socket.CMSG_SPACE(struct.calcsize("i"))
        )
    except OSError as error:
        raise PrivilegeScopedRelayError("authentication turn attachment failed") from error
    finally:
        channel.close()
    _close_control_descriptors(control)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or control:
        raise PrivilegeScopedRelayError("authentication turn attachment response is malformed")
    if response == _TURN_ATTACHMENT_SUCCESS:
        return
    if (
        len(response) == len(_TURN_ATTACHMENT_RESPONSE_MAGIC) + 2
        and response.startswith(_TURN_ATTACHMENT_RESPONSE_MAGIC + b"\xff")
        and response[-1] in _ERRORS
    ):
        raise PrivilegeScopedRelayError("authentication turn attachment was refused")
    raise PrivilegeScopedRelayError("authentication turn attachment response is malformed")


def _production_connector() -> BrokerSocket:
    return open_verified_broker_socket(BrokerSocketEndpoint.production())


def _read_exact(
    reader: BinaryReader, size: int, *, allow_clean_eof: bool = False
) -> bytes | None:
    received = bytearray()
    while len(received) < size:
        chunk = reader.read(size - len(received))
        if not chunk:
            if not received and allow_clean_eof:
                return None
            raise PrivilegeScopedRelayError("scoped relay stream ended inside a frame")
        if len(chunk) > size - len(received):
            raise PrivilegeScopedRelayError(
                "scoped relay stream exceeded a requested read"
            )
        received.extend(chunk)
    return bytes(received)


def _read_frame(reader: BinaryReader) -> bytes | None:
    header = _read_exact(reader, _LENGTH_BYTES, allow_clean_eof=True)
    if header is None:
        return None
    size = int.from_bytes(header, "big")
    if not 0 < size <= MAX_PACKET_BYTES:
        raise PrivilegeScopedRelayError("scoped relay frame length is invalid")
    payload = _read_exact(reader, size)
    if payload is None:
        raise PrivilegeScopedRelayError("scoped relay frame is missing its payload")
    return payload


def _request_operation(packet: bytes) -> int:
    if (
        len(packet) < _MINIMUM_REQUEST_BYTES
        or packet[: len(_REQUEST_MAGIC)] != _REQUEST_MAGIC
        or packet[len(_REQUEST_MAGIC)] not in _OPERATIONS
    ):
        raise PrivilegeScopedRelayError("scoped relay request is not a target exchange")
    return packet[len(_REQUEST_MAGIC)]


def _origin_request(packet: bytes) -> OriginRelayRequest:
    try:
        return decode_origin_relay_request(packet)
    except OriginRelayProtocolError as error:
        raise PrivilegeScopedRelayError(
            "scoped relay origin request is malformed"
        ) from error


def _origin_operation(request: OriginRelayRequest) -> OriginRelayOperation:
    if isinstance(request, OriginRelayActivateRequest):
        return OriginRelayOperation.activate
    return OriginRelayOperation.preflight


def _requester_proof_request(packet: bytes) -> RequesterProofRequest:
    try:
        return decode_requester_proof_request(packet)
    except RequesterProofProtocolError as error:
        raise PrivilegeScopedRelayError(
            "scoped relay requester proof request is malformed"
        ) from error


def _close_control_descriptors(control: list[tuple[int, int, bytes]]) -> None:
    for level, control_type, contents in control:
        if level != socket.SOL_SOCKET or control_type != socket.SCM_RIGHTS:
            continue
        count = len(contents) - (len(contents) % struct.calcsize("i"))
        for (descriptor,) in struct.iter_unpack("i", contents[:count]):
            try:
                socket.close(descriptor)
            except OSError as error:
                raise PrivilegeScopedRelayError(
                    "scoped relay could not close broker control data"
                ) from error


def _nonzero(value: bytes) -> bool:
    return any(value)


def _take(value: bytes, offset: int, size: int) -> tuple[bytes, int]:
    end = offset + size
    if end > len(value):
        raise PrivilegeScopedRelayError("scoped relay freshness response is truncated")
    return value[offset:end], end


def _valid_freshness_frame(frame: bytes) -> bool:
    """Match the fixed SOFQ v1 freshness-request grammar used inside PTXA."""
    if not frame.startswith(_FRESHNESS_MAGIC):
        return False
    try:
        offset = len(_FRESHNESS_MAGIC)
        request_id, offset = _take(frame, offset, 16)
        route_id, offset = _take(frame, offset, 16)
        preflight_nonce, offset = _take(frame, offset, 32)
        size_bytes, offset = _take(frame, offset, 4)
        broker_size = int.from_bytes(size_bytes, "big")
        if not 0 < broker_size <= 512:
            return False
        seat_broker, offset = _take(frame, offset, broker_size)
        boot_size_bytes, offset = _take(frame, offset, 4)
        if int.from_bytes(boot_size_bytes, "big") != 32:
            return False
        _boot_identity, offset = _take(frame, offset, 32)
        freshness_nonce, offset = _take(frame, offset, 32)
        sequence_bytes, offset = _take(frame, offset, 8)
    except PrivilegeScopedRelayError:
        return False
    return (
        offset == len(frame)
        and _nonzero(request_id)
        and _nonzero(route_id)
        and _nonzero(preflight_nonce)
        and _nonzero(seat_broker)
        and _nonzero(freshness_nonce)
        and int.from_bytes(sequence_bytes, "big") != 0
    )


def _valid_seat_success(payload: bytes) -> bool:
    if len(payload) < 4:
        return False
    size = int.from_bytes(payload[:4], "big")
    frame = payload[4:]
    return (
        0 < size <= _MAX_SEAT_RECORD_BYTES
        and len(frame) == size
        and _valid_freshness_frame(frame)
    )


def _validate_response(response: bytes, operation: int) -> None:
    if (
        len(response) < _MINIMUM_RESPONSE_BYTES
        or len(response) > MAX_PACKET_BYTES
        or response[: len(_RESPONSE_MAGIC)] != _RESPONSE_MAGIC
        or response[len(_RESPONSE_MAGIC)] != operation
    ):
        raise PrivilegeScopedRelayError(
            "broker response does not match its target exchange"
        )
    tag = response[len(_RESPONSE_MAGIC) + 1]
    if tag == _REFUSAL_TAG:
        if len(response) != _MINIMUM_RESPONSE_BYTES + 1 or response[-1] not in _ERRORS:
            raise PrivilegeScopedRelayError(
                "broker target-exchange refusal is malformed"
            )
        return
    if tag != _SUCCESS_TAG:
        raise PrivilegeScopedRelayError(
            "broker target-exchange response tag is invalid"
        )
    if operation in range(1, 5) or operation == TargetExchangeOperation.ADMISSION_PROBE:
        try:
            decode_target_exchange_response(
                response,
                TargetExchangePacketMetadata(),
                TargetExchangeOperation(operation),
            )
        except (TargetExchangeProtocolError, ValueError) as error:
            raise PrivilegeScopedRelayError(
                "broker target-exchange success is malformed"
            ) from error
        return
    if not _valid_seat_success(response[_MINIMUM_RESPONSE_BYTES:]):
        raise PrivilegeScopedRelayError("broker seat-freshness success is malformed")


def _validate_origin_response(response: bytes, request: OriginRelayRequest) -> None:
    operation = _origin_operation(request)
    try:
        reply = decode_origin_relay_response(response)
    except OriginRelayRefusal as refusal:
        if refusal.operation is operation:
            return
        raise PrivilegeScopedRelayError(
            "broker origin refusal does not match its request"
        ) from refusal
    except OriginRelayProtocolError as error:
        raise PrivilegeScopedRelayError(
            "broker origin response is malformed"
        ) from error
    if isinstance(request, OriginRelayActivateRequest):
        if (
            not isinstance(reply, OriginRelayActivateSuccess)
            or reply.route_id != request.route_id
        ):
            raise PrivilegeScopedRelayError(
                "broker origin activation does not match its request"
            )
        return
    if (
        not isinstance(reply, OriginRelayPreflightSuccess)
        or reply.request_id != request.request_id
        or reply.invocation_digest != request.invocation_digest
    ):
        raise PrivilegeScopedRelayError(
            "broker origin preflight does not match its request"
        )


def _validate_requester_proof_response(
    response: bytes, request: RequesterProofRequest
) -> None:
    try:
        reply = decode_requester_proof_response(response)
    except RequesterProofRefusal:
        return
    except RequesterProofProtocolError as error:
        raise PrivilegeScopedRelayError(
            "broker requester proof response is malformed"
        ) from error
    proof = reply.proof
    notice = request.notice
    if (
        proof.route_id != notice.route_id
        or proof.request_id != notice.request_id
        or proof.target_preflight_nonce != notice.target_nonce
        or proof.invocation_digest != notice.invocation_digest
        or not reply.sidecar.record
        or not reply.sidecar.signature
    ):
        raise PrivilegeScopedRelayError(
            "broker requester proof response does not bind its request"
        )


def _send_broker_request(channel: BrokerSocket, request: bytes) -> None:
    if channel.send(request) != len(request):
        raise PrivilegeScopedRelayError(
            "broker accepted only part of a scoped relay request"
        )


def _receive_broker_response(channel: BrokerSocket) -> bytes:
    response, control, flags, _address = channel.recvmsg(
        MAX_PACKET_BYTES, socket.CMSG_SPACE(struct.calcsize("i"))
    )
    _close_control_descriptors(control)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise PrivilegeScopedRelayError("broker response was truncated")
    if control:
        raise PrivilegeScopedRelayError(
            "broker response carried unexpected control data"
        )
    return response


def _broker_exchange(channel: BrokerSocket, request: bytes, operation: int) -> bytes:
    _send_broker_request(channel, request)
    response = _receive_broker_response(channel)
    _validate_response(response, operation)
    return response


def _prepared_challenge_identifiers(response: bytes) -> tuple[bytes, bytes] | None:
    """Return the exact prepared job identifiers, never inferring them from SSH input."""
    try:
        decoded = decode_target_exchange_response(
            response,
            TargetExchangePacketMetadata(),
            TargetExchangeOperation.PREPARE,
        )
    except TargetExchangeProtocolError as error:
        raise PrivilegeScopedRelayError("broker prepare response is malformed") from error
    if not isinstance(decoded, TargetPrepareSuccess):
        return None
    challenge = decoded.challenge.challenge
    return challenge.request_id, challenge.route_id


def _terminal_turn_response(response: bytes, operation: int) -> bool:
    """Return whether a forwarded reply proves that approval or cancellation reached terminal state."""
    try:
        expected = TargetExchangeOperation(operation)
        decoded = decode_target_exchange_response(
            response, TargetExchangePacketMetadata(), expected
        )
    except (TargetExchangeProtocolError, ValueError) as error:
        raise PrivilegeScopedRelayError("broker terminal response is malformed") from error
    return isinstance(decoded, (TargetApproveSuccess, TargetCancelSuccess))


def _origin_exchange(
    channel: BrokerSocket, request: OriginRelayRequest, packet: bytes
) -> bytes:
    _send_broker_request(channel, packet)
    response = _receive_broker_response(channel)
    _validate_origin_response(response, request)
    return response


def _requester_proof_exchange(
    channel: BrokerSocket, request: RequesterProofRequest, packet: bytes
) -> bytes:
    _send_broker_request(channel, packet)
    response = _receive_broker_response(channel)
    _validate_requester_proof_response(response, request)
    return response


def _write_all(writer: BinaryWriter, contents: bytes) -> None:
    offset = 0
    while offset < len(contents):
        written = writer.write(contents[offset:])
        if not 0 < written <= len(contents) - offset:
            raise PrivilegeScopedRelayError(
                "scoped relay could not write a complete response"
            )
        offset += written


def _write_frame(writer: BinaryWriter, packet: bytes) -> None:
    _write_all(writer, len(packet).to_bytes(_LENGTH_BYTES, "big") + packet)
    writer.flush()


def relay(
    reader: BinaryReader,
    writer: BinaryWriter,
    *,
    connect: BrokerConnector,
    acquire_turn: Callable[[], AuthenticationTurnLock] = acquire_authentication_turn_lock,
) -> None:
    """Relay origin preflight then PTX frames until SSH EOF with one socket each."""
    target_exchange_started = False
    origin_preflight: OriginRelayPreflightSuccess | None = None
    requester_proof_sent = False
    held_turn: AuthenticationTurnLock | None = None
    try:
        while True:
            request = _read_frame(reader)
            if request is None:
                return
            release_turn = False
            if request.startswith(_ORIGIN_REQUEST_MAGIC):
                if target_exchange_started:
                    raise PrivilegeScopedRelayError(
                        "scoped relay origin request arrived after target exchange"
                    )
                origin_request = _origin_request(request)
                origin_channel = connect()
                try:
                    response = _origin_exchange(origin_channel, origin_request, request)
                finally:
                    origin_channel.close()
                if isinstance(origin_request, OriginRelayPreflightRequest):
                    try:
                        reply = decode_origin_relay_response(response)
                    except OriginRelayRefusal:
                        pass
                    except OriginRelayProtocolError as error:
                        raise PrivilegeScopedRelayError(
                            "broker origin response is malformed"
                        ) from error
                    else:
                        if not isinstance(reply, OriginRelayPreflightSuccess):
                            raise PrivilegeScopedRelayError(
                                "broker origin preflight response is invalid"
                            )
                        origin_preflight = reply
            elif request.startswith(_REQUESTER_PROOF_MAGIC):
                if target_exchange_started or requester_proof_sent:
                    raise PrivilegeScopedRelayError(
                        "scoped relay requester proof is out of order"
                    )
                proof_request = _requester_proof_request(request)
                if origin_preflight is None or proof_request.notice != origin_preflight:
                    raise PrivilegeScopedRelayError(
                        "scoped relay requester proof does not bind the target preflight"
                    )
                proof_channel = connect()
                try:
                    response = _requester_proof_exchange(
                        proof_channel, proof_request, request
                    )
                finally:
                    proof_channel.close()
                requester_proof_sent = True
            else:
                operation = _request_operation(request)
                target_exchange_started = True
                target_channel = connect()
                try:
                    response = _broker_exchange(target_channel, request, operation)
                finally:
                    target_channel.close()
                if operation == TargetExchangeOperation.PREPARE:
                    identifiers = _prepared_challenge_identifiers(response)
                    if identifiers is not None:
                        if held_turn is not None:
                            raise PrivilegeScopedRelayError(
                                "scoped relay cannot attach a second authentication turn"
                            )
                        lock = acquire_turn()
                        try:
                            attach_authentication_turn(*identifiers, lock, connect=connect)
                        except BaseException:
                            lock.close()
                            raise
                        held_turn = lock
                elif held_turn is not None and operation in (
                    TargetExchangeOperation.APPROVE,
                    TargetExchangeOperation.CANCEL,
                ):
                    release_turn = _terminal_turn_response(response, operation)
            _write_frame(writer, response)
            if release_turn and held_turn is not None:
                held_turn.close()
                held_turn = None
    finally:
        if held_turn is not None:
            held_turn.close()


@final
class _StandardInput:
    def read(self, size: int, /) -> bytes:
        return sys.stdin.buffer.read(size)


@final
class _StandardOutput:
    def write(self, data: bytes, /) -> int:
        return sys.stdout.buffer.write(data)

    def flush(self) -> None:
        sys.stdout.buffer.flush()


def main(
    *,
    reader: BinaryReader | None = None,
    writer: BinaryWriter | None = None,
    connect: BrokerConnector | None = None,
) -> int:
    """Run the installed relay without emitting request or response contents."""
    try:
        relay(
            _StandardInput() if reader is None else reader,
            _StandardOutput() if writer is None else writer,
            connect=_production_connector if connect is None else connect,
        )
    except LocalBrokerChannelError, OSError, PrivilegeScopedRelayError:
        print("privilege-scoped-relay: request refused", file=sys.stderr)
        return 1
    return 0
