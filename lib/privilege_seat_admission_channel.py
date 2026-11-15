"""One-shot access to the fixed root seat-admission socket."""

from __future__ import annotations

import math
import os
import socket
import struct
import time
from pathlib import Path
from typing import Literal, Protocol, final

from privilege_safe_logging import DiagnosticStage, elapsed_milliseconds, log_event
from privilege_seat_admission_client import SeatAdmissionClientUnknown
from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionBeginRequest,
    SeatAdmissionCancelRequest,
    SeatAdmissionProtocolError,
    decode_seat_admission_request,
)
from privilege_seat_signing_client import process_start_identity

SOCKET_PATH = Path("/run/omarchy-privilege-seat/admission.sock")
MAX_PACKET_BYTES = 65_536
_ROOT_UID = 0
_MAX_PID = 0x7FFF_FFFF
_CONNECT_AND_SEND_TIMEOUT_SECONDS = 1.0
_DEFAULT_APPROVAL_TIMEOUT_SECONDS = 120.0
_MAX_APPROVAL_TIMEOUT_SECONDS = 120.0

type _AdmissionOperation = Literal["begin", "admit", "cancel", "approval"]


class _Socket(Protocol):
    def settimeout(self, value: float | None, /) -> None:
        """Set the finite timeout for the current one-shot socket operation."""
        ...

    def connect(self, address: str, /) -> None:
        """Connect to the fixed root-owned admission socket."""
        ...

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        """Read Unix peer credentials from the connected kernel socket."""
        ...

    def send(self, data: bytes, /) -> int:
        """Send one complete sequenced packet."""
        ...

    def recvmsg(
        self, buffer_size: int, ancillary_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        """Receive one packet and its kernel ancillary state."""
        ...

    def close(self) -> None:
        """Close the one-shot descriptor."""
        ...


class _SocketFactory(Protocol):
    def __call__(self) -> _Socket:
        """Return one unconnected Unix sequenced-packet socket."""
        ...


class _ProcessStartIdentity(Protocol):
    def __call__(self, pid: int, /) -> int | None:
        """Return the current process start identity for one live PID."""
        ...


def _production_socket() -> _Socket:
    try:
        return socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
    except OSError as error:
        raise SeatAdmissionClientUnknown("seat admission socket is unavailable") from error


def _root_peer(
    connected: _Socket, start_reader: _ProcessStartIdentity
) -> tuple[int, int]:
    credential_size = struct.calcsize("3i")
    try:
        raw = connected.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, credential_size
        )
    except OSError as error:
        raise SeatAdmissionClientUnknown(
            "seat admission peer credentials are unavailable"
        ) from error
    if len(raw) != credential_size:
        raise SeatAdmissionClientUnknown("seat admission peer credentials are invalid")
    pid, uid, _gid = struct.unpack("3i", raw)
    if uid != _ROOT_UID or not 0 < pid <= _MAX_PID:
        raise SeatAdmissionClientUnknown("seat admission peer is not a live root service")
    start = start_reader(pid)
    if not isinstance(start, int) or isinstance(start, bool) or start <= 0:
        raise SeatAdmissionClientUnknown("seat admission peer is not a live root service")
    return pid, start


def _receive_one(connected: _Socket) -> bytes:
    try:
        packet, ancillary, flags, _address = connected.recvmsg(MAX_PACKET_BYTES + 1, 0)
    except (OSError, TimeoutError) as error:
        raise SeatAdmissionClientUnknown(
            "seat admission response is unavailable"
        ) from error
    unsafe_flags = socket.MSG_TRUNC | socket.MSG_CTRUNC
    if ancillary or flags & unsafe_flags or not 0 < len(packet) <= MAX_PACKET_BYTES:
        raise SeatAdmissionClientUnknown("seat admission response transport is unsafe")
    return packet


def _request_operation(message: object) -> _AdmissionOperation:
    if not isinstance(message, bytes) or not 0 < len(message) <= MAX_PACKET_BYTES:
        raise SeatAdmissionClientUnknown("seat admission request is malformed")
    try:
        request = decode_seat_admission_request(message)
    except SeatAdmissionProtocolError as error:
        raise SeatAdmissionClientUnknown("seat admission request is malformed") from error
    if isinstance(request, SeatAdmissionBeginRequest):
        return "begin"
    if isinstance(request, SeatAdmissionAdmitRequest):
        return "admit"
    if isinstance(request, SeatAdmissionCancelRequest):
        return "cancel"
    return "approval"


@final
class UnixSeatAdmissionChannel:
    """One exchange through the fixed local root seat-admission socket."""

    def __init__(
        self,
        *,
        approval_timeout_seconds: float = _DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        socket_factory: _SocketFactory = _production_socket,
        process_start_identity: _ProcessStartIdentity = process_start_identity,
    ) -> None:
        if (
            not isinstance(approval_timeout_seconds, float)
            or not math.isfinite(approval_timeout_seconds)
            or not 0.0 < approval_timeout_seconds <= _MAX_APPROVAL_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "seat admission approval timeout must be finite and at most 120 seconds"
            )
        self._approval_timeout_seconds = approval_timeout_seconds
        self._socket_factory = socket_factory
        self._process_start_identity = process_start_identity

    def exchange(self, message: bytes) -> bytes:
        """Send one canonical SAQ packet and return one safe packet without retries."""
        operation = _request_operation(message)
        is_approval = operation == "approval"
        receive_timeout = (
            self._approval_timeout_seconds
            if is_approval
            else _CONNECT_AND_SEND_TIMEOUT_SECONDS
        )
        started = time.monotonic_ns()
        stage: DiagnosticStage = "connect"
        log_event(
            "seat-admission-channel",
            "exchange",
            "start",
            operation=operation,
            stage=stage,
        )
        try:
            connected = self._socket_factory()
        except OSError as error:
            log_event(
                "seat-admission-channel",
                "exchange",
                "os-error",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
                stage=stage,
            )
            raise SeatAdmissionClientUnknown(
                "seat admission socket is unavailable"
            ) from error
        try:
            connected.settimeout(_CONNECT_AND_SEND_TIMEOUT_SECONDS)
            connected.connect(os.fspath(SOCKET_PATH))
            stage = "peer-before"
            before = _root_peer(connected, self._process_start_identity)
            stage = "send"
            sent = connected.send(message)
            if sent != len(message):
                raise SeatAdmissionClientUnknown(
                    "seat admission request was not sent completely"
                )
            connected.settimeout(receive_timeout)
            stage = "receive"
            response = _receive_one(connected)
            stage = "peer-after"
            after = _root_peer(connected, self._process_start_identity)
        except SeatAdmissionClientUnknown as error:
            log_event(
                "seat-admission-channel",
                "exchange",
                "timeout" if isinstance(error.__cause__, TimeoutError) else "rejected",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
                stage=stage,
            )
            raise
        except TimeoutError as error:
            log_event(
                "seat-admission-channel",
                "exchange",
                "timeout",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
                stage=stage,
            )
            raise SeatAdmissionClientUnknown(
                "seat admission socket is unavailable"
            ) from error
        except OSError as error:
            log_event(
                "seat-admission-channel",
                "exchange",
                "os-error",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
                stage=stage,
            )
            raise SeatAdmissionClientUnknown(
                "seat admission socket is unavailable"
            ) from error
        finally:
            connected.close()
        if before != after:
            log_event(
                "seat-admission-channel",
                "exchange",
                "peer-changed",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
                stage=stage,
            )
            raise SeatAdmissionClientUnknown(
                "seat admission root service changed during exchange"
            )
        log_event(
            "seat-admission-channel",
            "exchange",
            "ok",
            elapsed_ms=elapsed_milliseconds(started),
            operation=operation,
            stage=stage,
        )
        return response
