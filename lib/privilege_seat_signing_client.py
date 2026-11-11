"""One-shot typed access to the inactive root seat-signing socket."""

from __future__ import annotations

import os
import socket
import struct
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, final

from privilege_seat_signing_wire import (
    SeatSigningBootProofRequest,
    SeatSigningBootProofSuccess,
    SeatSigningError,
    SeatSigningObservationRequest,
    SeatSigningObservationSuccess,
    SeatSigningOperation,
    SeatSigningProtocolError,
    SeatSigningRefusal,
    decode_seat_signing_response,
    encode_seat_signing_request,
)

if TYPE_CHECKING:
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )

SOCKET_PATH = Path("/run/omarchy-privilege-seat/signing.sock")
MAX_PACKET_BYTES = 65_536
_ROOT_UID = 0
_MAX_PID = 0x7FFF_FFFF
_DEFAULT_TIMEOUT_SECONDS = 1.0
_MAX_TIMEOUT_SECONDS = 1.0


class SeatSigningClientError(ValueError):
    """A root seat-signing exchange did not return a usable bound result."""


class SeatSigningClientUnknown(SeatSigningClientError):
    """The one-shot exchange cannot prove a result and must not retry."""


class SeatSigningClientRefused(SeatSigningClientError):
    """The root seat service refused one named signing operation."""

    operation: SeatSigningOperation
    error: SeatSigningError

    def __init__(self, refusal: SeatSigningRefusal) -> None:
        self.operation = refusal.operation
        self.error = refusal.error
        super().__init__(
            f"root seat signing refused {refusal.operation.name.lower()}: "
            f"{refusal.error.name.lower()}"
        )


class SeatSigningPacketChannel(Protocol):
    """One root-authenticated packet exchange with no reconnect or retry policy."""

    def exchange(self, message: bytes) -> bytes:
        """Return one complete SSA1 response for one complete SSQ1 request."""
        ...


class _Socket(Protocol):
    def settimeout(self, value: float | None, /) -> None:
        """Set the finite one-request timeout."""
        ...

    def connect(self, address: str, /) -> None:
        """Connect to the fixed root-owned socket."""
        ...

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        """Read Unix peer credentials from the connected kernel socket."""
        ...

    def send(self, data: bytes, /) -> int:
        """Send one sequenced packet."""
        ...

    def recvmsg(
        self, buffer_size: int, ancillary_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        """Receive one packet and kernel ancillary state."""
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
        """Return the live Linux process start identity for one PID."""
        ...


def process_start_identity(pid: int) -> int | None:
    """Read one non-zombie Linux process start identity without following links."""
    if not 0 < pid <= _MAX_PID:
        return None
    try:
        descriptor = os.open(
            f"/proc/{pid}/stat", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
    except OSError:
        return None
    try:
        contents = os.read(descriptor, 4_096)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    try:
        _, tail = contents.decode("ascii").rsplit(")", maxsplit=1)
    except UnicodeDecodeError:
        return None
    fields = tail.split()
    if len(fields) < 20 or fields[0] == "Z" or not fields[19].isdigit():
        return None
    identity = int(fields[19])
    return identity if identity > 0 else None


def _production_socket() -> _Socket:
    try:
        return socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
    except OSError as error:
        raise SeatSigningClientUnknown("seat signing socket is unavailable") from error


def _root_peer(
    connected: _Socket, start_reader: _ProcessStartIdentity
) -> tuple[int, int]:
    credential_size = struct.calcsize("3i")
    try:
        raw = connected.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, credential_size
        )
    except OSError as error:
        raise SeatSigningClientUnknown(
            "seat signing peer credentials are unavailable"
        ) from error
    if len(raw) != credential_size:
        raise SeatSigningClientUnknown("seat signing peer credentials are invalid")
    pid, uid, _gid = struct.unpack("3i", raw)
    start = start_reader(pid)
    if uid != _ROOT_UID or start is None:
        raise SeatSigningClientUnknown("seat signing peer is not a live root service")
    return pid, start


def _receive_one(connected: _Socket) -> bytes:
    try:
        packet, ancillary, flags, _address = connected.recvmsg(MAX_PACKET_BYTES + 1, 0)
    except (OSError, TimeoutError) as error:
        raise SeatSigningClientUnknown(
            "seat signing response is unavailable"
        ) from error
    unsafe_flags = socket.MSG_TRUNC | socket.MSG_CTRUNC
    if ancillary or flags & unsafe_flags or not 0 < len(packet) <= MAX_PACKET_BYTES:
        raise SeatSigningClientUnknown("seat signing response transport is unsafe")
    return packet


@final
class UnixSeatSigningChannel:
    """One exchange through the fixed local root seat-signing socket."""

    def __init__(
        self,
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        socket_factory: _SocketFactory = _production_socket,
        process_start_identity: _ProcessStartIdentity = process_start_identity,
    ) -> None:
        if (
            not isinstance(timeout_seconds, float)
            or not 0.0 < timeout_seconds <= _MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "seat signing timeout must be finite and at most one second"
            )
        self._timeout_seconds = timeout_seconds
        self._socket_factory = socket_factory
        self._process_start_identity = process_start_identity

    def exchange(self, message: bytes) -> bytes:
        """Send one bounded packet and return one clean response without retries."""
        if not 0 < len(message) <= MAX_PACKET_BYTES:
            raise SeatSigningClientUnknown(
                "seat signing request is not a bounded packet"
            )
        try:
            connected = self._socket_factory()
        except OSError as error:
            raise SeatSigningClientUnknown(
                "seat signing socket is unavailable"
            ) from error
        try:
            connected.settimeout(self._timeout_seconds)
            connected.connect(os.fspath(SOCKET_PATH))
            before = _root_peer(connected, self._process_start_identity)
            sent = connected.send(message)
            if sent != len(message):
                raise SeatSigningClientUnknown(
                    "seat signing request was not sent completely"
                )
            response = _receive_one(connected)
            after = _root_peer(connected, self._process_start_identity)
        except (OSError, TimeoutError) as error:
            raise SeatSigningClientUnknown(
                "seat signing socket is unavailable"
            ) from error
        finally:
            connected.close()
        if before != after:
            raise SeatSigningClientUnknown(
                "seat signing root service changed during exchange"
            )
        return response


@final
class SeatSigningClient:
    """Request one boot proof or observation through an injected one-shot channel."""

    def __init__(self, *, channel: SeatSigningPacketChannel) -> None:
        self._channel = channel

    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        """Obtain one target-bound signed boot proof."""
        response = self._exchange(request, operation=SeatSigningOperation.BOOT_PROOF)
        if isinstance(response, SeatSigningBootProofSuccess):
            return response.proof
        raise SeatSigningClientUnknown(
            "seat boot proof response had the wrong success type"
        )

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        """Obtain one signed unlocked observation for the target freshness nonce."""
        response = self._exchange(
            SeatSigningObservationRequest(challenge),
            operation=SeatSigningOperation.OBSERVATION,
        )
        if isinstance(response, SeatSigningObservationSuccess):
            return response.observation
        raise SeatSigningClientUnknown(
            "seat observation response had the wrong success type"
        )

    def _exchange(
        self,
        request: SeatSigningBootProofRequest | SeatSigningObservationRequest,
        *,
        operation: SeatSigningOperation,
    ) -> SeatSigningBootProofSuccess | SeatSigningObservationSuccess:
        try:
            response = decode_seat_signing_response(
                self._channel.exchange(encode_seat_signing_request(request)),
                expected=operation,
            )
        except (OSError, TypeError, ValueError, SeatSigningProtocolError) as error:
            raise SeatSigningClientUnknown(
                "seat signing exchange ended without a bound response"
            ) from error
        if isinstance(response, SeatSigningRefusal):
            raise SeatSigningClientRefused(response)
        return response
