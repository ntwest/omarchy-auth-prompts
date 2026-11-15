"""Read one root-derived popup-verifier context from the fixed seat socket.

This client is inactive until a root seat service installs the native socket.  It
never accepts a socket path, broker identity, reply address, PIN, or readiness
claim from a caller.  The only request is the exact raw PUA, signature, and PUC
that the root service already holds pending.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, final

from privilege_popup_admission_wire import (
    PopupAdmissionWireError,
    decode_popup_admission,
)
from privilege_popup_card_wire import (
    PopupAdmissionCardWireError,
    decode_popup_admission_card,
    popup_admission_card_digest,
)
from privilege_popup_verifier import (
    PopupAdmissionEnvelope,
    PopupAdmissionExpectation,
    valid_label_choice,
)
from privilege_protocol import PublicKey

SOCKET_PATH = Path("/run/omarchy-privilege-seat/verifier-context.sock")
_REQUEST_MAGIC = b"PVCQ\x01"
_RESPONSE_MAGIC = b"PVCR\x01"
_RESPONSE_MAGIC_V2 = b"PVCR\x02"
_MAX_KEY_LABELS = 8
_MAX_KEY_LABEL_BYTES = 16
MAX_PACKET_BYTES = 65_536
_MAX_REQUEST_KEY_BYTES = 64
_MAX_MACHINE_IDENTITY_BYTES = 512
_MAX_SOCKET_ADDRESS_BYTES = 108
_FINGERPRINT_BYTES = 50
_ROOT_UID = 0
_MAX_PID = 0x7FFF_FFFF
_DEFAULT_TIMEOUT_SECONDS = 2.0
_MAX_TIMEOUT_SECONDS = 2.0


class PopupContextSocketError(ValueError):
    """The fixed root context socket did not return one bound, live context."""


@dataclass(frozen=True, slots=True)
class RootPopupReceiver:
    """The live root reply listener bound to the signed admission."""

    socket_address: bytes
    uid: int
    pid: int
    start_identity: int

    def matches(
        self,
        *,
        socket_address: bytes,
        uid: int,
        pid: int,
        start_identity: int,
    ) -> bool:
        """Implement the verifier core's live root-receiver boundary."""
        return (
            socket_address == self.socket_address
            and uid == self.uid
            and pid == self.pid
            and start_identity == self.start_identity
        )


@dataclass(frozen=True, slots=True)
class PopupVerifierContext:
    """A root-derived expectation and the live root reply receiver."""

    expectation: PopupAdmissionExpectation
    receiver: RootPopupReceiver


class ContextSocket(Protocol):
    """The bounded Unix sequenced-packet operations used by this client."""

    def settimeout(self, value: float | None, /) -> None:
        """Set the finite request deadline."""
        ...

    def connect(self, address: str, /) -> None:
        """Connect to the fixed local socket."""
        ...

    def getsockopt(self, level: int, option: int, buffer_size: int, /) -> bytes:
        """Read the kernel-authenticated Unix peer credentials."""
        ...

    def send(self, data: bytes, /) -> int:
        """Send one sequenced-packet request."""
        ...

    def recvmsg(
        self, buffer_size: int, ancillary_size: int, /
    ) -> tuple[bytes, list[tuple[int, int, bytes]], int, str | bytes]:
        """Receive one sequenced-packet response."""
        ...

    def close(self) -> None:
        """Close the caller-owned client descriptor."""
        ...


class SocketFactory(Protocol):
    def __call__(self) -> ContextSocket:
        """Return one unconnected Unix SOCK_SEQPACKET socket."""
        ...


class PeerIdentityReader(Protocol):
    def __call__(self, connected: ContextSocket) -> PeerIdentity:
        """Return the current root peer identity from kernel state."""
        ...


@dataclass(frozen=True, slots=True)
class PeerIdentity:
    uid: int
    pid: int
    start_identity: int


@dataclass(frozen=True, slots=True)
class _Response:
    request_id: bytes
    request_key: bytes
    target_challenge_digest: bytes
    issuer_broker: bytes
    issuer_boot_identity: bytes
    approval_seat: bytes
    selected_key_label: bytes
    selected_key_fingerprint: bytes
    receiver: RootPopupReceiver
    allowed_key_labels: tuple[bytes, ...] = ()


@final
class _Reader:
    def __init__(self, packet: bytes) -> None:
        self._packet = packet
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._packet) - self._offset:
            raise PopupContextSocketError("popup context response is truncated")
        end = self._offset + count
        value = self._packet[self._offset : end]
        self._offset = end
        return value

    def field(self, maximum: int) -> bytes:
        length = self.u32()
        if not 0 < length <= maximum:
            raise PopupContextSocketError("popup context response field is invalid")
        return self.take(length)

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def done(self) -> bool:
        return self._offset == len(self._packet)


def _field(value: bytes, maximum: int) -> bytes:
    if not 0 < len(value) <= maximum:
        raise PopupContextSocketError("popup context request field is invalid")
    return len(value).to_bytes(4, "big") + value


def encode_request(envelope: PopupAdmissionEnvelope) -> bytes:
    """Encode exactly the native PVCQ v1 request frame."""
    if not 0 < len(envelope.signature) <= MAX_PACKET_BYTES:
        raise PopupContextSocketError("popup context request is invalid")
    packet = b"".join(
        (
            _REQUEST_MAGIC,
            _field(envelope.admission_record, MAX_PACKET_BYTES),
            _field(envelope.signature, MAX_PACKET_BYTES),
            _field(envelope.card_record, MAX_PACKET_BYTES),
        )
    )
    if len(packet) > MAX_PACKET_BYTES:
        raise PopupContextSocketError("popup context request exceeds its packet limit")
    return packet


def _label_count(count: int) -> int:
    if not 1 <= count <= _MAX_KEY_LABELS:
        raise PopupContextSocketError("popup context response is invalid")
    return count


def decode_response(packet: bytes) -> _Response:
    """Decode one exact PVCR response before it is bound to a signed admission."""
    if not 0 < len(packet) <= MAX_PACKET_BYTES:
        raise PopupContextSocketError("popup context response length is invalid")
    reader = _Reader(packet)
    magic = reader.take(len(_RESPONSE_MAGIC))
    if magic not in (_RESPONSE_MAGIC, _RESPONSE_MAGIC_V2):
        raise PopupContextSocketError("popup context response magic is invalid")
    is_v2 = magic == _RESPONSE_MAGIC_V2
    request_id = reader.take(16)
    request_key = reader.field(_MAX_REQUEST_KEY_BYTES)
    digest = reader.take(32)
    issuer = reader.field(_MAX_MACHINE_IDENTITY_BYTES)
    boot = reader.take(32)
    seat = reader.field(_MAX_MACHINE_IDENTITY_BYTES)
    if is_v2:
        label = b""
        if reader.u32() != 0:
            raise PopupContextSocketError("popup context response is invalid")
        allowed_key_labels = tuple(
            reader.field(_MAX_KEY_LABEL_BYTES) for _ in range(_label_count(reader.u8()))
        )
    else:
        label = reader.field(4)
        allowed_key_labels = ()
    fingerprint = reader.take(_FINGERPRINT_BYTES)
    address = reader.field(_MAX_SOCKET_ADDRESS_BYTES)
    uid = reader.u32()
    pid = reader.u64()
    start = reader.u64()
    if (
        not reader.done()
        or not any(request_id)
        or not any(digest)
        or not any(boot)
        or uid != _ROOT_UID
        or not 0 < pid <= _MAX_PID
        or start == 0
        or not valid_label_choice(label, allowed_key_labels)
        or len(fingerprint) != _FINGERPRINT_BYTES
        or not address.startswith(b"\0")
        or not any(address[1:])
    ):
        raise PopupContextSocketError("popup context response is invalid")
    return _Response(
        request_id=request_id,
        request_key=request_key,
        target_challenge_digest=digest,
        issuer_broker=issuer,
        issuer_boot_identity=boot,
        approval_seat=seat,
        selected_key_label=label,
        selected_key_fingerprint=fingerprint,
        receiver=RootPopupReceiver(
            socket_address=address,
            uid=uid,
            pid=pid,
            start_identity=start,
        ),
        allowed_key_labels=allowed_key_labels,
    )


def process_start_identity(pid: int) -> int | None:
    """Read one live Linux process start identity without following a path."""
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
    start_identity = int(fields[19])
    return start_identity if start_identity > 0 else None


def _peer_identity(connected: ContextSocket) -> PeerIdentity:
    credential_size = struct.calcsize("3i")
    try:
        raw = connected.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, credential_size
        )
    except OSError as error:
        raise PopupContextSocketError(
            "popup context peer credentials are unavailable"
        ) from error
    if len(raw) != credential_size:
        raise PopupContextSocketError("popup context peer credentials are invalid")
    pid, uid, _gid = struct.unpack("3i", raw)
    start_identity = process_start_identity(pid)
    if uid != _ROOT_UID or start_identity is None:
        raise PopupContextSocketError("popup context peer is not a live root service")
    return PeerIdentity(uid=uid, pid=pid, start_identity=start_identity)


def receive_one(connected: ContextSocket) -> bytes:
    """Receive one bounded sequenced-packet frame without ancillary data."""
    try:
        packet, ancillary, flags, _address = connected.recvmsg(MAX_PACKET_BYTES + 1, 0)
    except (OSError, TimeoutError) as error:
        raise PopupContextSocketError(
            "popup context response is unavailable"
        ) from error
    unsafe_flags = socket.MSG_TRUNC | socket.MSG_CTRUNC
    if ancillary or flags & unsafe_flags or not 0 < len(packet) <= MAX_PACKET_BYTES:
        raise PopupContextSocketError(
            "popup context response is truncated or malformed"
        )
    return packet


def bound_context(
    envelope: PopupAdmissionEnvelope,
    response: _Response,
    peer: PeerIdentity,
) -> PopupVerifierContext:
    try:
        admission = decode_popup_admission(envelope.admission_record)
        card = decode_popup_admission_card(envelope.card_record)
    except (PopupAdmissionCardWireError, PopupAdmissionWireError) as error:
        raise PopupContextSocketError(
            "popup context request records are invalid"
        ) from error
    if (
        not 0 < len(envelope.signature) <= MAX_PACKET_BYTES
        or admission.displayed_card_digest != popup_admission_card_digest(card)
        or admission.request_id != response.request_id
        or admission.request_key != response.request_key
        or admission.target_challenge_digest != response.target_challenge_digest
        or admission.issuer_broker != response.issuer_broker
        or admission.issuer_boot_identity != response.issuer_boot_identity
        or admission.approval_seat != response.approval_seat
        or admission.selected_key_fingerprint != response.selected_key_fingerprint
        or card.request_id != response.request_id
        or card.selected_key_label != response.selected_key_label
        or card.allowed_key_labels != response.allowed_key_labels
        or card.key_fingerprint != response.selected_key_fingerprint
        or response.receiver.socket_address != admission.reply_socket_address
        or response.receiver.uid != admission.reply_server_uid
        or response.receiver.pid != admission.reply_server_pid
        or response.receiver.start_identity != admission.reply_server_start
        or peer.uid != response.receiver.uid
        or peer.pid != response.receiver.pid
        or peer.start_identity != response.receiver.start_identity
    ):
        raise PopupContextSocketError(
            "popup context does not match its signed admission"
        )
    try:
        expectation = PopupAdmissionExpectation(
            request_id=response.request_id,
            request_key=response.request_key,
            target_challenge_digest=response.target_challenge_digest,
            issuer_broker=PublicKey(response.issuer_broker),
            issuer_boot_identity=response.issuer_boot_identity,
            approval_seat=PublicKey(response.approval_seat),
            selected_key_label=response.selected_key_label,
            selected_key_fingerprint=response.selected_key_fingerprint,
            allowed_key_labels=response.allowed_key_labels,
        )
    except ValueError as error:
        raise PopupContextSocketError("popup context expectation is invalid") from error
    return PopupVerifierContext(expectation=expectation, receiver=response.receiver)


def _production_socket() -> ContextSocket:
    try:
        return socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
    except OSError as error:
        raise PopupContextSocketError("popup context socket is unavailable") from error


@final
class PopupContextSocketClient:
    """Fetch one exact pending context from the fixed root-owned PVCQ endpoint."""

    def __init__(
        self,
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        socket_factory: SocketFactory = _production_socket,
        peer_identity_reader: PeerIdentityReader = _peer_identity,
    ) -> None:
        if (
            not isinstance(timeout_seconds, float)
            or not 0.0 < timeout_seconds <= _MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "popup context timeout must be finite and at most two seconds"
            )
        self._timeout_seconds = timeout_seconds
        self._socket_factory = socket_factory
        self._peer_identity_reader = peer_identity_reader

    def context(self, envelope: PopupAdmissionEnvelope) -> PopupVerifierContext:
        """Return one live root-derived context or fail before opening PIN input."""
        request = encode_request(envelope)
        try:
            connected = self._socket_factory()
        except OSError as error:
            raise PopupContextSocketError(
                "popup context socket is unavailable"
            ) from error
        try:
            connected.settimeout(self._timeout_seconds)
            connected.connect(os.fspath(SOCKET_PATH))
            before = self._peer_identity_reader(connected)
            sent = connected.send(request)
            if sent != len(request):
                raise PopupContextSocketError(
                    "popup context request was not sent completely"
                )
            response = decode_response(receive_one(connected))
            after = self._peer_identity_reader(connected)
        except (OSError, TimeoutError) as error:
            raise PopupContextSocketError(
                "popup context socket is unavailable"
            ) from error
        finally:
            connected.close()
        if before != after:
            raise PopupContextSocketError(
                "popup context root service changed during lookup"
            )
        return bound_context(envelope, response, after)
