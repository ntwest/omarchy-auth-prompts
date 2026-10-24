"""Canonical PUA v1 records for root-approved privilege popup admission.

PUA records carry no PIN and no UI readiness claim.  The root seat broker
signs one record only after it has built the matching canonical PUC card.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import final

_MAGIC = b"PUA\x01"
_PURPOSE = 0xB7
_REQUEST_ID_BYTES = 16
_DIGEST_BYTES = 32
_BOOT_IDENTITY_BYTES = 32
_NONCE_BYTES = 32
_MAX_FRAME_BYTES = 65_536
_MAX_REQUEST_KEY_BYTES = 64
_MAX_SOCKET_ADDRESS_BYTES = 108
_MAX_MACHINE_IDENTITY_BYTES = 512
_FINGERPRINT_BYTES = 50
_MAX_LIFETIME_NS = 2_000_000_000
_MAX_REPLY_LIFETIME_NS = 600_000_000_000
_MAX_PROCESS_ID = 0x7FFF_FFFF
_FINGERPRINT = re.compile(rb"SHA256:[A-Za-z0-9+/]{43}\Z")


class PopupAdmissionWireError(ValueError):
    """A PUA record is malformed, noncanonical, or not safe to admit."""


@dataclass(frozen=True, slots=True)
class PopupAdmissionRecord:
    """The immutable root-signed fields for one popup PIN admission."""

    request_id: bytes
    request_key: bytes
    target_challenge_digest: bytes
    displayed_card_digest: bytes
    reply_socket_address: bytes
    reply_server_uid: int
    reply_server_pid: int
    reply_server_start: int
    issued_at_ns: int
    admission_open_expires_at_ns: int
    reply_expires_at_ns: int
    issuer_broker: bytes
    issuer_boot_identity: bytes
    approval_seat: bytes
    selected_key_fingerprint: bytes
    one_use_nonce: bytes


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise PopupAdmissionWireError("popup admission record is truncated")
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def field(self, *, maximum: int, label: str) -> bytes:
        length = self.u32()
        if not 0 < length <= maximum:
            raise PopupAdmissionWireError(f"popup admission {label} length is invalid")
        return self.take(length)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _frame(value: object) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_FRAME_BYTES:
        raise PopupAdmissionWireError("popup admission record length is invalid")
    return value


def _fixed(value: object, *, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise PopupAdmissionWireError(f"popup admission {label} is invalid")
    return value


def _field(value: object, *, maximum: int, label: str) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= maximum:
        raise PopupAdmissionWireError(f"popup admission {label} is invalid")
    return value


def _socket_address(value: object) -> bytes:
    address = _field(
        value,
        maximum=_MAX_SOCKET_ADDRESS_BYTES,
        label="reply socket address",
    )
    if address[:1] != b"\0" or not any(address[1:]):
        raise PopupAdmissionWireError("popup admission reply socket address is invalid")
    return address


def _uid(value: object) -> int:
    if type(value) is not int or value != 0:
        raise PopupAdmissionWireError("popup admission reply server UID is invalid")
    return value


def _pid(value: object) -> int:
    if type(value) is not int or not 0 < value <= _MAX_PROCESS_ID:
        raise PopupAdmissionWireError("popup admission reply server PID is invalid")
    return value


def _u64(value: object, *, label: str) -> int:
    if type(value) is not int or not 0 < value <= 0xFFFF_FFFF_FFFF_FFFF:
        raise PopupAdmissionWireError(f"popup admission {label} is invalid")
    return value


def _times(
    issued_at_ns: object,
    admission_open_expires_at_ns: object,
    reply_expires_at_ns: object,
) -> tuple[int, int, int]:
    issued = _u64(issued_at_ns, label="issue time")
    admission_open_expires = _u64(
        admission_open_expires_at_ns, label="admission-open expiry time"
    )
    reply_expires = _u64(reply_expires_at_ns, label="reply expiry time")
    if (
        admission_open_expires <= issued
        or admission_open_expires - issued > _MAX_LIFETIME_NS
        or reply_expires <= admission_open_expires
        or reply_expires - issued > _MAX_REPLY_LIFETIME_NS
    ):
        raise PopupAdmissionWireError("popup admission lifetime is invalid")
    return issued, admission_open_expires, reply_expires


def _fingerprint(value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != _FINGERPRINT_BYTES:
        raise PopupAdmissionWireError("popup admission selected key is invalid")
    if _FINGERPRINT.fullmatch(value) is None:
        raise PopupAdmissionWireError("popup admission selected key is invalid")
    return value


def _validated(value: object) -> PopupAdmissionRecord:
    if not isinstance(value, PopupAdmissionRecord):
        raise PopupAdmissionWireError("popup admission record type is invalid")
    issued_at_ns, admission_open_expires_at_ns, reply_expires_at_ns = _times(
        value.issued_at_ns,
        value.admission_open_expires_at_ns,
        value.reply_expires_at_ns,
    )
    return PopupAdmissionRecord(
        request_id=_fixed(value.request_id, size=_REQUEST_ID_BYTES, label="request ID"),
        request_key=_field(
            value.request_key,
            maximum=_MAX_REQUEST_KEY_BYTES,
            label="request key",
        ),
        target_challenge_digest=_fixed(
            value.target_challenge_digest,
            size=_DIGEST_BYTES,
            label="target challenge digest",
        ),
        displayed_card_digest=_fixed(
            value.displayed_card_digest,
            size=_DIGEST_BYTES,
            label="displayed card digest",
        ),
        reply_socket_address=_socket_address(value.reply_socket_address),
        reply_server_uid=_uid(value.reply_server_uid),
        reply_server_pid=_pid(value.reply_server_pid),
        reply_server_start=_u64(value.reply_server_start, label="reply server start"),
        issued_at_ns=issued_at_ns,
        admission_open_expires_at_ns=admission_open_expires_at_ns,
        reply_expires_at_ns=reply_expires_at_ns,
        issuer_broker=_field(
            value.issuer_broker,
            maximum=_MAX_MACHINE_IDENTITY_BYTES,
            label="issuer broker",
        ),
        issuer_boot_identity=_fixed(
            value.issuer_boot_identity,
            size=_BOOT_IDENTITY_BYTES,
            label="issuer boot identity",
        ),
        approval_seat=_field(
            value.approval_seat,
            maximum=_MAX_MACHINE_IDENTITY_BYTES,
            label="approval seat",
        ),
        selected_key_fingerprint=_fingerprint(value.selected_key_fingerprint),
        one_use_nonce=_fixed(
            value.one_use_nonce, size=_NONCE_BYTES, label="one-use nonce"
        ),
    )


def _field_frame(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def encode_popup_admission(value: object) -> bytes:
    """Encode one canonical PUA v1 detached-signature record."""
    admission = _validated(value)
    frame = b"".join(
        (
            _MAGIC,
            bytes((_PURPOSE,)),
            admission.request_id,
            _field_frame(admission.request_key),
            _field_frame(admission.target_challenge_digest),
            _field_frame(admission.displayed_card_digest),
            _field_frame(admission.reply_socket_address),
            admission.reply_server_uid.to_bytes(4, "big"),
            admission.reply_server_pid.to_bytes(8, "big"),
            admission.reply_server_start.to_bytes(8, "big"),
            admission.issued_at_ns.to_bytes(8, "big"),
            admission.admission_open_expires_at_ns.to_bytes(8, "big"),
            admission.reply_expires_at_ns.to_bytes(8, "big"),
            _field_frame(admission.issuer_broker),
            _field_frame(admission.issuer_boot_identity),
            _field_frame(admission.approval_seat),
            _field_frame(admission.selected_key_fingerprint),
            admission.one_use_nonce,
        )
    )
    return _frame(frame)


def decode_popup_admission(value: object) -> PopupAdmissionRecord:
    """Decode exactly one PUA v1 record and reject noncanonical variants."""
    frame = _frame(value)
    reader = _Reader(frame)
    if reader.take(len(_MAGIC)) != _MAGIC or reader.take(1) != bytes((_PURPOSE,)):
        raise PopupAdmissionWireError("popup admission record magic is invalid")
    decoded = PopupAdmissionRecord(
        request_id=reader.take(_REQUEST_ID_BYTES),
        request_key=reader.field(maximum=_MAX_REQUEST_KEY_BYTES, label="request key"),
        target_challenge_digest=reader.field(
            maximum=_DIGEST_BYTES,
            label="target challenge digest",
        ),
        displayed_card_digest=reader.field(
            maximum=_DIGEST_BYTES,
            label="displayed card digest",
        ),
        reply_socket_address=reader.field(
            maximum=_MAX_SOCKET_ADDRESS_BYTES,
            label="reply socket address",
        ),
        reply_server_uid=reader.u32(),
        reply_server_pid=reader.u64(),
        reply_server_start=reader.u64(),
        issued_at_ns=reader.u64(),
        admission_open_expires_at_ns=reader.u64(),
        reply_expires_at_ns=reader.u64(),
        issuer_broker=reader.field(
            maximum=_MAX_MACHINE_IDENTITY_BYTES,
            label="issuer broker",
        ),
        issuer_boot_identity=reader.field(
            maximum=_BOOT_IDENTITY_BYTES,
            label="issuer boot identity",
        ),
        approval_seat=reader.field(
            maximum=_MAX_MACHINE_IDENTITY_BYTES,
            label="approval seat",
        ),
        selected_key_fingerprint=reader.field(
            maximum=_FINGERPRINT_BYTES,
            label="selected key",
        ),
        one_use_nonce=reader.take(_NONCE_BYTES),
    )
    if not reader.done():
        raise PopupAdmissionWireError("popup admission record has trailing bytes")
    canonical = encode_popup_admission(decoded)
    if canonical != frame:
        raise PopupAdmissionWireError("popup admission record is noncanonical")
    return decoded
