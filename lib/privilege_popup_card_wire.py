"""Canonical PUC v1 and v2 records for root-verified remote privilege cards.

The card record binds every fixed field that the approval panel presents before
PIN entry.  It contains no popup admission signature, PIN, socket identity, or
caller-provided readiness claim.  A signed PUA admission carries the SHA-256
digest of the exact PUC bytes.

A v1 card names one selected key label.  A v2 card, used with v4 challenges,
names no selected key and lists the 1 to 8 allowed key labels instead.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import final

_MAGIC = b"PUC\x01"
_MAGIC_V2 = b"PUC\x02"
_MAX_KEY_LABELS = 8
_MAX_KEY_LABEL_BYTES = 16
_KEY_LABEL = re.compile(rb"[0-9A-Za-z_-]{1,16}\Z")
_MAX_FRAME_BYTES = 65_536
_REQUEST_ID_BYTES = 16
_BOOT_IDENTITY_BYTES = 32
_MAX_LABEL_BYTES = 80
_FINGERPRINT_BYTES = 50
_MAX_ARGUMENTS = 64
_MAX_ARGUMENT_BYTES = 4_096
_MAX_AGGREGATE_ARGUMENT_BYTES = 16_384
_MAX_TARGET_LIFETIME_NS = 600_000_000_000
_FINGERPRINT = re.compile(rb"SHA256:[A-Za-z0-9+/]{43}\Z")


class PopupAdmissionCardWireError(ValueError):
    """A PUC record is malformed, unsafe to show, or noncanonical."""


@dataclass(frozen=True, slots=True)
class PopupAdmissionCardRecord:
    """Fixed card fields from a verified request before a PUA signature is made."""

    request_id: bytes
    target_boot_identity: bytes
    target_remaining_lifetime_ns: int
    requester_label: bytes
    target_label: bytes
    seat_label: bytes
    requesting_account: bytes
    execution_account: bytes
    selected_key_label: bytes
    key_fingerprint: bytes
    argv: tuple[bytes, ...]
    allowed_key_labels: tuple[bytes, ...] = ()


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, count: int) -> bytes:
        if count < 0 or count > len(self._contents) - self._offset:
            raise PopupAdmissionCardWireError(
                "popup card record ended before a required field"
            )
        end = self._offset + count
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def u8(self) -> int:
        return self.take(1)[0]

    def field(self, *, maximum: int, label: str) -> bytes:
        length = self.u32()
        if length > maximum:
            raise PopupAdmissionCardWireError(f"popup card {label} length is invalid")
        return self.take(length)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _frame(value: object) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_FRAME_BYTES:
        raise PopupAdmissionCardWireError("popup card record length is invalid")
    return value


def _identifier(value: object, *, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    return value


def _safe_label(value: object, *, label: str) -> bytes:
    if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_LABEL_BYTES:
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    if value[:1] == b" " or value[-1:] == b" ":
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    if any(character < 32 or character > 126 for character in value):
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    if b"unknown" in value.lower():
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    return value


def valid_key_label(value: object) -> bool:
    """Return whether a card key label is 1 to 16 bytes of [0-9A-Za-z_-].

    This is a copy of the rule in privilege_protocol_v2, which the popup
    verifier bundle does not carry; a test keeps the two from drifting.
    """
    return isinstance(value, bytes) and _KEY_LABEL.fullmatch(value) is not None


def _key_labels(value: tuple[bytes, ...]) -> tuple[bytes, ...]:
    if type(value) is not tuple:
        raise PopupAdmissionCardWireError("popup card key labels are invalid")
    if not 1 <= len(value) <= _MAX_KEY_LABELS or len(set(value)) != len(value):
        raise PopupAdmissionCardWireError("popup card key labels are invalid")
    if not all(valid_key_label(label) for label in value):
        raise PopupAdmissionCardWireError("popup card key labels are invalid")
    return value


def _exact_field(value: object, *, expected: bytes, label: str) -> bytes:
    if value != expected:
        raise PopupAdmissionCardWireError(f"popup card {label} is invalid")
    return expected


def _fingerprint(value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != _FINGERPRINT_BYTES:
        raise PopupAdmissionCardWireError("popup card fingerprint is invalid")
    if _FINGERPRINT.fullmatch(value) is None:
        raise PopupAdmissionCardWireError("popup card fingerprint is invalid")
    return value


def _lifetime(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PopupAdmissionCardWireError("popup card lifetime is invalid")
    if not 0 < value <= _MAX_TARGET_LIFETIME_NS:
        raise PopupAdmissionCardWireError("popup card lifetime is invalid")
    return value


def _argv(value: tuple[bytes, ...]) -> tuple[bytes, ...]:
    if type(value) is not tuple or any(
        type(argument) is not bytes for argument in value
    ):
        raise PopupAdmissionCardWireError("popup card arguments are invalid")
    if not 1 <= len(value) <= _MAX_ARGUMENTS:
        raise PopupAdmissionCardWireError("popup card arguments are invalid")
    if not value[0] or any(len(argument) > _MAX_ARGUMENT_BYTES for argument in value):
        raise PopupAdmissionCardWireError("popup card arguments are invalid")
    if any(b"\0" in argument for argument in value):
        raise PopupAdmissionCardWireError("popup card arguments are invalid")
    for argument in value:
        try:
            decoded = argument.decode("utf-8")
        except UnicodeDecodeError as error:
            raise PopupAdmissionCardWireError(
                "popup card arguments are invalid"
            ) from error
        if any(
            ord(character) < 0x20 or 0x7F <= ord(character) <= 0x9F
            for character in decoded
        ):
            raise PopupAdmissionCardWireError("popup card arguments are invalid")
    if sum(len(argument) for argument in value) > _MAX_AGGREGATE_ARGUMENT_BYTES:
        raise PopupAdmissionCardWireError("popup card arguments are invalid")
    return value


def _validated(value: object) -> PopupAdmissionCardRecord:
    if not isinstance(value, PopupAdmissionCardRecord):
        raise PopupAdmissionCardWireError("popup card record type is invalid")
    if value.allowed_key_labels:
        allowed_key_labels = _key_labels(value.allowed_key_labels)
        selected_key_label = _exact_field(
            value.selected_key_label, expected=b"", label="selected key"
        )
    else:
        allowed_key_labels = ()
        selected_key_label = _exact_selected_key(value.selected_key_label)
    return PopupAdmissionCardRecord(
        request_id=_identifier(
            value.request_id, size=_REQUEST_ID_BYTES, label="request ID"
        ),
        target_boot_identity=_identifier(
            value.target_boot_identity,
            size=_BOOT_IDENTITY_BYTES,
            label="target boot identity",
        ),
        target_remaining_lifetime_ns=_lifetime(value.target_remaining_lifetime_ns),
        requester_label=_safe_label(value.requester_label, label="requester label"),
        target_label=_safe_label(value.target_label, label="target label"),
        seat_label=_safe_label(value.seat_label, label="seat label"),
        requesting_account=_exact_field(
            value.requesting_account,
            expected=b"ntw",
            label="requesting account",
        ),
        execution_account=_exact_field(
            value.execution_account,
            expected=b"root",
            label="execution account",
        ),
        selected_key_label=selected_key_label,
        key_fingerprint=_fingerprint(value.key_fingerprint),
        argv=_argv(value.argv),
        allowed_key_labels=allowed_key_labels,
    )


def _exact_selected_key(value: object) -> bytes:
    if not isinstance(value, bytes) or value not in (b"0406", b"0407", b"0408"):
        raise PopupAdmissionCardWireError("popup card selected key is invalid")
    return value


def _label_count(count: int) -> int:
    if not 1 <= count <= _MAX_KEY_LABELS:
        raise PopupAdmissionCardWireError("popup card key labels are invalid")
    return count


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def encode_popup_admission_card(value: object) -> bytes:
    """Encode one canonical PUC v1 or v2 card record without trusting UI JSON."""
    card = _validated(value)
    if card.allowed_key_labels:
        key_section = (
            _field(card.selected_key_label),
            len(card.allowed_key_labels).to_bytes(1, "big"),
            *(_field(label) for label in card.allowed_key_labels),
        )
    else:
        key_section = (_field(card.selected_key_label),)
    frame = b"".join(
        (
            _MAGIC_V2 if card.allowed_key_labels else _MAGIC,
            card.request_id,
            _field(card.target_boot_identity),
            card.target_remaining_lifetime_ns.to_bytes(8, "big"),
            _field(card.requester_label),
            _field(card.target_label),
            _field(card.seat_label),
            _field(card.requesting_account),
            _field(card.execution_account),
            *key_section,
            _field(card.key_fingerprint),
            len(card.argv).to_bytes(4, "big"),
            *(_field(argument) for argument in card.argv),
        )
    )
    return _frame(frame)


def decode_popup_admission_card(value: object) -> PopupAdmissionCardRecord:
    """Decode exactly one canonical PUC v1 or v2 card record."""
    reader = _Reader(_frame(value))
    magic = reader.take(len(_MAGIC))
    if magic not in (_MAGIC, _MAGIC_V2):
        raise PopupAdmissionCardWireError("popup card record magic is invalid")
    request_id = reader.take(_REQUEST_ID_BYTES)
    target_boot_identity = reader.field(
        maximum=_BOOT_IDENTITY_BYTES,
        label="target boot identity",
    )
    target_remaining_lifetime_ns = reader.u64()
    labels = tuple(
        reader.field(maximum=_MAX_LABEL_BYTES, label="label") for _ in range(3)
    )
    requesting_account = reader.field(
        maximum=_MAX_LABEL_BYTES, label="requesting account"
    )
    execution_account = reader.field(
        maximum=_MAX_LABEL_BYTES, label="execution account"
    )
    is_v2 = magic == _MAGIC_V2
    selected_key_label = reader.field(maximum=0 if is_v2 else 4, label="selected key")
    allowed_key_labels = (
        tuple(
            reader.field(maximum=_MAX_KEY_LABEL_BYTES, label="key label")
            for _ in range(_label_count(reader.u8()))
        )
        if is_v2
        else ()
    )
    key_fingerprint = reader.field(maximum=_FINGERPRINT_BYTES, label="fingerprint")
    count = reader.u32()
    if not 1 <= count <= _MAX_ARGUMENTS:
        raise PopupAdmissionCardWireError("popup card argument count is invalid")
    argv = tuple(
        reader.field(maximum=_MAX_ARGUMENT_BYTES, label="argument")
        for _ in range(count)
    )
    if not reader.done():
        raise PopupAdmissionCardWireError("popup card record has trailing bytes")
    decoded = PopupAdmissionCardRecord(
        request_id=request_id,
        target_boot_identity=target_boot_identity,
        target_remaining_lifetime_ns=target_remaining_lifetime_ns,
        requester_label=labels[0],
        target_label=labels[1],
        seat_label=labels[2],
        requesting_account=requesting_account,
        execution_account=execution_account,
        selected_key_label=selected_key_label,
        key_fingerprint=key_fingerprint,
        argv=argv,
        allowed_key_labels=allowed_key_labels,
    )
    canonical = encode_popup_admission_card(decoded)
    if canonical != value:
        raise PopupAdmissionCardWireError("popup card record is noncanonical")
    return decoded


def popup_admission_card_digest(value: object) -> bytes:
    """Return the SHA-256 PUC digest carried by the signed PUA admission."""
    return hashlib.sha256(encode_popup_admission_card(value)).digest()
