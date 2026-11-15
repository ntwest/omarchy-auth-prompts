"""Fixed-stdio boundary for the root-signed privilege popup verifier.

The installed executable accepts one canonical ASCII envelope on standard
input.  It turns that envelope into an open-card JSON value only after the
root-owned verifier core has checked every signed binding.  It never accepts
PIN data or caller-supplied readiness flags.
"""

from __future__ import annotations

import base64
import json
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO, Protocol, final

from privilege_popup_context_socket import PopupContextSocketClient
from privilege_popup_verifier import (
    PopupAdmissionEnvelope,
    PopupAdmissionVerificationError,
    PopupAdmissionVerifier,
    VerifiedPopupAdmission,
)
from privilege_protocol import verify_broker_record

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_popup_context_socket import PopupVerifierContext


_MAX_INPUT_BYTES = 262_144
_MAX_OUTPUT_BYTES = 262_144
_MAX_REQUEST_KEY_BYTES = 32
_MAX_REPLY_LIFETIME_NS = 600_000_000_000
_HEX = frozenset(b"0123456789abcdef")


class PopupVerifierEntryError(ValueError):
    """The fixed verifier cannot safely parse or normalize its one request."""


class InstalledPopupVerifier(Protocol):
    """Supply the root-configured verifier only after its installation checks pass."""

    def load(self, envelope: PopupAdmissionEnvelope) -> PopupAdmissionVerifier:
        """Return the verifier bound to this exact root admission, or refuse."""
        raise NotImplementedError


class PopupContextProvider(Protocol):
    """Read one root-derived verifier context for one exact raw envelope."""

    def context(self, envelope: PopupAdmissionEnvelope) -> PopupVerifierContext:
        """Return a context the root socket bound to this exact signed admission."""
        raise NotImplementedError


@final
class ContextInstalledPopupVerifier:
    """Build one verifier from the fixed root-owned context socket.

    The context client fixes the socket path and validates its root peer.  The
    returned expectation is then checked again against the same raw PUA and PUC
    by :class:`PopupAdmissionVerifier`; neither the shell nor this executable
    can select a broker pin, receiver, or verification key.
    """

    def __init__(
        self,
        *,
        context_client: PopupContextProvider | None = None,
        monotonic_nanoseconds: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        self._context_client = (
            PopupContextSocketClient() if context_client is None else context_client
        )
        self._monotonic_nanoseconds = monotonic_nanoseconds

    def load(self, envelope: PopupAdmissionEnvelope) -> PopupAdmissionVerifier:
        """Construct a verifier only from the fixed socket's live root context."""
        context = self._context_client.context(envelope)
        return PopupAdmissionVerifier(
            expectation=context.expectation,
            receiver_identity=context.receiver,
            monotonic_nanoseconds=self._monotonic_nanoseconds,
            native_verify=verify_broker_record,
        )


@final
class UnavailableInstalledPopupVerifier:
    """Keep the entrypoint closed until a root-owned seat service is installed."""

    def load(self, envelope: PopupAdmissionEnvelope) -> PopupAdmissionVerifier:
        """Refuse because the inactive release has no installed root verifier."""
        del envelope
        raise PopupVerifierEntryError("root popup verifier is unavailable")


@dataclass(frozen=True, slots=True)
class _RawEnvelope:
    """The three binary records allowed in the untrusted standard-input frame."""

    admission_record: bytes
    signature: bytes
    card_record: bytes


@dataclass(frozen=True, slots=True)
class _JsonObject:
    """A duplicate-rejecting JSON object with typed values."""

    values: dict[str, object]

    @classmethod
    def from_pairs(cls, pairs: list[tuple[str, object]]) -> _JsonObject:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise PopupVerifierEntryError(
                    "popup verifier input has duplicate fields"
                )
            value[key] = item
        return cls(values=value)


def _canonical_json(value: _JsonObject) -> str:
    return json.dumps(value.values, ensure_ascii=True, separators=(",", ":"))


def _input_object(text: str) -> _JsonObject:
    try:
        decoded: object = json.loads(text, object_pairs_hook=_JsonObject.from_pairs)
    except json.JSONDecodeError as error:
        raise PopupVerifierEntryError("popup verifier input is invalid") from error
    if not isinstance(decoded, _JsonObject):
        raise PopupVerifierEntryError("popup verifier input is invalid")
    return decoded


def _require_fields(value: _JsonObject) -> dict[str, object]:
    expected = {"admissionRecord", "signature", "cardRecord"}
    if set(value.values) != expected:
        raise PopupVerifierEntryError("popup verifier input has unexpected fields")
    return value.values


def _decode_base64(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > maximum * 2:
        raise PopupVerifierEntryError(f"popup verifier {label} is invalid")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as error:
        raise PopupVerifierEntryError(f"popup verifier {label} is invalid") from error
    if not 0 < len(decoded) <= maximum:
        raise PopupVerifierEntryError(f"popup verifier {label} is invalid")
    return decoded


def decode_raw_envelope(value: object) -> PopupAdmissionEnvelope:
    """Decode one exact ASCII JSON input frame without readiness fields."""
    if not isinstance(value, bytes) or not 0 < len(value) <= _MAX_INPUT_BYTES:
        raise PopupVerifierEntryError("popup verifier input length is invalid")
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise PopupVerifierEntryError("popup verifier input is invalid") from error
    decoded = _input_object(text)
    fields = _require_fields(decoded)
    if any(not isinstance(item, str) for item in fields.values()):
        raise PopupVerifierEntryError("popup verifier input has unexpected fields")
    canonical = _canonical_json(decoded)
    if canonical != text:
        raise PopupVerifierEntryError("popup verifier input is noncanonical")
    raw = _RawEnvelope(
        admission_record=_decode_base64(
            fields["admissionRecord"], label="admission record", maximum=65_536
        ),
        signature=_decode_base64(
            fields["signature"], label="signature", maximum=65_536
        ),
        card_record=_decode_base64(
            fields["cardRecord"], label="card record", maximum=65_536
        ),
    )
    return PopupAdmissionEnvelope(
        admission_record=raw.admission_record,
        signature=raw.signature,
        card_record=raw.card_record,
    )


def _text(value: bytes, *, label: str) -> str:
    try:
        decoded = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise PopupVerifierEntryError(f"popup verifier {label} is invalid") from error
    if not decoded:
        raise PopupVerifierEntryError(f"popup verifier {label} is invalid")
    return decoded


def _request_key(value: bytes) -> str:
    if len(value) != _MAX_REQUEST_KEY_BYTES or any(byte not in _HEX for byte in value):
        raise PopupVerifierEntryError("popup verifier request key is invalid")
    return value.decode("ascii")


def _reply_socket(value: bytes) -> str:
    address = _text(value[1:], label="reply socket")
    if (
        not address.startswith("omarchy-privilege-")
        or len(address) > 106
        or any(
            not (character.isascii() and (character.isalnum() or character in "-_"))
            for character in address
        )
    ):
        raise PopupVerifierEntryError("popup verifier reply socket is invalid")
    return "@" + address


def normalized_open_envelope(
    verified: VerifiedPopupAdmission,
    *,
    now_monotonic_ns: int,
    now_epoch_ms: int,
) -> str:
    """Render the one canonical ASCII JSON envelope the shell may accept."""
    if type(now_monotonic_ns) is not int or type(now_epoch_ms) is not int:
        raise PopupVerifierEntryError("popup verifier clock is invalid")
    admission = verified.admission
    card = verified.card
    reply_remaining_ns = admission.reply_expires_at_ns - now_monotonic_ns
    target_remaining_ns = card.target_remaining_lifetime_ns
    if (
        not 0 < reply_remaining_ns <= _MAX_REPLY_LIFETIME_NS
        or not 0 < target_remaining_ns <= _MAX_REPLY_LIFETIME_NS
        or reply_remaining_ns > target_remaining_ns
    ):
        raise PopupVerifierEntryError("popup verifier reply deadline is invalid")
    reply_remaining_ms = reply_remaining_ns // 1_000_000
    reply_seconds = reply_remaining_ns // 1_000_000_000
    if reply_remaining_ms <= 0 or reply_seconds <= 0:
        raise PopupVerifierEntryError("popup verifier reply deadline is too near")
    if not 0 < now_epoch_ms <= (1 << 53) - 1 - reply_remaining_ms:
        raise PopupVerifierEntryError("popup verifier clock is invalid")
    request_id = card.request_id.hex()
    request_key = _request_key(admission.request_key)
    requester = _text(card.requester_label, label="requester")
    target = _text(card.target_label, label="target")
    seat = _text(card.seat_label, label="seat")
    selected_key = (
        ""
        if card.allowed_key_labels
        else _text(card.selected_key_label, label="selected key")
    )
    fingerprint = _text(card.key_fingerprint, label="key fingerprint")
    output: dict[str, object] = {
        "action": "open",
        "admission": {
            "version": 1,
            "requestId": request_id,
            "nonce": admission.one_use_nonce.hex(),
        },
        "card": {
            "capability": {
                "version": 3,
                "completeContext": True,
                "requestCleanup": True,
                "combinedApproval": True,
                "boundInvocation": True,
                "boundReplySocket": True,
                "signedEnvelope": True,
                "ready": True,
            },
            "verified": True,
            "phase": "approval",
            "requestId": request_id,
            "requester": requester,
            "target": target,
            "seat": seat,
            "requesterUser": "ntw",
            "executionUser": "root",
            "keyLabel": selected_key,
            **(
                {
                    "keyLabels": [
                        _text(label, label="key label")
                        for label in card.allowed_key_labels
                    ]
                }
                if card.allowed_key_labels
                else {}
            ),
            "keyFingerprint": fingerprint,
            "expiresInSeconds": reply_seconds,
            "expiresLabel": f"within {reply_seconds} seconds",
            "argv": [list(argument) for argument in card.argv],
            "preview": False,
        },
        "deadlineEpochMs": now_epoch_ms + reply_remaining_ms,
        "replyDeadlineEpochMs": now_epoch_ms + reply_remaining_ms,
        "reply": _reply_socket(admission.reply_socket_address),
        "replyServerUid": admission.reply_server_uid,
        "replyServerPid": admission.reply_server_pid,
        "replyServerStart": admission.reply_server_start,
        "requestId": request_id,
        "requestKey": request_key,
    }
    encoded = json.dumps(output, ensure_ascii=True, separators=(",", ":"))
    if len(encoded.encode("ascii")) > _MAX_OUTPUT_BYTES:
        raise PopupVerifierEntryError("popup verifier output is too large")
    return encoded


@final
class PopupVerifierEntrypoint:
    """Verify one input frame and produce one shell-normalized open envelope."""

    def __init__(
        self,
        *,
        verifier: PopupAdmissionVerifier,
        monotonic_nanoseconds: Callable[[], int],
        epoch_milliseconds: Callable[[], int],
    ) -> None:
        self._verifier = verifier
        self._monotonic_nanoseconds = monotonic_nanoseconds
        self._epoch_milliseconds = epoch_milliseconds

    def verify_raw(self, raw: object) -> str:
        """Refuse untrusted data unless all signed fields and clocks match."""
        envelope = decode_raw_envelope(raw)
        return self.verify_envelope(envelope)

    def verify_envelope(self, envelope: PopupAdmissionEnvelope) -> str:
        """Render one already decoded envelope after root context binding."""
        verified = self._verifier.verify(envelope)
        return normalized_open_envelope(
            verified,
            now_epoch_ms=self._epoch_milliseconds(),
            now_monotonic_ns=self._monotonic_nanoseconds(),
        )


def run_once(
    stream: BinaryIO,
    output: BinaryIO,
    *,
    installed: InstalledPopupVerifier,
    monotonic_nanoseconds: Callable[[], int],
    epoch_milliseconds: Callable[[], int],
) -> int:
    """Read one bounded frame and write one normalized frame, or write nothing."""
    raw = stream.read(_MAX_INPUT_BYTES + 1)
    if len(raw) > _MAX_INPUT_BYTES:
        return 1
    try:
        envelope = decode_raw_envelope(raw)
        verifier = installed.load(envelope)
        result = PopupVerifierEntrypoint(
            verifier=verifier,
            monotonic_nanoseconds=monotonic_nanoseconds,
            epoch_milliseconds=epoch_milliseconds,
        ).verify_envelope(envelope)
        output.write(result.encode("ascii"))
        output.flush()
    except (
        OSError,
        PopupAdmissionVerificationError,
        PopupVerifierEntryError,
        ValueError,
    ):
        return 1
    return 0


def _epoch_milliseconds() -> int:
    return time.time_ns() // 1_000_000


def main() -> int:
    """Run the fixed verifier, which refuses while its root seat service is absent."""
    if len(sys.argv) != 1:
        return 1
    return run_once(
        sys.stdin.buffer,
        sys.stdout.buffer,
        installed=ContextInstalledPopupVerifier(),
        monotonic_nanoseconds=time.monotonic_ns,
        epoch_milliseconds=_epoch_milliseconds,
    )
