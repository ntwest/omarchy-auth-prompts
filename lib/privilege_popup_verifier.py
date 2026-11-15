"""Fail-closed verification of one root-signed privilege popup admission.

This module is the core for the fixed installed popup verifier. It accepts raw
PUA and PUC bytes, never JSON readiness flags, and delegates the detached
broker signature check to the pinned native verifier.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_popup_admission_wire import (
    PopupAdmissionRecord,
    PopupAdmissionWireError,
    decode_popup_admission,
)
from privilege_popup_card_wire import (
    PopupAdmissionCardRecord,
    PopupAdmissionCardWireError,
    decode_popup_admission_card,
    popup_admission_card_digest,
    valid_key_label,
)
from privilege_protocol import (
    BrokerPurpose,
    CryptoError,
    PublicKey,
    VerifiedBrokerRecord,
    verify_broker_record,
)

if TYPE_CHECKING:
    from collections.abc import Callable


class PopupAdmissionVerificationError(ValueError):
    """A popup admission cannot safely enable PIN input."""


class BrokerRecordVerifier(Protocol):
    """The fixed native detached-signature verification boundary."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        """Return the same canonical record only after native verification."""
        raise NotImplementedError


class RootReceiverIdentity(Protocol):
    """Check the currently live root-owned listener before UI admission."""

    def matches(
        self,
        *,
        socket_address: bytes,
        uid: int,
        pid: int,
        start_identity: int,
    ) -> bool:
        """Return true only for the root listener described by the PUA."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class PopupAdmissionEnvelope:
    """Raw untrusted signed PUA and PUC records supplied to the verifier."""

    admission_record: bytes
    signature: bytes
    card_record: bytes


def valid_label_choice(selected: bytes, allowed: tuple[bytes, ...]) -> bool:
    """A legacy expectation names an enrolled key; V4 lists choices with none selected."""
    if not allowed:
        return selected in (b"0406", b"0407", b"0408")
    return (
        selected == b""
        and len(allowed) <= 8
        and len(set(allowed)) == len(allowed)
        and all(valid_key_label(label) for label in allowed)
    )


@dataclass(frozen=True, slots=True)
class PopupAdmissionExpectation:
    """Root-enrolled immutable bindings for one popup admission request."""

    request_id: bytes
    request_key: bytes
    target_challenge_digest: bytes
    issuer_broker: PublicKey
    issuer_boot_identity: bytes
    approval_seat: PublicKey
    selected_key_label: bytes
    selected_key_fingerprint: bytes
    allowed_key_labels: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if (
            not valid_label_choice(self.selected_key_label, self.allowed_key_labels)
            or len(self.request_id) != 16
            or not any(self.request_id)
            or not self.request_key
            or len(self.request_key) > 64
            or len(self.target_challenge_digest) != 32
            or not self.issuer_broker.value
            or len(self.issuer_boot_identity) != 32
            or not self.approval_seat.value
            or len(self.selected_key_fingerprint) != 50
        ):
            raise ValueError("invalid popup admission expectation")


@dataclass(frozen=True, slots=True)
class VerifiedPopupAdmission:
    """A fully bound card that the shell may render before requesting a PIN."""

    admission: PopupAdmissionRecord
    card: PopupAdmissionCardRecord


@final
class PopupAdmissionVerifier:
    """Verify all PUA and PUC bindings before a caller can show PIN input."""

    def __init__(
        self,
        *,
        expectation: PopupAdmissionExpectation,
        receiver_identity: RootReceiverIdentity,
        monotonic_nanoseconds: Callable[[], int],
        native_verify: BrokerRecordVerifier = verify_broker_record,
    ) -> None:
        self._expectation = expectation
        self._receiver_identity = receiver_identity
        self._monotonic_nanoseconds = monotonic_nanoseconds
        self._native_verify = native_verify

    def verify(self, envelope: object) -> VerifiedPopupAdmission:
        """Return a card only after complete signature, time, and live-endpoint checks."""
        if (
            not isinstance(envelope, PopupAdmissionEnvelope)
            or not 0 < len(envelope.signature) <= 65_536
        ):
            raise PopupAdmissionVerificationError("popup admission envelope is invalid")
        try:
            admission = decode_popup_admission(envelope.admission_record)
            card = decode_popup_admission_card(envelope.card_record)
            self._check_bindings(admission, card)
            self._check_admission_open_deadline(admission)
            if not self._receiver_identity.matches(
                socket_address=admission.reply_socket_address,
                uid=admission.reply_server_uid,
                pid=admission.reply_server_pid,
                start_identity=admission.reply_server_start,
            ):
                raise PopupAdmissionVerificationError(
                    "root popup reply endpoint is unavailable"
                )
            verified = self._native_verify(
                envelope.admission_record,
                envelope.signature,
                self._expectation.issuer_broker,
                BrokerPurpose.POPUP_ADMISSION,
            )
            if (
                verified.key != self._expectation.issuer_broker
                or verified.purpose is not BrokerPurpose.POPUP_ADMISSION
                or verified.record != envelope.admission_record
            ):
                raise PopupAdmissionVerificationError(
                    "native verifier returned substituted popup admission data"
                )
            self._check_admission_open_deadline(admission)
        except (
            CryptoError,
            PopupAdmissionCardWireError,
            PopupAdmissionWireError,
            OSError,
            ValueError,
        ) as error:
            if isinstance(error, PopupAdmissionVerificationError):
                raise
            raise PopupAdmissionVerificationError(
                "popup admission verification failed"
            ) from error
        return VerifiedPopupAdmission(admission=admission, card=card)

    def _check_bindings(
        self,
        admission: PopupAdmissionRecord,
        card: PopupAdmissionCardRecord,
    ) -> None:
        expectation = self._expectation
        if (
            admission.request_id != expectation.request_id
            or admission.request_key != expectation.request_key
            or admission.target_challenge_digest != expectation.target_challenge_digest
            or admission.issuer_broker != expectation.issuer_broker.value
            or admission.issuer_boot_identity != expectation.issuer_boot_identity
            or admission.approval_seat != expectation.approval_seat.value
            or admission.selected_key_fingerprint
            != expectation.selected_key_fingerprint
            or card.request_id != expectation.request_id
            or card.selected_key_label != expectation.selected_key_label
            or card.allowed_key_labels != expectation.allowed_key_labels
            or card.key_fingerprint != expectation.selected_key_fingerprint
            or admission.displayed_card_digest != popup_admission_card_digest(card)
            or admission.reply_expires_at_ns - admission.issued_at_ns
            > card.target_remaining_lifetime_ns
        ):
            raise PopupAdmissionVerificationError(
                "popup admission fields do not match enrollment"
            )

    def _check_admission_open_deadline(self, admission: PopupAdmissionRecord) -> None:
        now = self._monotonic_nanoseconds()
        if (
            type(now) is not int
            or now < admission.issued_at_ns
            or now >= admission.admission_open_expires_at_ns
        ):
            raise PopupAdmissionVerificationError("popup admission opening expired")
