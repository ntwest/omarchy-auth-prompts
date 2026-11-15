"""Fail-closed contracts for the inactive root popup admission verifier."""

from __future__ import annotations

from dataclasses import dataclass, replace

import privilege_popup_admission_wire as admission_wire
import privilege_popup_card_wire as card_wire
import privilege_popup_verifier as verifier
import pytest
from privilege_protocol import BrokerPurpose, PublicKey, VerifiedBrokerRecord


@dataclass
class _Receiver:
    accepted: bool = True
    calls: int = 0

    def matches(
        self,
        *,
        socket_address: bytes,
        uid: int,
        pid: int,
        start_identity: int,
    ) -> bool:
        self.calls += 1
        return (
            self.accepted
            and socket_address == b"\0omarchy-privilege-root-reply"
            and uid == 0
            and pid == 123
            and start_identity == 456
        )


@dataclass
class _NativeVerifier:
    record: bytes
    key: PublicKey
    now: list[int]
    advance_to: int | None = None
    calls: int = 0

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        self.calls += 1
        if self.advance_to is not None:
            self.now[0] = self.advance_to
        if (
            record != self.record
            or signature != b"signature"
            or key != self.key
            or purpose is not BrokerPurpose.POPUP_ADMISSION
        ):
            raise ValueError("unexpected verifier call")
        return VerifiedBrokerRecord(
            record=record,
            key=key,
            purpose=BrokerPurpose.POPUP_ADMISSION,
        )


def _card() -> card_wire.PopupAdmissionCardRecord:
    return card_wire.PopupAdmissionCardRecord(
        request_id=b"\x01" * 16,
        target_boot_identity=b"\x02" * 32,
        target_remaining_lifetime_ns=120_000_000_000,
        requester_label=b"omarchy-main",
        target_label=b"omarchy-basement",
        seat_label=b"omarchy-legion-laptop",
        requesting_account=b"ntw",
        execution_account=b"root",
        selected_key_label=b"0406",
        key_fingerprint=b"SHA256:" + b"A" * 43,
        argv=(b"/usr/bin/id", b"--user"),
    )


def _expectation() -> verifier.PopupAdmissionExpectation:
    return verifier.PopupAdmissionExpectation(
        request_id=b"\x01" * 16,
        request_key=b"a" * 32,
        target_challenge_digest=b"\x03" * 32,
        issuer_broker=PublicKey(b"issuer-broker-key"),
        issuer_boot_identity=b"\x04" * 32,
        approval_seat=PublicKey(b"seat-broker-key"),
        selected_key_label=b"0406",
        selected_key_fingerprint=b"SHA256:" + b"A" * 43,
    )


def _record(
    card: card_wire.PopupAdmissionCardRecord,
) -> admission_wire.PopupAdmissionRecord:
    expectation = _expectation()
    return admission_wire.PopupAdmissionRecord(
        request_id=expectation.request_id,
        request_key=expectation.request_key,
        target_challenge_digest=expectation.target_challenge_digest,
        displayed_card_digest=card_wire.popup_admission_card_digest(card),
        reply_socket_address=b"\0omarchy-privilege-root-reply",
        reply_server_uid=0,
        reply_server_pid=123,
        reply_server_start=456,
        issued_at_ns=1_000,
        admission_open_expires_at_ns=2_000,
        reply_expires_at_ns=120_000_001_000,
        issuer_broker=expectation.issuer_broker.value,
        issuer_boot_identity=expectation.issuer_boot_identity,
        approval_seat=expectation.approval_seat.value,
        selected_key_fingerprint=expectation.selected_key_fingerprint,
        one_use_nonce=b"\x05" * 32,
    )


def _verified(
    *,
    record: admission_wire.PopupAdmissionRecord | None = None,
    card: card_wire.PopupAdmissionCardRecord | None = None,
    now: list[int] | None = None,
    receiver: _Receiver | None = None,
    advance_to: int | None = None,
) -> tuple[
    verifier.PopupAdmissionVerifier, verifier.PopupAdmissionEnvelope, _NativeVerifier
]:
    current_card = _card() if card is None else card
    current_record = _record(current_card) if record is None else record
    encoded = admission_wire.encode_popup_admission(current_record)
    current_now = [1_500] if now is None else now
    native = _NativeVerifier(
        record=encoded,
        key=_expectation().issuer_broker,
        now=current_now,
        advance_to=advance_to,
    )
    checked = verifier.PopupAdmissionVerifier(
        expectation=_expectation(),
        receiver_identity=_Receiver() if receiver is None else receiver,
        monotonic_nanoseconds=lambda: current_now[0],
        native_verify=native,
    )
    envelope = verifier.PopupAdmissionEnvelope(
        admission_record=encoded,
        signature=b"signature",
        card_record=card_wire.encode_popup_admission_card(current_card),
    )
    return checked, envelope, native


def test_verifier_returns_only_a_complete_enrolled_root_bound_admission() -> None:
    checked, envelope, native = _verified()

    approved = checked.verify(envelope)

    assert approved.admission.reply_server_uid == 0
    assert approved.card.selected_key_label == b"0406"
    assert native.calls == 1


@pytest.mark.parametrize(
    "record",
    [
        replace(_record(_card()), target_challenge_digest=b"\x06" * 32),
        replace(_record(_card()), request_key=b"b" * 32),
        replace(_record(_card()), reply_server_start=457),
    ],
)
def test_verifier_refuses_changed_route_or_root_receiver_binding(
    record: admission_wire.PopupAdmissionRecord,
) -> None:
    checked, envelope, native = _verified(record=record)

    with pytest.raises(verifier.PopupAdmissionVerificationError):
        checked.verify(envelope)

    assert native.calls == 0


@pytest.mark.parametrize(
    "card",
    [
        replace(_card(), request_id=b"\x07" * 16),
        replace(_card(), selected_key_label=b"0407"),
    ],
)
def test_verifier_refuses_changed_card_binding(
    card: card_wire.PopupAdmissionCardRecord,
) -> None:
    record = _record(card)
    checked, envelope, native = _verified(record=record, card=card)

    with pytest.raises(verifier.PopupAdmissionVerificationError):
        checked.verify(envelope)

    assert native.calls == 0


def test_verifier_refuses_unavailable_root_listener_before_signature() -> None:
    receiver = _Receiver(accepted=False)
    checked, envelope, native = _verified(receiver=receiver)

    with pytest.raises(verifier.PopupAdmissionVerificationError, match="endpoint"):
        checked.verify(envelope)

    assert receiver.calls == 1
    assert native.calls == 0


def test_verifier_refuses_admission_open_expiry_before_and_after_native_verification() -> (
    None
):
    before, before_envelope, before_native = _verified(now=[2_000])
    after, after_envelope, after_native = _verified(advance_to=2_000)

    with pytest.raises(verifier.PopupAdmissionVerificationError, match="expired"):
        before.verify(before_envelope)
    with pytest.raises(verifier.PopupAdmissionVerificationError, match="expired"):
        after.verify(after_envelope)

    assert before_native.calls == 0
    assert after_native.calls == 1


def test_verifier_refuses_a_reply_deadline_past_the_signed_target_lifetime() -> None:
    record = replace(_record(_card()), reply_expires_at_ns=120_000_001_001)
    checked, envelope, native = _verified(record=record)

    with pytest.raises(verifier.PopupAdmissionVerificationError, match="enrollment"):
        checked.verify(envelope)

    assert native.calls == 0


def test_verifier_rejects_json_like_readiness_claims_and_substituted_native_output() -> (
    None
):
    checked, envelope, _ = _verified()

    with pytest.raises(verifier.PopupAdmissionVerificationError):
        checked.verify({"verified": True, "ready": True})

    class _SubstitutingVerifier:
        def __call__(
            self,
            record: bytes,
            signature: bytes,
            key: PublicKey,
            purpose: BrokerPurpose,
        ) -> VerifiedBrokerRecord:
            return VerifiedBrokerRecord(
                record=b"substituted",
                key=key,
                purpose=purpose,
            )

    unsafe = verifier.PopupAdmissionVerifier(
        expectation=_expectation(),
        receiver_identity=_Receiver(),
        monotonic_nanoseconds=lambda: 1_500,
        native_verify=_SubstitutingVerifier(),
    )
    with pytest.raises(verifier.PopupAdmissionVerificationError, match="substituted"):
        unsafe.verify(envelope)


_V4_LABELS = (b"0406", b"0407")
_V4_FINGERPRINT = b"SHA256:8IgzCJDZBBDrOI47fxzdSRuueyfmy8iLZxGg+FSuGos"


def _v4_expectation(
    labels: tuple[bytes, ...] = _V4_LABELS,
) -> verifier.PopupAdmissionExpectation:
    return replace(
        _expectation(),
        selected_key_label=b"",
        selected_key_fingerprint=_V4_FINGERPRINT,
        allowed_key_labels=labels,
    )


def _v4_check(
    expectation: verifier.PopupAdmissionExpectation,
) -> verifier.VerifiedPopupAdmission:
    card = replace(
        _card(),
        selected_key_label=b"",
        key_fingerprint=_V4_FINGERPRINT,
        allowed_key_labels=_V4_LABELS,
    )
    record = replace(_record(card), selected_key_fingerprint=_V4_FINGERPRINT)
    encoded = admission_wire.encode_popup_admission(record)
    now = [1_500]
    checked = verifier.PopupAdmissionVerifier(
        expectation=expectation,
        receiver_identity=_Receiver(),
        monotonic_nanoseconds=lambda: now[0],
        native_verify=_NativeVerifier(
            record=encoded, key=expectation.issuer_broker, now=now, advance_to=None
        ),
    )
    return checked.verify(
        verifier.PopupAdmissionEnvelope(
            admission_record=encoded,
            signature=b"signature",
            card_record=card_wire.encode_popup_admission_card(card),
        )
    )


def test_v4_expectation_requires_same_label_list() -> None:
    approved = _v4_check(_v4_expectation())
    assert approved.card.allowed_key_labels == _V4_LABELS

    for other in ((b"0407", b"0406"), (b"0406",), (b"0406", b"0407", b"0408")):
        with pytest.raises(verifier.PopupAdmissionVerificationError):
            _v4_check(_v4_expectation(other))
    with pytest.raises(verifier.PopupAdmissionVerificationError):
        _v4_check(
            replace(
                _v4_expectation(), allowed_key_labels=(), selected_key_label=b"0406"
            )
        )


@pytest.mark.parametrize(
    "bad",
    [
        {"selected_key_label": b"0406"},
        {"allowed_key_labels": (b"04.06",)},
        {"allowed_key_labels": (b"0406", b"0406")},
        {"allowed_key_labels": tuple(b"k%d" % n for n in range(9))},
    ],
)
def test_v4_expectation_refuses_inconsistent_labels(bad: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="invalid popup admission expectation"):
        replace(_v4_expectation(), **bad)
