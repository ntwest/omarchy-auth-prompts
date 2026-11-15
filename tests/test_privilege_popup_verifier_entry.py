"""Contracts for the fixed stdio privilege-popup verifier entrypoint."""

from __future__ import annotations

import base64
import io
import json
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TypeGuard

import privilege_popup_admission_wire as admission_wire
import privilege_popup_card_wire as card_wire
import privilege_popup_context_socket as context_socket
import privilege_popup_verifier as verifier_core
import privilege_popup_verifier_entry as entry
import pytest
from privilege_protocol import BrokerPurpose, PublicKey, VerifiedBrokerRecord


@dataclass
class _Receiver:
    """Fixture for the live root listener identity check."""

    accepted: bool = True

    def matches(
        self,
        *,
        socket_address: bytes,
        uid: int,
        pid: int,
        start_identity: int,
    ) -> bool:
        return (
            self.accepted
            and socket_address == b"\0omarchy-privilege-root-123"
            and uid == 0
            and pid == 123
            and start_identity == 456
        )


@dataclass
class _NativeVerifier:
    """Fixture for the fixed native broker-signature verifier."""

    expected_record: bytes
    expected_key: PublicKey

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        if (
            record != self.expected_record
            or signature != b"signature"
            or key != self.expected_key
            or purpose is not BrokerPurpose.POPUP_ADMISSION
        ):
            raise ValueError("unexpected native verification request")
        return VerifiedBrokerRecord(record=record, key=key, purpose=purpose)


class _RejectingNativeVerifier:
    """Fixture for a failed detached signature check."""

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        del record, signature, key, purpose
        raise ValueError("signature rejected")


@dataclass
class _Installed:
    """Fixture for a checked, installed root verifier."""

    verifier: verifier_core.PopupAdmissionVerifier
    seen: verifier_core.PopupAdmissionEnvelope | None = None

    def load(
        self, envelope: verifier_core.PopupAdmissionEnvelope
    ) -> verifier_core.PopupAdmissionVerifier:
        self.seen = envelope
        return self.verifier


@dataclass
class _ContextClient:
    """Fixture for the fixed root context socket client."""

    value: context_socket.PopupVerifierContext | Exception
    seen: verifier_core.PopupAdmissionEnvelope | None = None

    def context(
        self, envelope: verifier_core.PopupAdmissionEnvelope
    ) -> context_socket.PopupVerifierContext:
        self.seen = envelope
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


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


def _expectation() -> verifier_core.PopupAdmissionExpectation:
    return verifier_core.PopupAdmissionExpectation(
        request_id=b"\x01" * 16,
        request_key=b"a" * 32,
        target_challenge_digest=b"\x03" * 32,
        issuer_broker=PublicKey(b"issuer-broker-key"),
        issuer_boot_identity=b"\x04" * 32,
        approval_seat=PublicKey(b"seat-broker-key"),
        selected_key_label=b"0406",
        selected_key_fingerprint=b"SHA256:" + b"A" * 43,
    )


def _admission(
    card: card_wire.PopupAdmissionCardRecord,
) -> admission_wire.PopupAdmissionRecord:
    expectation = _expectation()
    return admission_wire.PopupAdmissionRecord(
        request_id=expectation.request_id,
        request_key=expectation.request_key,
        target_challenge_digest=expectation.target_challenge_digest,
        displayed_card_digest=card_wire.popup_admission_card_digest(card),
        reply_socket_address=b"\0omarchy-privilege-root-123",
        reply_server_uid=0,
        reply_server_pid=123,
        reply_server_start=456,
        issued_at_ns=1_000,
        admission_open_expires_at_ns=2_000_000,
        reply_expires_at_ns=90_001_000_000,
        issuer_broker=expectation.issuer_broker.value,
        issuer_boot_identity=expectation.issuer_boot_identity,
        approval_seat=expectation.approval_seat.value,
        selected_key_fingerprint=expectation.selected_key_fingerprint,
        one_use_nonce=b"\x05" * 32,
    )


def _raw_frame() -> bytes:
    card = _card()
    record = admission_wire.encode_popup_admission(_admission(card))
    document: dict[str, str] = {
        "admissionRecord": base64.b64encode(record).decode("ascii"),
        "signature": base64.b64encode(b"signature").decode("ascii"),
        "cardRecord": base64.b64encode(
            card_wire.encode_popup_admission_card(card)
        ).decode("ascii"),
    }
    return json.dumps(document, separators=(",", ":")).encode("ascii")


def _entry(
    *, receiver: _Receiver | None = None
) -> tuple[entry.PopupVerifierEntrypoint, verifier_core.PopupAdmissionVerifier]:
    raw = _raw_frame()
    decoded = entry.decode_raw_envelope(raw)
    checked = verifier_core.PopupAdmissionVerifier(
        expectation=_expectation(),
        receiver_identity=_Receiver() if receiver is None else receiver,
        monotonic_nanoseconds=lambda: 1_000_000,
        native_verify=_NativeVerifier(
            expected_record=decoded.admission_record,
            expected_key=_expectation().issuer_broker,
        ),
    )
    return (
        entry.PopupVerifierEntrypoint(
            verifier=checked,
            monotonic_nanoseconds=lambda: 1_000_000,
            epoch_milliseconds=lambda: 10_000,
        ),
        checked,
    )


def _context() -> context_socket.PopupVerifierContext:
    return context_socket.PopupVerifierContext(
        expectation=_expectation(),
        receiver=context_socket.RootPopupReceiver(
            socket_address=b"\0omarchy-privilege-root-123",
            uid=0,
            pid=123,
            start_identity=456,
        ),
    )


def test_entrypoint_normalizes_only_one_verified_root_bound_open_card() -> None:
    checked, _ = _entry()
    normalized = checked.verify_raw(_raw_frame())

    document = json.loads(normalized)

    assert document == {
        "action": "open",
        "admission": {
            "version": 1,
            "requestId": "01" * 16,
            "nonce": "05" * 32,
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
            "requestId": "01" * 16,
            "requester": "omarchy-main",
            "target": "omarchy-basement",
            "seat": "omarchy-legion-laptop",
            "requesterUser": "ntw",
            "executionUser": "root",
            "keyLabel": "0406",
            "keyFingerprint": "SHA256:" + "A" * 43,
            "expiresInSeconds": 90,
            "expiresLabel": "within 90 seconds",
            "argv": [list(b"/usr/bin/id"), list(b"--user")],
            "preview": False,
        },
        "deadlineEpochMs": 100_000,
        "replyDeadlineEpochMs": 100_000,
        "reply": "@omarchy-privilege-root-123",
        "replyServerUid": 0,
        "replyServerPid": 123,
        "replyServerStart": 456,
        "requestId": "01" * 16,
        "requestKey": "a" * 32,
    }
    assert json.dumps(document, separators=(",", ":")) == normalized


def test_signed_entry_result_opens_the_real_privilege_ui_model() -> None:
    checked, _ = _entry()
    normalized = checked.verify_raw(_raw_frame())
    root = Path(__file__).resolve().parent.parent
    script = (
        "const fs=require('fs');"
        "const card=require(process.argv[1]);"
        "const transport=require(process.argv[2]);"
        "const frame=fs.readFileSync(0,'utf8');"
        "process.stdout.write(transport.fromVerifiedProcess(frame,0,0,null,10000,"
        "card.validate,true).effect);"
    )
    completed = subprocess.run(
        [
            "node",
            "-e",
            script,
            str(root / "ssh-askpass/plugin/PrivilegeModel.js"),
            str(root / "ssh-askpass/privilege-plugin/TransportModel.js"),
        ],
        input=normalized,
        text=True,
        capture_output=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "open"


def test_entrypoint_uses_the_remaining_reply_lifetime_for_the_live_card() -> None:
    raw = _raw_frame()
    decoded = entry.decode_raw_envelope(raw)
    checked = verifier_core.PopupAdmissionVerifier(
        expectation=_expectation(),
        receiver_identity=_Receiver(),
        monotonic_nanoseconds=lambda: 1_000_000,
        native_verify=_NativeVerifier(
            expected_record=decoded.admission_record,
            expected_key=_expectation().issuer_broker,
        ),
    )
    delayed = entry.PopupVerifierEntrypoint(
        verifier=checked,
        monotonic_nanoseconds=lambda: 20_001_000_000,
        epoch_milliseconds=lambda: 30_000,
    )

    document = json.loads(delayed.verify_raw(raw))

    assert document["card"]["expiresInSeconds"] == 70
    assert document["card"]["expiresLabel"] == "within 70 seconds"
    assert document["deadlineEpochMs"] == 100_000
    assert document["replyDeadlineEpochMs"] == 100_000


def test_entrypoint_floors_deadlines_and_samples_epoch_first() -> None:
    raw = _raw_frame()
    decoded = entry.decode_raw_envelope(raw)
    checked = verifier_core.PopupAdmissionVerifier(
        expectation=_expectation(),
        receiver_identity=_Receiver(),
        monotonic_nanoseconds=lambda: 1_000_000,
        native_verify=_NativeVerifier(
            expected_record=decoded.admission_record,
            expected_key=_expectation().issuer_broker,
        ),
    )
    samples: list[str] = []

    def epoch_milliseconds() -> int:
        samples.append("epoch")
        return 30_000

    def monotonic_nanoseconds() -> int:
        samples.append("monotonic")
        return 20_001_999_999

    delayed = entry.PopupVerifierEntrypoint(
        verifier=checked,
        monotonic_nanoseconds=monotonic_nanoseconds,
        epoch_milliseconds=epoch_milliseconds,
    )

    document = json.loads(delayed.verify_raw(raw))

    assert samples == ["epoch", "monotonic"]
    assert document["card"]["expiresInSeconds"] == 69
    assert document["card"]["expiresLabel"] == "within 69 seconds"
    assert document["deadlineEpochMs"] == 99_999
    assert document["replyDeadlineEpochMs"] == 99_999


@pytest.mark.parametrize(
    "raw",
    [
        b'{"verified":true,"ready":true}',
        b'{"admissionRecord":"x","signature":"x","cardRecord":"x","ready":true}',
        b"{}",
        b"not-json",
        _raw_frame() + b"\n",
    ],
)
def test_entrypoint_refuses_forged_or_noncanonical_input(raw: bytes) -> None:
    with pytest.raises(entry.PopupVerifierEntryError):
        _entry()[0].verify_raw(raw)


def test_entrypoint_refuses_a_mismatched_root_receiver() -> None:
    with pytest.raises(verifier_core.PopupAdmissionVerificationError, match="endpoint"):
        _entry(receiver=_Receiver(accepted=False))[0].verify_raw(_raw_frame())


def test_run_once_writes_nothing_when_the_root_verifier_is_unavailable() -> None:
    output = io.BytesIO()

    status = entry.run_once(
        io.BytesIO(_raw_frame()),
        output,
        installed=entry.UnavailableInstalledPopupVerifier(),
        monotonic_nanoseconds=lambda: 1_000_000,
        epoch_milliseconds=lambda: 10_000,
    )

    assert status == 1
    assert output.getvalue() == b""


def test_run_once_writes_one_result_only_after_successful_verification() -> None:
    checked, installed_verifier = _entry()
    installed = _Installed(installed_verifier)
    output = io.BytesIO()

    status = entry.run_once(
        io.BytesIO(_raw_frame()),
        output,
        installed=installed,
        monotonic_nanoseconds=lambda: 1_000_000,
        epoch_milliseconds=lambda: 10_000,
    )

    assert status == 0
    assert output.getvalue() == checked.verify_raw(_raw_frame()).encode("ascii")
    assert installed.seen == entry.decode_raw_envelope(_raw_frame())


def test_context_loader_binds_the_decoded_envelope_before_native_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _raw_frame()
    decoded = entry.decode_raw_envelope(raw)
    context_client = _ContextClient(_context())
    native = _NativeVerifier(
        expected_record=decoded.admission_record,
        expected_key=_expectation().issuer_broker,
    )
    monkeypatch.setattr(entry, "verify_broker_record", native)
    installed = entry.ContextInstalledPopupVerifier(
        context_client=context_client,
        monotonic_nanoseconds=lambda: 1_000_000,
    )
    output = io.BytesIO()

    status = entry.run_once(
        io.BytesIO(raw),
        output,
        installed=installed,
        monotonic_nanoseconds=lambda: 1_000_000,
        epoch_milliseconds=lambda: 10_000,
    )

    assert status == 0
    assert context_client.seen == decoded
    assert json.loads(output.getvalue())["card"]["capability"]["ready"] is True


def test_context_loader_writes_nothing_when_the_fixed_socket_refuses() -> None:
    context_client = _ContextClient(
        context_socket.PopupContextSocketError("root service unavailable")
    )
    installed = entry.ContextInstalledPopupVerifier(
        context_client=context_client,
        monotonic_nanoseconds=lambda: 1_000_000,
    )
    output = io.BytesIO()

    status = entry.run_once(
        io.BytesIO(_raw_frame()),
        output,
        installed=installed,
        monotonic_nanoseconds=lambda: 1_000_000,
        epoch_milliseconds=lambda: 10_000,
    )

    assert status == 1
    assert output.getvalue() == b""
    assert context_client.seen == entry.decode_raw_envelope(_raw_frame())


def test_context_loader_writes_nothing_when_native_signature_check_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(entry, "verify_broker_record", _RejectingNativeVerifier())
    installed = entry.ContextInstalledPopupVerifier(
        context_client=_ContextClient(_context()),
        monotonic_nanoseconds=lambda: 1_000_000,
    )
    output = io.BytesIO()

    status = entry.run_once(
        io.BytesIO(_raw_frame()),
        output,
        installed=installed,
        monotonic_nanoseconds=lambda: 1_000_000,
        epoch_milliseconds=lambda: 10_000,
    )

    assert status == 1
    assert output.getvalue() == b""


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _object(value: object) -> dict[str, object]:
    assert _is_object(value)
    return value


def test_verifier_entry_emits_keylabels_only_for_v4() -> None:
    v4_card = replace(
        _card(),
        selected_key_label=b"",
        allowed_key_labels=(b"0406", b"0407"),
        key_fingerprint=b"SHA256:8IgzCJDZBBDrOI47fxzdSRuueyfmy8iLZxGg+FSuGos",
    )
    v2_card = _card()

    def card_json(card: card_wire.PopupAdmissionCardRecord) -> dict[str, object]:
        verified = verifier_core.VerifiedPopupAdmission(
            admission=_admission(card), card=card
        )
        document = json.loads(
            entry.normalized_open_envelope(
                verified, now_monotonic_ns=1_000_000, now_epoch_ms=10_000
            )
        )
        return _object(document["card"])

    v4 = card_json(v4_card)
    assert v4["keyLabel"] == ""
    assert v4["keyLabels"] == ["0406", "0407"]
    assert v4["keyFingerprint"] == "SHA256:8IgzCJDZBBDrOI47fxzdSRuueyfmy8iLZxGg+FSuGos"
    v2 = card_json(v2_card)
    assert v2["keyLabel"] == "0406"
    assert "keyLabels" not in v2
