"""The root seat controller composes one no-PIN hardware approval flow."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from privilege_challenge_v2 import SignedChallengeV2Envelope
from privilege_origin_v2 import OriginProofSidecar
from privilege_popup_admission_wire import (
    PopupAdmissionRecord,
    encode_popup_admission,
)
from privilege_popup_verifier_entry import decode_raw_envelope
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_for_onward_challenge,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    encode_challenge_v2,
)
from privilege_root_seat_controller import (
    RootSeatController,
    RootSeatControllerError,
)
from privilege_seat_admission_wire import (
    SeatAdmissionAdmitRequest,
    SeatAdmissionAdmitSuccess,
    SeatAdmissionApprovalSuccess,
    SeatAdmissionBeginRequest,
    SeatAdmissionBeginSuccess,
    SeatAdmissionCancelSuccess,
)
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbe,
    encode_target_admission_probe,
)
from privilege_target_exchange import SignedTargetChallenge

REQUEST_ID = b"r" * 16
ROUTE_ID = b"o" * 16
NONCE = b"n" * 32
_UI_CAPABILITY: dict[str, object] = {
    "version": 3,
    "completeContext": True,
    "requestCleanup": True,
    "combinedApproval": True,
    "boundInvocation": True,
    "boundReplySocket": True,
    "signedEnvelope": True,
    "ready": True,
}
_UI_MODEL = Path(__file__).resolve().parents[1] / "ssh-askpass/plugin/PrivilegeModel.js"


def _challenge() -> SignedTargetChallenge:
    challenge = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=REQUEST_ID,
        target_preflight_nonce=NONCE,
        broker_boot_identity=b"b" * 32,
        policy_generation=1,
        route_id=ROUTE_ID,
        approval_deadline_ns=5_000_000_000,
        requester=b"omarchy-main",
        target=b"omarchy-basement",
        seat=b"omarchy-legion-laptop",
        attested_original_caller_uid=1000,
        attested_original_caller_pid=42,
        attested_original_caller_start_identity=43,
        execution_uid=0,
        selected_key=b"0406",
        administrator_policy=b"pkexec",
        origin_proof_binding=b"d" * 32,
        invocation=Invocation(
            argv=(b"/usr/bin/id",),
            executable_path=b"/usr/bin/id",
            executable_identity=b"dev:ino:mode",
            working_directory=b"/",
            environment_policy=b"stock-pkexec-v1",
            output_machine=b"omarchy-main",
            output_uid=1000,
        ),
    )
    return SignedTargetChallenge(
        challenge=challenge,
        frame=encode_challenge_v2(challenge),
        signature=b"target-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=b"origin-record",
        origin_signature=b"origin-signature",
        origin_signer=PublicKey(b"requester-broker"),
    )


_KEY_0406 = b"SHA256:fixture-0406"
_KEY_0407 = b"SHA256:fixture-0407"


def _challenge_v4() -> SignedTargetChallenge:
    base = _challenge()
    challenge = replace(
        base.challenge,
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        selected_key=b"",
        allowed_keys=(_KEY_0406, _KEY_0407),
        hint_key=_KEY_0407,
    )
    return replace(base, challenge=challenge, frame=encode_challenge_v2(challenge))


def _admission_with(
    challenge: SignedTargetChallenge, key: bytes
) -> _Admission:
    admission = _admission(_challenge())
    admission.admitted = replace(
        admission.admitted, admission_record=_admission_record(challenge)
    )
    admission.approval_result = SeatAdmissionApprovalSuccess(
        approval_record=encode_approval_record_v2(
            approval_record_for_onward_challenge(challenge.challenge, key)
        ),
        signature=b"pap4-signature",
    )
    return admission


def _origin() -> OriginProofSidecar:
    return OriginProofSidecar(
        record=b"origin-record", signature=b"origin-signature"
    )


def _status() -> str:
    return json.dumps(_UI_CAPABILITY, separators=(",", ":"))


def _ui_model_capability() -> str:
    result = subprocess.run(
        [
            "node",
            "-e",
            "const model=require(process.argv[1]); process.stdout.write(JSON.stringify(model.CAPABILITY));",
            str(_UI_MODEL),
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _admission_record(challenge: SignedTargetChallenge) -> bytes:
    return encode_popup_admission(
        PopupAdmissionRecord(
            request_id=challenge.challenge.request_id,
            request_key=b"a" * 32,
            target_challenge_digest=hashlib.sha256(challenge.frame).digest(),
            displayed_card_digest=b"c" * 32,
            reply_socket_address=b"\0root-reply",
            reply_server_uid=0,
            reply_server_pid=77,
            reply_server_start=88,
            issued_at_ns=10_000_000_000,
            admission_open_expires_at_ns=12_000_000_000,
            reply_expires_at_ns=130_000_000_000,
            issuer_broker=b"issuer",
            issuer_boot_identity=b"i" * 32,
            approval_seat=challenge.challenge.seat,
            selected_key_fingerprint=b"SHA256:" + b"A" * 43,
            one_use_nonce=b"u" * 32,
        )
    )


@dataclass
class _Target:
    probe: SignedTargetAdmissionProbe
    error: Exception | None = None
    requests: list[tuple[SignedTargetChallenge, bytes]] = field(default_factory=list)

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        self.requests.append((challenge, seat_nonce))
        if self.error is not None:
            raise self.error
        return self.probe


@dataclass
class _Admission:
    admitted: SeatAdmissionAdmitSuccess
    approval_result: SeatAdmissionApprovalSuccess
    approval_error: BaseException | None = None
    cancel_error: Exception | None = None
    begins: list[SeatAdmissionBeginRequest] = field(default_factory=list)
    admits: list[SeatAdmissionAdmitRequest] = field(default_factory=list)
    approvals: list[bytes] = field(default_factory=list)
    cancellations: list[bytes] = field(default_factory=list)

    def begin(self, request: SeatAdmissionBeginRequest) -> SeatAdmissionBeginSuccess:
        self.begins.append(request)
        return SeatAdmissionBeginSuccess(NONCE)

    def admit(self, request: SeatAdmissionAdmitRequest) -> SeatAdmissionAdmitSuccess:
        self.admits.append(request)
        return self.admitted

    def approval(self, request_id: bytes) -> SeatAdmissionApprovalSuccess:
        self.approvals.append(request_id)
        if self.approval_error is not None:
            raise self.approval_error
        return self.approval_result

    def cancel(self, request_id: bytes) -> SeatAdmissionCancelSuccess:
        self.cancellations.append(request_id)
        if self.cancel_error is not None:
            raise self.cancel_error
        return SeatAdmissionCancelSuccess(request_id)


@dataclass
class _Shell:
    capability: str = field(default_factory=_status)
    summon_result: bool = True
    close_result: bool = True
    summoned: list[str] = field(default_factory=list)
    closed: list[tuple[str, str]] = field(default_factory=list)

    def status(self) -> str:
        return self.capability

    def summon(self, envelope: str) -> bool:
        self.summoned.append(envelope)
        return self.summon_result

    def close(self, request_id: str, request_key: str) -> bool:
        self.closed.append((request_id, request_key))
        return self.close_result


def _probe(challenge: SignedTargetChallenge) -> SignedTargetAdmissionProbe:
    return SignedTargetAdmissionProbe(
        probe=TargetAdmissionProbe(
            request_id=challenge.challenge.request_id,
            route_id=challenge.challenge.route_id,
            seat_nonce=b"s" * 32,
            challenge_digest=hashlib.sha256(challenge.frame).digest(),
            target_boot_identity=challenge.challenge.broker_boot_identity,
            remaining_lifetime_ns=1_000_000_000,
        ),
        record=b"ignored-by-controller",
        signature=b"target-probe-signature",
        signer=challenge.signer,
    )


def _admission(challenge: SignedTargetChallenge) -> _Admission:
    approval = encode_approval_record_v2(
        approval_record_v2_for_challenge(challenge.challenge)
    )
    return _Admission(
        admitted=SeatAdmissionAdmitSuccess(
            admission_record=_admission_record(challenge),
            admission_signature=b"pua-signature",
            card_record=b"puc-record",
        ),
        approval_result=SeatAdmissionApprovalSuccess(
            approval_record=approval, signature=b"pap2-signature"
        ),
    )


def _controller(
    challenge: SignedTargetChallenge,
    origin: OriginProofSidecar,
    target: _Target,
    admission: _Admission,
    shell: _Shell,
) -> RootSeatController:
    return RootSeatController(
        challenge=challenge,
        origin=origin,
        target=target,
        admission=admission,
        shell=shell,
    )


def test_popup_capability_contract_matches_the_shipped_ui_model() -> None:
    assert _ui_model_capability() == _status()


def test_popup_capability_accepts_the_shipped_ui_model_contract() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)

    _controller(challenge, origin, _Target(_probe(challenge)), admission, _Shell()).run(
        SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
    )


@pytest.mark.parametrize(
    "capability",
    [
        pytest.param(
            json.dumps({**_UI_CAPABILITY, "version": 2}),
            id="legacy-v2",
        ),
        pytest.param(
            json.dumps(
                {
                    key: value
                    for key, value in _UI_CAPABILITY.items()
                    if key != "signedEnvelope"
                }
            ),
            id="missing-signed-envelope",
        ),
        pytest.param(
            json.dumps({**_UI_CAPABILITY, "signedEnvelope": 1}),
            id="wrong-signed-envelope-type",
        ),
        pytest.param(
            _status()[:-1] + ',"signedEnvelope":true}',
            id="duplicate-signed-envelope",
        ),
        pytest.param(
            json.dumps({**_UI_CAPABILITY, "unexpected": True}),
            id="extra-field",
        ),
    ],
)
def test_popup_capability_rejects_nonexact_records(capability: str) -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    shell = _Shell(capability=capability)

    with pytest.raises(RootSeatControllerError, match="capability"):
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert admission.begins == []


def test_controller_runs_one_bound_root_hardware_approval() -> None:
    challenge = _challenge()
    origin = _origin()
    target = _Target(_probe(challenge))
    admission = _admission(challenge)
    shell = _Shell()

    approval = _controller(challenge, origin, target, admission, shell).run(
        SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
    )

    begin = SeatAdmissionBeginRequest(
        route_id=challenge.challenge.route_id,
        target_challenge_record=challenge.frame,
        target_challenge_signature=challenge.signature,
        requester_origin_record=origin.record,
        requester_origin_signature=origin.signature,
    )
    assert admission.begins == [begin]
    assert target.requests == [(challenge, NONCE)]
    assert admission.admits == [
        SeatAdmissionAdmitRequest(
            begin=begin,
            target_live_proof_record=encode_target_admission_probe(target.probe.probe),
            target_live_proof_signature=b"target-probe-signature",
        )
    ]
    assert admission.approvals == [REQUEST_ID]
    assert admission.cancellations == []
    assert decode_raw_envelope(shell.summoned[0].encode("ascii")).admission_record == _admission_record(challenge)
    assert json.loads(shell.summoned[0]) == {
        "admissionRecord": base64.b64encode(_admission_record(challenge)).decode("ascii"),
        "signature": "cHVhLXNpZ25hdHVyZQ==",
        "cardRecord": "cHVjLXJlY29yZA==",
    }
    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
    assert approval.approval_record == admission.approval_result.approval_record
    assert approval.signature == b"pap2-signature"


def test_missing_complete_shell_capability_stops_before_root_begin() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    shell = _Shell(capability='{"ready":true}')

    with pytest.raises(RootSeatControllerError, match="capability"):
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert admission.begins == []
    assert shell.summoned == []


def test_pre_signing_failure_cancels_the_exact_root_admission() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    shell = _Shell()

    with pytest.raises(ValueError, match="probe failed"):
        _controller(
            challenge,
            origin,
            _Target(_probe(challenge), error=ValueError("probe failed")),
            admission,
            shell,
        ).run(SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin)

    assert admission.cancellations == [REQUEST_ID]
    assert shell.closed == []


def test_failed_signing_closes_the_exact_card_and_cancels_without_replacing_error() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    admission.approval_error = ValueError("hardware unavailable")
    shell = _Shell()

    with pytest.raises(ValueError, match="hardware unavailable"):
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
    assert admission.cancellations == [REQUEST_ID]


def test_failed_signing_logs_fixed_approval_and_cleanup_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import privilege_safe_logging

    messages: list[str] = []

    def record(_priority: int, message: str) -> None:
        messages.append(message)

    monkeypatch.setattr(
        privilege_safe_logging.syslog,
        "syslog",
        record,
    )
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    admission.approval_error = ValueError("PIN=2468 request=secret")

    with pytest.raises(ValueError, match="PIN=2468"):
        _controller(
            challenge, origin, _Target(_probe(challenge)), admission, _Shell()
        ).run(SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin)

    captured = "\n".join(messages)
    assert "component=root-seat-controller event=approval outcome=value-error" in captured
    assert "component=root-seat-controller event=cleanup-cancel outcome=start" in captured
    assert "component=root-seat-controller event=cleanup-cancel outcome=ok" in captured
    assert "2468" not in captured
    assert REQUEST_ID.hex() not in captured


@pytest.mark.parametrize("sink_error", [OSError, RuntimeError])
def test_diagnostic_sink_failure_does_not_replace_the_approval_result(
    monkeypatch: pytest.MonkeyPatch,
    sink_error: type[Exception],
) -> None:
    import privilege_safe_logging

    def unavailable(_priority: int, _message: str) -> None:
        raise sink_error("syslog unavailable")

    monkeypatch.setattr(privilege_safe_logging.syslog, "syslog", unavailable)
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)

    approval = _controller(
        challenge, origin, _Target(_probe(challenge)), admission, _Shell()
    ).run(SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin)

    assert approval.approval_record == admission.approval_result.approval_record
    assert admission.cancellations == []


def test_failed_signing_keeps_its_error_and_notes_cleanup_failure() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    admission.approval_error = ValueError("hardware unavailable")
    admission.cancel_error = RuntimeError("cancel failed")
    shell = _Shell(close_result=False)

    with pytest.raises(ValueError, match="hardware unavailable") as captured:
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert captured.value.__notes__ == ["root seat cleanup also failed"]
    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
    assert admission.cancellations == [REQUEST_ID]


def test_keyboard_interrupt_keeps_priority_over_cleanup_failure() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    interrupted = KeyboardInterrupt()
    admission.approval_error = interrupted
    admission.cancel_error = RuntimeError("cancel failed")
    shell = _Shell(close_result=False)

    with pytest.raises(KeyboardInterrupt) as captured:
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert captured.value is interrupted
    assert captured.value.__notes__ == ["root seat cleanup also failed"]
    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
    assert admission.cancellations == [REQUEST_ID]


def test_signed_mismatched_pap2_closes_card_without_cancelling_consumed_admission() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    wrong = replace(
        approval_record_v2_for_challenge(challenge.challenge), request_id=b"x" * 16
    )
    admission.approval_result = SeatAdmissionApprovalSuccess(
        approval_record=encode_approval_record_v2(wrong), signature=b"pap2-signature"
    )
    shell = _Shell()

    with pytest.raises(RootSeatControllerError, match="PAP2"):
        _controller(challenge, origin, _Target(_probe(challenge)), admission, shell).run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin
        )

    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
    assert admission.cancellations == []


def test_controller_rejects_replaced_envelope_or_origin_before_any_exchange() -> None:
    challenge = _challenge()
    origin = _origin()
    admission = _admission(challenge)
    shell = _Shell()
    controller = _controller(challenge, origin, _Target(_probe(challenge)), admission, shell)

    with pytest.raises(RootSeatControllerError, match="retained"):
        controller.run(
            SignedChallengeV2Envelope(challenge.frame, b"replacement-signature"), origin
        )
    with pytest.raises(RootSeatControllerError, match="retained"):
        controller.run(
            SignedChallengeV2Envelope(challenge.frame, challenge.signature),
            OriginProofSidecar(record=b"replacement-origin", signature=origin.signature),
        )

    assert admission.begins == []
    assert shell.summoned == []


@pytest.mark.parametrize("key", [_KEY_0406, _KEY_0407])
def test_root_seat_controller_accepts_pap4_for_any_listed_key(key: bytes) -> None:
    challenge = _challenge_v4()
    origin = _origin()
    admission = _admission_with(challenge, key)
    shell = _Shell()

    approval = _controller(
        challenge, origin, _Target(_probe(challenge)), admission, shell
    ).run(SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin)

    assert approval.approval_record == admission.approval_result.approval_record
    assert admission.cancellations == []


def test_root_seat_controller_refuses_pap4_for_unlisted_key() -> None:
    challenge = _challenge_v4()
    origin = _origin()
    admission = _admission_with(challenge, _KEY_0406)
    listed = approval_record_for_onward_challenge(challenge.challenge, _KEY_0406)
    admission.approval_result = SeatAdmissionApprovalSuccess(
        approval_record=encode_approval_record_v2(
            replace(listed, selected_key=b"SHA256:unlisted")
        ),
        signature=b"pap4-signature",
    )
    shell = _Shell()

    with pytest.raises(RootSeatControllerError, match="another challenge"):
        _controller(
            challenge, origin, _Target(_probe(challenge)), admission, shell
        ).run(SignedChallengeV2Envelope(challenge.frame, challenge.signature), origin)

    assert shell.closed == [(REQUEST_ID.hex(), "a" * 32)]
