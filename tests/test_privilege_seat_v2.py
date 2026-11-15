"""Behavioral contracts for one V2 seat approval after target and POR verification."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Protocol, runtime_checkable

import pytest
from privilege_challenge_v2 import (
    ChallengeV2Enrollment,
    NativeChallengeV2Verifier,
    SignedChallengeV2Envelope,
)
from privilege_origin_v2 import (
    OriginProof,
    OriginProofEnrollment,
    OriginProofSidecar,
    OriginProofVerifier,
    invocation_digest_v1,
)
from privilege_protocol import (
    BrokerPurpose,
    Invocation,
    PublicKey,
    VerifiedBrokerRecord,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_seat_v2 import (
    SeatControllerV2,
    SeatV2SignatureRejected,
    UnknownV2EnrolledKey,
    UnverifiedV2Approval,
)


@dataclass
class _Clock:
    value: float = 10.0

    def monotonic(self) -> float:
        return self.value


@dataclass
class _Popup:
    pin: bytearray | None = field(default_factory=lambda: bytearray(b"2468"))
    contexts: list[object] = field(default_factory=list)
    closed: bool = False

    def request_pin(self, context: object) -> bytearray | None:
        self.contexts.append(context)
        return self.pin

    def close(self) -> None:
        self.closed = True


@dataclass(frozen=True)
class _SignerToken:
    pidfd_token: str
    start_identity: int


@dataclass
class _PeerVerifier:
    calls: list[tuple[object, object]] = field(default_factory=list)

    def verify_signer_child(self, peer: object, expected_peer: object) -> bool:
        self.calls.append((peer, expected_peer))
        return peer == expected_peer


class _PinHandoff(Protocol):
    def claim(self, peer: object) -> bytearray:
        """Transfer the one retained PIN to the admitted signer peer."""
        ...


@dataclass
class _Signer:
    peer: _SignerToken = field(default_factory=lambda: _SignerToken("pidfd-7", 42))
    calls: list[tuple[bytes, bytearray]] = field(default_factory=list)
    signature: bytes = b"pap2-signature"

    def signer_child_token(self) -> object:
        return self.peer

    def sign_pap2(self, approval_record: bytes, handoff: _PinHandoff) -> bytes:
        pin = handoff.claim(self.peer)
        self.calls.append((approval_record, pin))
        return self.signature


@dataclass
class _Turns:
    locked: bool | None = False
    events: list[str] = field(default_factory=list)

    def acquire(self, kind: str) -> None:
        self.events.append(f"acquire:{kind}")

    def release(self, kind: str) -> None:
        self.events.append(f"release:{kind}")


@dataclass
class _KeyRoster:
    entries: dict[bytes, str]

    def label_for(self, fingerprint: bytes) -> str | None:
        return self.entries.get(fingerprint)


@dataclass
class _MachineRoster:
    entries: dict[bytes, str]

    def label_for(self, broker_key: bytes) -> str | None:
        return self.entries.get(broker_key)


@dataclass
class _AccountRoster:
    entries: dict[int, str]

    def account_for(self, caller_uid: int) -> str | None:
        return self.entries.get(caller_uid)


@dataclass
class _ChallengeVerifier:
    result: ChallengeV2 | None
    events: list[str]

    def verify(self, envelope: object, *, broker_pin: object) -> ChallengeV2 | None:
        del envelope, broker_pin
        self.events.append("target")
        return self.result


@dataclass
class _OriginVerifier:
    result: OriginProof | None
    events: list[str]

    def verify(self, challenge: object, sidecar: object) -> OriginProof | None:
        del challenge, sidecar
        self.events.append("origin")
        return self.result


_TARGET_BROKER = PublicKey(b"target-broker")
_REQUESTER_BROKER = PublicKey(b"requester-broker")
_REQUESTER = b"omarchy-main"
_TARGET = b"omarchy-basement"
_SEAT = b"omarchy-legion-laptop"
_KEY = b"SHA256:fixture-0406"


def _challenge() -> ChallengeV2:
    provisional = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=b"r" * 16,
        target_preflight_nonce=b"n" * 32,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=b"o" * 16,
        approval_deadline_ns=5_000_000_000,
        requester=_REQUESTER,
        target=_TARGET,
        seat=_SEAT,
        attested_original_caller_uid=1000,
        attested_original_caller_pid=4242,
        attested_original_caller_start_identity=123456,
        execution_uid=0,
        selected_key=_KEY,
        administrator_policy=b"administrator-policy",
        origin_proof_binding=b"x" * 32,
        invocation=Invocation(
            argv=(b"/usr/bin/id", b"--user"),
            executable_path=b"/usr/bin/id",
            executable_identity=b"dev:ino:mode",
            working_directory=b"/",
            environment_policy=b"stock-pkexec-v1",
            output_machine=_REQUESTER,
            output_uid=1000,
        ),
    )
    sidecar = _sidecar(provisional)
    return replace(
        provisional,
        origin_proof_binding=origin_proof_binding_digest(sidecar.record, sidecar.signature),
    )


def _sidecar(challenge: ChallengeV2) -> OriginProofSidecar:
    record = b"POR\x01" + challenge.route_id + challenge.request_id + challenge.target_preflight_nonce
    record += (1000).to_bytes(8, "big") + (4242).to_bytes(8, "big")
    record += (123456).to_bytes(8, "big")
    digest = invocation_digest_v1(challenge)
    record += len(digest).to_bytes(4, "big") + digest
    record += len(_REQUESTER_BROKER.value).to_bytes(4, "big") + _REQUESTER_BROKER.value
    return OriginProofSidecar(record=record, signature=b"origin-signature")


def _proof(challenge: ChallengeV2) -> OriginProof:
    return OriginProof(
        route_id=challenge.route_id,
        request_id=challenge.request_id,
        target_preflight_nonce=challenge.target_preflight_nonce,
        caller_uid=challenge.attested_original_caller_uid,
        caller_pid=challenge.attested_original_caller_pid,
        caller_start_identity=challenge.attested_original_caller_start_identity,
        invocation_digest=invocation_digest_v1(challenge),
        requester_broker=_REQUESTER_BROKER,
    )


@runtime_checkable
class _CardContext(Protocol):
    requester: str
    requesting_account: str
    attested_original_caller_uid: int
    target: str
    execution_account: str
    seat: str
    selected_key: str
    key_fingerprint: str
    request_id: str
    command: tuple[str, ...]
    argv_bytes: tuple[bytes, ...]
    approval_deadline_monotonic: float


def _controller(
    *,
    challenge: ChallengeV2 | None,
    origin: OriginProof | None,
    events: list[str],
    turns: _Turns,
    popup: _Popup,
    signer: _Signer,
    roster: _KeyRoster | None = None,
) -> SeatControllerV2:
    return SeatControllerV2(
        clock=_Clock().monotonic,
        popup=popup,
        signer=signer,
        turns=turns,
        roster=_KeyRoster({_KEY: "0406"}) if roster is None else roster,
        machine_roster=_MachineRoster(
            {_REQUESTER: "omarchy-main", _TARGET: "omarchy-basement", _SEAT: "omarchy-legion-laptop"}
        ),
        account_roster=_AccountRoster({1000: "ntw"}),
        challenge_verifier=_ChallengeVerifier(challenge, events),
        origin_verifier=_OriginVerifier(origin, events),
        target_broker_pin=_TARGET_BROKER,
        signer_peer_verifier=_PeerVerifier(),
    )


def test_v2_verifies_target_and_origin_before_lock_turn_popup_or_pin() -> None:
    challenge = _challenge()
    events: list[str] = []
    turns = _Turns()
    popup = _Popup()
    signer = _Signer()
    controller = _controller(
        challenge=challenge,
        origin=_proof(challenge),
        events=events,
        turns=turns,
        popup=popup,
        signer=signer,
    )

    approval = controller.run(object(), _sidecar(challenge))

    assert events == ["target", "origin"]
    assert popup.closed
    assert len(popup.contexts) == 1
    context = popup.contexts[0]
    assert isinstance(context, _CardContext)
    assert context.requester == "omarchy-main"
    assert context.requesting_account == "ntw"
    assert context.attested_original_caller_uid == 1000
    assert context.target == "omarchy-basement"
    assert context.execution_account == "root"
    assert context.seat == "omarchy-legion-laptop"
    assert context.selected_key == "0406"
    assert context.key_fingerprint == "SHA256:fixture-0406"
    assert context.request_id == "72" * 16
    assert context.command == ("0 [11 bytes]: /usr/bin/id", "1 [6 bytes]: --user")
    expected_record = encode_approval_record_v2(approval_record_v2_for_challenge(challenge))
    assert approval.approval_record == expected_record
    assert approval.signature == b"pap2-signature"
    assert signer.calls == [(expected_record, bytearray(b"\0\0\0\0"))]
    assert turns.events == ["acquire:signer", "release:signer", "acquire:target", "release:target"]


@dataclass
class _NativeRecordVerifier:
    calls: list[tuple[bytes, bytes, PublicKey, BrokerPurpose]] = field(default_factory=list)

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: BrokerPurpose,
    ) -> VerifiedBrokerRecord:
        self.calls.append((record, signature, key, purpose))
        return VerifiedBrokerRecord(record=record, key=key, purpose=purpose)


def test_controller_uses_the_reviewed_target_and_origin_verifiers() -> None:
    challenge = _challenge()
    sidecar = _sidecar(challenge)
    native = _NativeRecordVerifier()
    target_verifier = NativeChallengeV2Verifier(
        enrollment=ChallengeV2Enrollment(
            target_broker=_TARGET_BROKER,
            route_id=challenge.route_id,
            requester=challenge.requester,
            target=challenge.target,
            seat=challenge.seat,
            selected_key=challenge.selected_key,
            administrator_policy=challenge.administrator_policy,
            policy_generation=challenge.policy_generation,
        ),
        native_verify=native,
    )
    origin_verifier = OriginProofVerifier(
        enrollment=OriginProofEnrollment(
            requester_broker=_REQUESTER_BROKER,
            route_id=challenge.route_id,
        ),
        native_verify=native,
    )
    popup = _Popup()
    signer = _Signer()
    controller = SeatControllerV2(
        clock=_Clock().monotonic,
        popup=popup,
        signer=signer,
        turns=_Turns(),
        roster=_KeyRoster({_KEY: "0406"}),
        machine_roster=_MachineRoster(
            {_REQUESTER: "omarchy-main", _TARGET: "omarchy-basement", _SEAT: "omarchy-legion-laptop"}
        ),
        account_roster=_AccountRoster({1000: "ntw"}),
        challenge_verifier=target_verifier,
        origin_verifier=origin_verifier,
        target_broker_pin=_TARGET_BROKER,
        signer_peer_verifier=_PeerVerifier(),
    )

    result = controller.run(
        SignedChallengeV2Envelope(
            frame=encode_challenge_v2(challenge),
            signature=b"target-signature",
        ),
        sidecar,
    )

    assert result.signature == b"pap2-signature"
    assert len(popup.contexts) == 1
    assert [call[3] for call in native.calls] == [BrokerPurpose.CHALLENGE_V2, BrokerPurpose.ORIGIN]


def test_unverified_target_refuses_before_origin_lock_turn_popup_or_pin() -> None:
    events: list[str] = []
    turns = _Turns(locked=None)
    popup = _Popup()
    controller = _controller(
        challenge=None,
        origin=None,
        events=events,
        turns=turns,
        popup=popup,
        signer=_Signer(),
    )

    with pytest.raises(UnverifiedV2Approval):
        controller.run(object(), object())

    assert events == ["target"]
    assert turns.events == []
    assert popup.contexts == []


@pytest.mark.parametrize("label", ["unknown", " unknown", "key\n0406", ""])
def test_unsafe_selected_key_label_refuses_before_turn_popup_or_pin(label: str) -> None:
    challenge = _challenge()
    events: list[str] = []
    turns = _Turns()
    popup = _Popup()
    controller = _controller(
        challenge=challenge,
        origin=_proof(challenge),
        events=events,
        turns=turns,
        popup=popup,
        signer=_Signer(),
        roster=_KeyRoster({_KEY: label}),
    )

    with pytest.raises(UnknownV2EnrolledKey):
        controller.run(object(), _sidecar(challenge))

    assert events == ["target", "origin"]
    assert turns.events == []
    assert popup.contexts == []


def test_empty_pap2_signature_wipes_pin_and_never_enters_target_turn() -> None:
    challenge = _challenge()
    events: list[str] = []
    turns = _Turns()
    popup = _Popup()
    controller = _controller(
        challenge=challenge,
        origin=_proof(challenge),
        events=events,
        turns=turns,
        popup=popup,
        signer=_Signer(signature=b""),
    )

    with pytest.raises(SeatV2SignatureRejected):
        controller.run(object(), _sidecar(challenge))

    assert popup.pin == bytearray(b"\0\0\0\0")
    assert popup.closed
    assert turns.events == ["acquire:signer", "release:signer"]


def test_unverified_origin_refuses_before_lock_turn_popup_or_pin() -> None:
    challenge = _challenge()
    events: list[str] = []
    turns = _Turns(locked=None)
    popup = _Popup()
    controller = _controller(
        challenge=challenge,
        origin=None,
        events=events,
        turns=turns,
        popup=popup,
        signer=_Signer(),
    )

    with pytest.raises(UnverifiedV2Approval):
        controller.run(object(), _sidecar(challenge))

    assert events == ["target", "origin"]
    assert turns.events == []
    assert popup.contexts == []


def test_mismatched_origin_identity_refuses_before_lock_turn_popup_or_pin() -> None:
    challenge = _challenge()
    mismatched = replace(_proof(challenge), caller_uid=1001)
    events: list[str] = []
    turns = _Turns(locked=None)
    popup = _Popup()
    controller = _controller(
        challenge=challenge,
        origin=mismatched,
        events=events,
        turns=turns,
        popup=popup,
        signer=_Signer(),
    )

    with pytest.raises(UnverifiedV2Approval):
        controller.run(object(), _sidecar(challenge))

    assert events == ["target", "origin"]
    assert turns.events == []
    assert popup.contexts == []


def test_seat_controller_v2_refuses_v4_challenge() -> None:
    v2 = _challenge()
    challenge = replace(
        v2,
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        selected_key=b"",
        allowed_keys=(_KEY,),
        hint_key=_KEY,
    )
    events: list[str] = []
    turns = _Turns()
    popup = _Popup()
    signer = _Signer()
    controller = _controller(
        challenge=challenge,
        origin=_proof(challenge),
        events=events,
        turns=turns,
        popup=popup,
        signer=signer,
    )

    with pytest.raises(UnknownV2EnrolledKey, match="key-choice"):
        controller.run(object(), _sidecar(challenge))

    assert turns.events == []
    assert popup.contexts == []
    assert signer.calls == []

