"""The root-seat session composes fresh root approval with seat freshness."""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from threading import Event
from typing import TYPE_CHECKING

import pytest
from privilege_origin_v2 import OriginProofSidecar
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    encode_challenge_v2,
)
from privilege_root_seat_session import RootSeatApprovalSession
from privilege_seat_approval_session import SeatApprovalSessionUncertainOutcome
from privilege_seat_signing_wire import SeatSigningBootProofRequest
from privilege_seat_v2 import ApprovalV2
from privilege_seat_wire import (
    SeatBootProof,
    SeatFreshnessChallenge,
    SeatObservation,
    SeatObservationContext,
    SeatObservationState,
    SignedSeatBootProof,
    SignedSeatObservation,
)
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbe,
)
from privilege_target_exchange import SignedTargetChallenge

if TYPE_CHECKING:
    from privilege_seat_admission_wire import (
        SeatAdmissionAdmitRequest,
        SeatAdmissionAdmitSuccess,
        SeatAdmissionApprovalSuccess,
        SeatAdmissionBeginRequest,
        SeatAdmissionBeginSuccess,
        SeatAdmissionCancelSuccess,
    )

REQUEST_ID = b"r" * 16
ROUTE_ID = b"o" * 16
NONCE = b"n" * 32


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


def _origin() -> OriginProofSidecar:
    return OriginProofSidecar(
        record=b"origin-record", signature=b"origin-signature"
    )


def _proof(challenge: SignedTargetChallenge) -> SignedSeatBootProof:
    value = challenge.challenge
    return SignedSeatBootProof(
        proof=SeatBootProof(
            request_id=value.request_id,
            route_id=value.route_id,
            target_preflight_nonce=value.target_preflight_nonce,
            target_broker=challenge.signer,
            target_route=PublicKey(value.target),
            seat_broker=PublicKey(b"seat-broker"),
            seat_route=PublicKey(value.seat),
            target_boot_identity=value.broker_boot_identity,
            seat_boot_identity=b"s" * 32,
        ),
        signature=b"seat-boot-signature",
    )


def _freshness(proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
    return SeatFreshnessChallenge(
        context=SeatObservationContext(
            request_id=proof.proof.request_id,
            route_id=proof.proof.route_id,
            target_preflight_nonce=proof.proof.target_preflight_nonce,
            seat_broker=proof.proof.seat_broker,
            seat_boot_identity=proof.proof.seat_boot_identity,
        ),
        freshness_nonce=b"f" * 32,
        sequence=1,
    )


@dataclass
class _Signer:
    proof: SignedSeatBootProof
    requests: list[SeatSigningBootProofRequest] = field(default_factory=list)

    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        self.requests.append(request)
        return self.proof

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        return SignedSeatObservation(
            observation=SeatObservation(
                context=challenge.context,
                freshness_nonce=challenge.freshness_nonce,
                sequence=challenge.sequence,
                state=SeatObservationState.UNLOCKED,
            ),
            signature=b"seat-observation-signature",
        )


@dataclass
class _Target:
    freshness: SeatFreshnessChallenge
    events: list[str]
    fail_observation: bool = False
    allow_failure: Event = field(default_factory=Event)
    observation_seen: Event = field(default_factory=Event)
    observation_failed: Event = field(default_factory=Event)
    proof_targets: list[SignedSeatBootProof] = field(default_factory=list)
    probe_targets: list[SignedTargetChallenge] = field(default_factory=list)

    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        self.events.append("seat-boot")
        self.proof_targets.append(proof)
        return self.freshness

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        self.observation_seen.set()
        if self.fail_observation:
            assert self.allow_failure.wait(timeout=1.0)
            self.observation_failed.set()
            raise ValueError("target freshness failed")
        return SeatFreshnessChallenge(
            context=observation.observation.context,
            freshness_nonce=b"g" * 32,
            sequence=observation.observation.sequence + 1,
        )

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        self.events.append("admission-probe")
        self.probe_targets.append(challenge)
        return SignedTargetAdmissionProbe(
            probe=TargetAdmissionProbe(
                request_id=challenge.challenge.request_id,
                route_id=challenge.challenge.route_id,
                seat_nonce=seat_nonce,
                challenge_digest=b"d" * 32,
                target_boot_identity=challenge.challenge.broker_boot_identity,
                remaining_lifetime_ns=1_000_000_000,
            ),
            record=b"not-used-by-fake-controller",
            signature=b"target-probe-signature",
            signer=challenge.signer,
        )


@dataclass
class _Turns:
    events: list[str]
    release_error: Exception | None = None

    def acquire(self, *, kind: str) -> None:
        assert kind == "pkexec"
        self.events.append("turn-acquire")

    def release(self) -> None:
        self.events.append("turn-release")
        if self.release_error is not None:
            raise self.release_error


@dataclass
class _Admission:
    def begin(self, request: SeatAdmissionBeginRequest) -> SeatAdmissionBeginSuccess:
        del request
        raise AssertionError("fake controller must not call admission")

    def admit(self, request: SeatAdmissionAdmitRequest) -> SeatAdmissionAdmitSuccess:
        del request
        raise AssertionError("fake controller must not call admission")

    def approval(self, request_id: bytes) -> SeatAdmissionApprovalSuccess:
        del request_id
        raise AssertionError("fake controller must not call admission")

    def cancel(self, request_id: bytes) -> SeatAdmissionCancelSuccess:
        del request_id
        raise AssertionError("fake controller must not call admission")


@dataclass
class _Shell:
    def status(self) -> str:
        return ""

    def summon(self, envelope: str) -> bool:
        return False

    def close(self, request_id: str, request_key: str) -> bool:
        return False


@dataclass
class _Controller:
    challenge: SignedTargetChallenge
    target: _Target
    events: list[str]
    approval: ApprovalV2
    error: Exception | None = None
    wait_for_observation: bool = False
    release_observation_failure: bool = False

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        del envelope, origin_sidecar
        self.events.append("controller")
        if self.wait_for_observation:
            assert self.target.observation_seen.wait(timeout=1.0)
        self.target.admission_probe(challenge=self.challenge, seat_nonce=b"q" * 32)
        if self.release_observation_failure:
            self.target.allow_failure.set()
            assert self.target.observation_failed.wait(timeout=1.0)
        if self.error is not None:
            raise self.error
        return self.approval


@dataclass
class _ControllerFactory:
    controller: _Controller
    calls: list[tuple[SignedTargetChallenge, OriginProofSidecar, object, object, object]] = (
        field(default_factory=list)
    )

    def __call__(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: object,
        admission: object,
        shell: object,
    ) -> _Controller:
        self.calls.append((challenge, origin, target, admission, shell))
        return self.controller


def _approval(challenge: SignedTargetChallenge) -> ApprovalV2:
    return ApprovalV2(
        approval_record=encode_approval_record_v2(
            approval_record_v2_for_challenge(challenge.challenge)
        ),
        signature=b"pap2-signature",
    )


def _session(
    *,
    signer: _Signer,
    turns: _Turns,
    factory: _ControllerFactory,
) -> RootSeatApprovalSession:
    return RootSeatApprovalSession(
        turns=turns,
        signer=signer,
        admission_factory=_Admission,
        shell_factory=_Shell,
        controller_factory=factory,
    )


def test_session_uses_one_target_for_freshness_and_root_admission_under_turn() -> None:
    challenge = _challenge()
    events: list[str] = []
    signer = _Signer(_proof(challenge))
    target = _Target(_freshness(signer.proof), events)
    controller = _Controller(challenge, target, events, _approval(challenge))
    factory = _ControllerFactory(controller)
    turns = _Turns(events)

    operation = _session(signer=signer, turns=turns, factory=factory).open(
        challenge=challenge, origin=_origin(), target=target
    )
    try:
        approval = operation.approve()
    finally:
        operation.finish_after_target()

    assert signer.requests == [SeatSigningBootProofRequest(challenge.frame, challenge.signature)]
    assert factory.calls[0][:3] == (challenge, _origin(), target)
    assert target.probe_targets == [challenge]
    assert events.index("turn-acquire") < events.index("controller")
    assert events.index("admission-probe") < events.index("turn-release")
    assert approval.record == approval_record_v2_for_challenge(challenge.challenge)
    assert not hasattr(factory.calls[0][4], "request_pin")


def test_turn_release_does_not_replace_a_root_approval_failure() -> None:
    challenge = _challenge()
    events: list[str] = []
    signer = _Signer(_proof(challenge))
    target = _Target(_freshness(signer.proof), events)
    factory = _ControllerFactory(
        _Controller(
            challenge,
            target,
            events,
            _approval(challenge),
            error=ValueError("root approval failed"),
        )
    )
    turns = _Turns(events, release_error=RuntimeError("turn cleanup failed"))
    operation = _session(signer=signer, turns=turns, factory=factory).open(
        challenge=challenge, origin=_origin(), target=target
    )

    with pytest.raises(SeatApprovalSessionUncertainOutcome) as raised:
        operation.approve()

    assert isinstance(raised.value.__cause__, ValueError)
    assert str(raised.value.__cause__) == "root approval failed"
    assert events.index("turn-acquire") < events.index("turn-release")
    operation.close_after_failure()


def test_observation_failure_after_root_signing_remains_the_operation_outcome() -> None:
    challenge = _challenge()
    events: list[str] = []
    signer = _Signer(_proof(challenge))
    target = _Target(_freshness(signer.proof), events, fail_observation=True)
    factory = _ControllerFactory(
        _Controller(
            challenge,
            target,
            events,
            _approval(challenge),
            wait_for_observation=True,
            release_observation_failure=True,
        )
    )
    turns = _Turns(events)
    operation = _session(signer=signer, turns=turns, factory=factory).open(
        challenge=challenge, origin=_origin(), target=target
    )

    with pytest.raises(SeatApprovalSessionUncertainOutcome, match="freshness"):
        operation.approve()

    assert events.index("turn-release") < events.index("admission-probe") + 2
    operation.close_after_failure()


def test_turns_are_a_required_constructor_dependency() -> None:
    turns = inspect.signature(RootSeatApprovalSession).parameters["turns"]

    assert turns.default is inspect.Parameter.empty
