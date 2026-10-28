"""The seat approval composition keeps freshness alive through target approval."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from threading import Event
from typing import override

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
from privilege_seat_approval_session import (
    SeatApprovalOperation,
    SeatApprovalSession,
    SeatApprovalSessionCleanupFailed,
    SeatApprovalSessionUncertainOutcome,
)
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
from privilege_target_exchange import SignedTargetChallenge


def _challenge() -> SignedTargetChallenge:
    value = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=b"r" * 16,
        target_preflight_nonce=b"n" * 32,
        broker_boot_identity=b"b" * 32,
        policy_generation=1,
        route_id=b"o" * 16,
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
        challenge=value,
        frame=encode_challenge_v2(value),
        signature=b"target-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=b"origin-record",
        origin_signature=b"origin-signature",
        origin_signer=PublicKey(b"requester-broker"),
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


def _freshness(proof: SignedSeatBootProof, *, sequence: int) -> SeatFreshnessChallenge:
    return SeatFreshnessChallenge(
        context=SeatObservationContext(
            request_id=proof.proof.request_id,
            route_id=proof.proof.route_id,
            target_preflight_nonce=proof.proof.target_preflight_nonce,
            seat_broker=proof.proof.seat_broker,
            seat_boot_identity=proof.proof.seat_boot_identity,
        ),
        freshness_nonce=bytes((sequence,)) * 32,
        sequence=sequence,
    )


@dataclass
class _Signer:
    proof: SignedSeatBootProof
    boot_requests: list[SeatSigningBootProofRequest] = field(default_factory=list)
    observation_requests: list[SeatFreshnessChallenge] = field(default_factory=list)

    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        self.boot_requests.append(request)
        return self.proof

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        self.observation_requests.append(challenge)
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
    first_challenge: SeatFreshnessChallenge
    observation_seen: Event = field(default_factory=Event)
    fail_observation: bool = False
    failure_gate: Event | None = None
    failure_seen: Event = field(default_factory=Event)
    proof_requests: list[SignedSeatBootProof] = field(default_factory=list)
    observation_requests: list[SignedSeatObservation] = field(default_factory=list)

    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        self.proof_requests.append(proof)
        return self.first_challenge

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        self.observation_requests.append(observation)
        self.observation_seen.set()
        if self.fail_observation:
            if self.failure_gate is not None:
                assert self.failure_gate.wait(timeout=1.0)
            self.failure_seen.set()
            raise ValueError("target no longer accepts freshness")
        return SeatFreshnessChallenge(
            context=observation.observation.context,
            freshness_nonce=bytes((observation.observation.sequence + 1,)) * 32,
            sequence=observation.observation.sequence + 1,
        )


@dataclass
class _Controller:
    approval: ApprovalV2
    wait_for_observation: Event | None = None
    release_failure: Event | None = None
    wait_for_failure: Event | None = None
    calls: list[tuple[object, object]] = field(default_factory=list)

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        self.calls.append((envelope, origin_sidecar))
        if self.wait_for_observation is not None:
            assert self.wait_for_observation.wait(timeout=1.0)
        if self.release_failure is not None:
            self.release_failure.set()
        if self.wait_for_failure is not None:
            assert self.wait_for_failure.wait(timeout=1.0)
        return self.approval


@dataclass
class _BlockingTarget(_Target):
    release_observation: Event = field(default_factory=Event)

    @override
    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        self.observation_requests.append(observation)
        self.observation_seen.set()
        assert self.release_observation.wait(timeout=1.0)
        return self.first_challenge


def _controller(
    challenge: SignedTargetChallenge,
    *,
    wait_for: Event | None = None,
    release_failure: Event | None = None,
    wait_for_failure: Event | None = None,
) -> _Controller:
    return _Controller(
        ApprovalV2(
            approval_record=encode_approval_record_v2(
                approval_record_v2_for_challenge(challenge.challenge)
            ),
            signature=b"pap2-signature",
        ),
        wait_for_observation=wait_for,
        release_failure=release_failure,
        wait_for_failure=wait_for_failure,
    )


def _origin() -> OriginProofSidecar:
    return OriginProofSidecar(record=b"origin-record", signature=b"origin-signature")


def _fail_target_after_cleanup(
    operation: SeatApprovalOperation, cleanup: list[Exception | None]
) -> None:
    try:
        raise ValueError("target exchange is unknown")
    finally:
        cleanup.append(operation.close_after_failure())


def test_operation_keeps_one_freshness_pump_alive_through_popup_approval() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    signer = _Signer(proof)
    target = _Target(_freshness(proof, sequence=1))
    controller = _controller(challenge, wait_for=target.observation_seen)
    session = SeatApprovalSession(signer=signer, controller=controller)

    operation = session.open(challenge=challenge, origin=_origin(), target=target)
    try:
        approval = operation.approve()
        operation.check()
    finally:
        operation.close_before_commit()

    assert signer.boot_requests == [
        SeatSigningBootProofRequest(challenge.frame, challenge.signature)
    ]
    assert target.proof_requests == [proof]
    assert len(signer.observation_requests) == 1
    assert len(target.observation_requests) == 1
    assert approval.record == approval_record_v2_for_challenge(challenge.challenge)
    assert approval.signature == b"pap2-signature"


def test_operation_refuses_a_boot_proof_not_bound_to_the_signed_challenge() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    signer = _Signer(
        replace(proof, proof=replace(proof.proof, target_route=PublicKey(b"other")))
    )
    target = _Target(_freshness(proof, sequence=1))
    controller = _controller(challenge)
    session = SeatApprovalSession(signer=signer, controller=controller)

    with pytest.raises(SeatApprovalSessionUncertainOutcome, match="boot proof"):
        session.open(challenge=challenge, origin=_origin(), target=target)

    assert target.proof_requests == []
    assert controller.calls == []


def test_operation_refuses_to_yield_hardware_approval_after_pump_failure() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    failure_gate = Event()
    target = _Target(
        _freshness(proof, sequence=1),
        fail_observation=True,
        failure_gate=failure_gate,
    )
    session = SeatApprovalSession(
        signer=_Signer(proof),
        controller=_controller(
            challenge,
            wait_for=target.observation_seen,
            release_failure=failure_gate,
            wait_for_failure=target.failure_seen,
        ),
    )

    operation = session.open(challenge=challenge, origin=_origin(), target=target)
    with pytest.raises(SeatApprovalSessionUncertainOutcome, match="freshness"):
        operation.approve()
    operation.close_after_failure()


def test_close_refuses_when_the_freshness_thread_cannot_stop() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    target = _BlockingTarget(_freshness(proof, sequence=1))
    session = SeatApprovalSession(
        signer=_Signer(proof),
        controller=_controller(challenge),
        join_timeout_seconds=0.01,
    )
    operation = session.open(challenge=challenge, origin=_origin(), target=target)
    assert target.observation_seen.wait(timeout=1.0)

    with pytest.raises(SeatApprovalSessionCleanupFailed, match="did not stop"):
        operation.close_before_commit()

    target.release_observation.set()
    operation.close_before_commit()


def test_finalization_never_replaces_a_signed_target_result_with_cleanup_failure() -> (
    None
):
    challenge = _challenge()
    proof = _proof(challenge)
    target = _BlockingTarget(_freshness(proof, sequence=1))
    session = SeatApprovalSession(
        signer=_Signer(proof),
        controller=_controller(challenge),
        join_timeout_seconds=0.01,
    )
    operation = session.open(challenge=challenge, origin=_origin(), target=target)
    assert target.observation_seen.wait(timeout=1.0)
    signed_target_result = object()

    cleanup = operation.finish_after_target()

    assert signed_target_result is signed_target_result
    assert isinstance(cleanup, SeatApprovalSessionCleanupFailed)
    target.release_observation.set()
    operation.close_after_failure()


def test_finalization_reports_a_preterminal_observation_failure() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    failure_gate = Event()
    target = _Target(
        _freshness(proof, sequence=1),
        fail_observation=True,
        failure_gate=failure_gate,
    )
    session = SeatApprovalSession(
        signer=_Signer(proof),
        controller=_controller(challenge, wait_for=target.observation_seen),
    )
    operation = session.open(challenge=challenge, origin=_origin(), target=target)

    approval = operation.approve()
    failure_gate.set()
    assert target.failure_seen.wait(timeout=1.0)

    assert approval.signature == b"pap2-signature"
    assert isinstance(operation.finish_after_target(), SeatApprovalSessionUncertainOutcome)


def test_failure_cleanup_never_replaces_the_existing_unknown_outcome() -> None:
    challenge = _challenge()
    proof = _proof(challenge)
    target = _BlockingTarget(_freshness(proof, sequence=1))
    session = SeatApprovalSession(
        signer=_Signer(proof),
        controller=_controller(challenge),
        join_timeout_seconds=0.01,
    )
    operation = session.open(challenge=challenge, origin=_origin(), target=target)
    assert target.observation_seen.wait(timeout=1.0)
    cleanup: list[Exception | None] = []

    with pytest.raises(ValueError, match="target exchange is unknown"):
        _fail_target_after_cleanup(operation, cleanup)

    assert len(cleanup) == 1
    assert isinstance(cleanup[0], SeatApprovalSessionCleanupFailed)
    target.release_observation.set()
    operation.close_after_failure()
