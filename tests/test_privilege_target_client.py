"""Tests for the one-shot verified target-exchange client."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field, replace
from threading import Event, Thread
from typing import Literal

import pytest
from privilege_origin_v2 import OriginProof
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_seat_wire import (
    SeatBootProof,
    SeatFreshnessChallenge,
    SeatObservation,
    SeatObservationContext,
    SeatObservationState,
    SignedSeatBootProof,
    SignedSeatObservation,
)
from privilege_target_client import (
    TargetExchangeClient,
    TargetExchangeCommitVerified,
    TargetExchangeRefused,
    TargetExchangeRoute,
    TargetExchangeUncertainOutcome,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetActiveResultSuccess,
    TargetApproval,
    TargetApproveSuccess,
    TargetCancelSuccess,
    TargetExchangeError,
    TargetExchangeOperation,
    TargetExchangeRefusal,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    TargetSeatBootProofSuccess,
    TargetSeatObservationSuccess,
    encode_target_exchange_response,
    encode_target_execution_result_record,
)


def _invocation() -> Invocation:
    return Invocation(
        argv=(b"/usr/bin/id", b"--user"),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
        output_machine=b"requester-broker",
        output_uid=1_000,
    )


def _invocation_record(invocation: Invocation) -> bytes:
    return b"".join(
        (
            b"PIV\x01",
            len(invocation.argv).to_bytes(4, "big"),
            *(
                len(argument).to_bytes(4, "big") + argument
                for argument in invocation.argv
            ),
            len(invocation.executable_path).to_bytes(4, "big")
            + invocation.executable_path,
            len(invocation.executable_identity).to_bytes(4, "big")
            + invocation.executable_identity,
            len(invocation.working_directory).to_bytes(4, "big")
            + invocation.working_directory,
            len(invocation.environment_policy).to_bytes(4, "big")
            + invocation.environment_policy,
            b"\0",
            len(invocation.output_machine).to_bytes(4, "big")
            + invocation.output_machine,
            invocation.output_uid.to_bytes(4, "big"),
        )
    )


def _origin_record(proof: OriginProof) -> bytes:
    return b"".join(
        (
            b"POR\x01",
            proof.route_id,
            proof.request_id,
            proof.target_preflight_nonce,
            struct.pack(">Q", proof.caller_uid),
            struct.pack(">Q", proof.caller_pid),
            struct.pack(">Q", proof.caller_start_identity),
            len(proof.invocation_digest).to_bytes(4, "big"),
            proof.invocation_digest,
            len(proof.requester_broker.value).to_bytes(4, "big"),
            proof.requester_broker.value,
        )
    )


@dataclass(frozen=True, slots=True)
class Fixture:
    route: TargetExchangeRoute
    prepare: TargetPrepareRequest
    approval: TargetApproval
    challenge: SignedTargetChallenge


def _prepare(
    *,
    invocation: Invocation,
    attestation: OriginProof,
    origin_signature: bytes = b"requester-origin-signature",
) -> TargetPrepareRequest:
    return TargetPrepareRequest(
        invocation=invocation,
        attestation=attestation,
        origin_record=_origin_record(attestation),
        origin_signature=origin_signature,
    )


def _challenge_for_prepare(
    request: TargetPrepareRequest, *, requester_identity: bytes | None = None
) -> SignedTargetChallenge:
    attestation = request.attestation
    challenge = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=attestation.request_id,
        target_preflight_nonce=attestation.target_preflight_nonce,
        broker_boot_identity=b"target-boot",
        policy_generation=7,
        route_id=attestation.route_id,
        approval_deadline_ns=120_000_000_000,
        requester=(
            b"requester-machine"
            if requester_identity is None
            else requester_identity
        ),
        target=b"target-route",
        seat=b"seat-broker",
        attested_original_caller_uid=attestation.caller_uid,
        attested_original_caller_pid=attestation.caller_pid,
        attested_original_caller_start_identity=attestation.caller_start_identity,
        execution_uid=0,
        selected_key=b"SHA256:0406",
        administrator_policy=b"administrator-policy-v1",
        origin_proof_binding=origin_proof_binding_digest(
            request.origin_record, request.origin_signature
        ),
        invocation=request.invocation,
    )
    return SignedTargetChallenge(
        challenge=challenge,
        frame=encode_challenge_v2(challenge),
        signature=b"target-challenge-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=request.origin_record,
        origin_signature=request.origin_signature,
        origin_signer=attestation.requester_broker,
    )


def _fixture() -> Fixture:
    invocation = _invocation()
    proof = OriginProof(
        route_id=bytes(range(1, 17)),
        request_id=bytes(range(21, 37)),
        target_preflight_nonce=bytes(range(41, 73)),
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=hashlib.sha256(_invocation_record(invocation)).digest(),
        requester_broker=PublicKey(b"requester-broker"),
    )
    prepare = _prepare(invocation=invocation, attestation=proof)
    challenge = _challenge_for_prepare(prepare)
    approval_record = approval_record_v2_for_challenge(challenge.challenge)
    return Fixture(
        route=TargetExchangeRoute(
            route_id=proof.route_id,
            target_identity=b"target-route",
            requester_identity=b"requester-machine",
            target_broker_pin=PublicKey(b"target-broker"),
        ),
        prepare=prepare,
        approval=TargetApproval(
            record=approval_record, signature=b"hardware-approval-signature"
        ),
        challenge=challenge,
    )


def _result(
    fixture: Fixture,
    operation: TargetExchangeOperation,
    *,
    request_id: bytes | None = None,
    route_id: bytes | None = None,
    target_preflight_nonce: bytes | None = None,
    challenge_digest: bytes | None = None,
    signer: PublicKey | None = None,
    kind: TargetOutcomeKind = TargetOutcomeKind.COMMITTED,
) -> SignedTargetExecutionResult:
    outcome = TargetExecutionOutcome(
        request_id=fixture.prepare.attestation.request_id
        if request_id is None
        else request_id,
        route_id=fixture.route.route_id if route_id is None else route_id,
        target_preflight_nonce=(
            fixture.approval.record.target_preflight_nonce
            if target_preflight_nonce is None
            else target_preflight_nonce
        ),
        challenge_digest=(
            fixture.approval.record.challenge_digest
            if challenge_digest is None
            else challenge_digest
        ),
        kind=kind,
        code=(
            0
            if kind is TargetOutcomeKind.EXITED
            else 15
            if kind is TargetOutcomeKind.SIGNALED
            else None
        ),
    )
    state = TargetExecutionResult(operation=operation, outcome=outcome)
    return SignedTargetExecutionResult(
        state=state,
        record=encode_target_execution_result_record(state),
        signature=b"target-result-signature",
        signer=fixture.route.target_broker_pin if signer is None else signer,
    )


@dataclass(slots=True)
class Channel:
    response: bytes
    sent: list[bytes] = field(default_factory=list)
    failure: OSError | None = None

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        if self.failure is not None:
            raise self.failure
        return self.response


@dataclass(slots=True)
class _SequenceChannel:
    responses: list[bytes]
    sent: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        if not self.responses:
            raise AssertionError("target exchange received an unexpected request")
        return self.responses.pop(0)


class VerifierFailure(Exception):
    """A verifier-specific failure outside the standard operating-system errors."""


@dataclass(slots=True)
class _BlockingResultVerifier:
    verification_started: Event = field(default_factory=Event)
    release_verification: Event = field(default_factory=Event)

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value, broker_pin, route_id, request_id
        return True

    def verify_result(
        self,
        value: SignedTargetExecutionResult,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value, broker_pin, route_id, request_id
        self.verification_started.set()
        return self.release_verification.wait(timeout=1.0)


@dataclass(slots=True)
class Verifier:
    challenges: bool = True
    results: bool = True
    failure: Exception | None = None
    challenge_pins: list[PublicKey] = field(default_factory=list)
    result_pins: list[PublicKey] = field(default_factory=list)
    challenge_bindings: list[tuple[bytes, bytes]] = field(default_factory=list)
    result_bindings: list[tuple[bytes, bytes]] = field(default_factory=list)

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value
        self.challenge_pins.append(broker_pin)
        self.challenge_bindings.append((route_id, request_id))
        if self.failure is not None:
            raise self.failure
        return self.challenges

    def verify_result(
        self,
        value: SignedTargetExecutionResult,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del value
        self.result_pins.append(broker_pin)
        self.result_bindings.append((route_id, request_id))
        if self.failure is not None:
            raise self.failure
        return self.results


def _client(
    response: bytes, fixture: Fixture, verifier: Verifier | None = None
) -> TargetExchangeClient:
    return TargetExchangeClient(
        route=fixture.route,
        channel=Channel(response),
        verifier=Verifier() if verifier is None else verifier,
    )


def _seat_boot_proof(fixture: Fixture) -> SignedSeatBootProof:
    attestation = fixture.prepare.attestation
    return SignedSeatBootProof(
        proof=SeatBootProof(
            request_id=attestation.request_id,
            route_id=attestation.route_id,
            target_preflight_nonce=attestation.target_preflight_nonce,
            target_broker=fixture.route.target_broker_pin,
            target_route=PublicKey(b"target-route"),
            seat_broker=PublicKey(b"seat-broker"),
            seat_route=PublicKey(b"seat-route"),
            target_boot_identity=b"t" * 32,
            seat_boot_identity=b"b" * 32,
        ),
        signature=b"seat-boot-signature",
    )


def _freshness_for_proof(
    proof: SignedSeatBootProof, *, nonce: bytes = b"f" * 32, sequence: int = 1
) -> SeatFreshnessChallenge:
    value = proof.proof
    return SeatFreshnessChallenge(
        context=SeatObservationContext(
            request_id=value.request_id,
            route_id=value.route_id,
            target_preflight_nonce=value.target_preflight_nonce,
            seat_broker=value.seat_broker,
            seat_boot_identity=value.seat_boot_identity,
        ),
        freshness_nonce=nonce,
        sequence=sequence,
    )


def _observation(challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
    return SignedSeatObservation(
        observation=SeatObservation(
            context=challenge.context,
            freshness_nonce=challenge.freshness_nonce,
            sequence=challenge.sequence,
            state=SeatObservationState.UNLOCKED,
        ),
        signature=b"seat-observation-signature",
    )


def test_seat_boot_proof_returns_only_a_route_and_proof_bound_freshness_challenge() -> (
    None
):
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    expected = _freshness_for_proof(proof)
    response = encode_target_exchange_response(
        TargetSeatBootProofSuccess(challenge=expected)
    )

    assert _client(response, fixture).seat_boot_proof(proof) == expected


def test_seat_observation_requires_next_route_bound_freshness_challenge() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof, sequence=3)
    observation = _observation(current)
    expected = _freshness_for_proof(proof, nonce=b"g" * 32, sequence=4)
    response = encode_target_exchange_response(
        TargetSeatObservationSuccess(next_challenge=expected)
    )

    assert _client(response, fixture).seat_observation(observation) == expected


def test_signed_commit_verification_blocks_a_queued_observation() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    observation = _observation(_freshness_for_proof(proof))
    committed = _result(fixture, TargetExchangeOperation.APPROVE)
    channel = _SequenceChannel(
        [encode_target_exchange_response(TargetApproveSuccess(committed))]
    )
    verifier = _BlockingResultVerifier()
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=verifier
    )
    approval_errors: list[BaseException] = []
    observation_errors: list[BaseException] = []
    observation_finished = Event()

    def approve() -> None:
        try:
            client.approve(fixture.approval)
        except BaseException as error:
            approval_errors.append(error)

    def send_observation() -> None:
        try:
            client.seat_observation(observation)
        except BaseException as error:
            observation_errors.append(error)
        finally:
            observation_finished.set()

    approval_thread = Thread(target=approve)
    observation_thread = Thread(target=send_observation)
    approval_thread.start()
    assert verifier.verification_started.wait(timeout=1.0)
    observation_thread.start()
    assert not observation_finished.wait(timeout=0.05)
    assert len(channel.sent) == 1

    verifier.release_verification.set()
    approval_thread.join(timeout=1.0)
    observation_thread.join(timeout=1.0)

    assert not approval_thread.is_alive()
    assert not observation_thread.is_alive()
    assert approval_errors == []
    assert len(observation_errors) == 1
    assert isinstance(observation_errors[0], TargetExchangeCommitVerified)
    assert len(channel.sent) == 1


def test_verified_committed_result_stops_the_matching_observation() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof)
    committed = _result(fixture, TargetExchangeOperation.APPROVE)
    channel = _SequenceChannel(
        [encode_target_exchange_response(TargetApproveSuccess(committed))]
    )
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=Verifier()
    )

    assert client.approve(fixture.approval) == committed
    with pytest.raises(TargetExchangeCommitVerified):
        client.seat_observation(_observation(current))
    assert len(channel.sent) == 1


def test_unverified_signed_commit_does_not_stop_observations() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof)
    expected = _freshness_for_proof(proof, nonce=b"g" * 32, sequence=2)
    committed = _result(fixture, TargetExchangeOperation.APPROVE)
    channel = _SequenceChannel(
        [
            encode_target_exchange_response(TargetApproveSuccess(committed)),
            encode_target_exchange_response(
                TargetSeatObservationSuccess(next_challenge=expected)
            ),
        ]
    )
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=Verifier(results=False)
    )

    with pytest.raises(TargetExchangeUncertainOutcome):
        client.approve(fixture.approval)
    assert client.seat_observation(_observation(current)) == expected
    assert len(channel.sent) == 2


@pytest.mark.parametrize("binding", ["request", "nonce"])
def test_signed_commit_does_not_stop_an_observation_with_another_binding(
    binding: Literal["request", "nonce"],
) -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof)
    other_context = (
        replace(current.context, request_id=b"x" * 16)
        if binding == "request"
        else replace(current.context, target_preflight_nonce=b"x" * 32)
    )
    other = replace(current, context=other_context)
    expected = replace(other, freshness_nonce=b"g" * 32, sequence=2)
    committed = _result(fixture, TargetExchangeOperation.APPROVE)
    channel = _SequenceChannel(
        [
            encode_target_exchange_response(TargetApproveSuccess(committed)),
            encode_target_exchange_response(
                TargetSeatObservationSuccess(next_challenge=expected)
            ),
        ]
    )
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=Verifier()
    )

    assert client.approve(fixture.approval) == committed
    assert client.seat_observation(_observation(other)) == expected
    assert len(channel.sent) == 2


def test_changed_signed_approval_result_binding_does_not_stop_observations() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof)
    expected = _freshness_for_proof(proof, nonce=b"g" * 32, sequence=2)
    changed_committed = _result(
        fixture,
        TargetExchangeOperation.APPROVE,
        target_preflight_nonce=b"n" * 32,
        challenge_digest=b"d" * 32,
    )
    channel = _SequenceChannel(
        [
            encode_target_exchange_response(TargetApproveSuccess(changed_committed)),
            encode_target_exchange_response(
                TargetSeatObservationSuccess(next_challenge=expected)
            ),
        ]
    )
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=Verifier()
    )

    with pytest.raises(TargetExchangeUncertainOutcome, match="challenge binding"):
        client.approve(fixture.approval)
    assert client.seat_observation(_observation(current)) == expected
    assert len(channel.sent) == 2


def test_changed_active_result_binding_remains_uncertain_after_commit() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    current = _freshness_for_proof(proof)
    committed = _result(fixture, TargetExchangeOperation.APPROVE)
    changed_result = _result(
        fixture,
        TargetExchangeOperation.ACTIVE_RESULT,
        target_preflight_nonce=b"n" * 32,
        challenge_digest=b"d" * 32,
        kind=TargetOutcomeKind.EXITED,
    )
    channel = _SequenceChannel(
        [
            encode_target_exchange_response(TargetApproveSuccess(committed)),
            encode_target_exchange_response(
                TargetActiveResultSuccess(changed_result)
            ),
        ]
    )
    client = TargetExchangeClient(
        route=fixture.route, channel=channel, verifier=Verifier()
    )

    assert client.approve(fixture.approval) == committed
    with pytest.raises(TargetExchangeUncertainOutcome, match="approval binding"):
        client.active_result(fixture.approval.record.request_id)
    with pytest.raises(TargetExchangeCommitVerified):
        client.seat_observation(_observation(current))
    assert len(channel.sent) == 2


def test_seat_boot_proof_rejects_a_freshness_challenge_for_another_route() -> None:
    fixture = _fixture()
    proof = _seat_boot_proof(fixture)
    expected = _freshness_for_proof(proof)
    response = encode_target_exchange_response(
        TargetSeatBootProofSuccess(
            challenge=replace(
                expected,
                context=replace(expected.context, route_id=b"z" * 16),
            )
        )
    )

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture).seat_boot_proof(proof)


def test_prepare_accepts_distinct_target_identity_and_broker_signer() -> None:
    fixture = _fixture()
    verifier = Verifier()
    response = encode_target_exchange_response(TargetPrepareSuccess(fixture.challenge))
    client = _client(response, fixture, verifier)

    assert fixture.challenge.challenge.target != fixture.challenge.signer.value
    assert client.prepare(fixture.prepare) == fixture.challenge
    assert verifier.challenge_pins == [fixture.route.target_broker_pin]
    assert verifier.challenge_bindings == [
        (fixture.route.route_id, fixture.prepare.attestation.request_id)
    ]


def test_prepare_accepts_machine_requester_identity_and_preserves_origin_broker() -> None:
    fixture = _fixture()
    requester_identity = b"requester-machine"
    route = replace(fixture.route, requester_identity=requester_identity)
    challenge = replace(
        fixture.challenge,
        challenge=replace(fixture.challenge.challenge, requester=requester_identity),
    )
    challenge = replace(challenge, frame=encode_challenge_v2(challenge.challenge))
    response = encode_target_exchange_response(TargetPrepareSuccess(challenge))

    assert challenge.challenge.requester != fixture.prepare.attestation.requester_broker.value
    assert challenge.origin_signer == fixture.prepare.attestation.requester_broker
    assert (
        TargetExchangeClient(
            route=route,
            channel=Channel(response),
            verifier=Verifier(),
        ).prepare(fixture.prepare)
        == challenge
    )


def test_prepare_rejects_swapped_target_and_requester_machine_identities() -> None:
    fixture = _fixture()
    requester_identity = b"requester-machine"
    route = replace(fixture.route, requester_identity=requester_identity)
    swapped = replace(
        fixture.challenge,
        challenge=replace(
            fixture.challenge.challenge,
            target=requester_identity,
            requester=fixture.route.target_identity,
        ),
    )
    swapped = replace(swapped, frame=encode_challenge_v2(swapped.challenge))
    response = encode_target_exchange_response(TargetPrepareSuccess(swapped))

    with pytest.raises(TargetExchangeUncertainOutcome):
        TargetExchangeClient(
            route=route,
            channel=Channel(response),
            verifier=Verifier(),
        ).prepare(fixture.prepare)


def _assert_prepare_is_uncertain(
    fixture: Fixture, challenge: SignedTargetChallenge
) -> None:
    response = encode_target_exchange_response(TargetPrepareSuccess(challenge))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture).prepare(fixture.prepare)


def test_prepare_rejects_a_different_target_preflight_nonce() -> None:
    fixture = _fixture()
    foreign_prepare = _prepare(
        invocation=fixture.prepare.invocation,
        attestation=replace(
            fixture.prepare.attestation,
            target_preflight_nonce=bytes(range(81, 113)),
        ),
    )

    _assert_prepare_is_uncertain(fixture, _challenge_for_prepare(foreign_prepare))


def test_prepare_rejects_a_different_enrolled_target_identity() -> None:
    fixture = _fixture()
    foreign = replace(
        fixture.challenge,
        challenge=replace(fixture.challenge.challenge, target=b"other-target-route"),
    )
    foreign = replace(foreign, frame=encode_challenge_v2(foreign.challenge))

    _assert_prepare_is_uncertain(fixture, foreign)


def test_prepare_rejects_a_different_requester_broker_identity() -> None:
    fixture = _fixture()
    foreign_prepare = _prepare(
        invocation=fixture.prepare.invocation,
        attestation=replace(
            fixture.prepare.attestation,
            requester_broker=PublicKey(b"other-requester-broker"),
        ),
    )

    _assert_prepare_is_uncertain(fixture, _challenge_for_prepare(foreign_prepare))


def test_prepare_rejects_a_different_invocation() -> None:
    fixture = _fixture()
    foreign_invocation = replace(fixture.prepare.invocation, working_directory=b"/tmp")
    foreign_prepare = _prepare(
        invocation=foreign_invocation,
        attestation=replace(
            fixture.prepare.attestation,
            invocation_digest=hashlib.sha256(
                _invocation_record(foreign_invocation)
            ).digest(),
        ),
    )

    _assert_prepare_is_uncertain(fixture, _challenge_for_prepare(foreign_prepare))


def test_prepare_rejects_a_different_origin_record() -> None:
    fixture = _fixture()
    foreign_prepare = _prepare(
        invocation=fixture.prepare.invocation,
        attestation=replace(fixture.prepare.attestation, caller_uid=1_001),
    )

    _assert_prepare_is_uncertain(fixture, _challenge_for_prepare(foreign_prepare))


def test_prepare_rejects_a_different_origin_signature() -> None:
    fixture = _fixture()
    foreign_prepare = _prepare(
        invocation=fixture.prepare.invocation,
        attestation=fixture.prepare.attestation,
        origin_signature=b"other-origin-signature",
    )

    _assert_prepare_is_uncertain(fixture, _challenge_for_prepare(foreign_prepare))


def test_prepare_rejects_a_different_origin_signer() -> None:
    fixture = _fixture()
    foreign_prepare = _prepare(
        invocation=fixture.prepare.invocation,
        attestation=replace(
            fixture.prepare.attestation,
            requester_broker=PublicKey(b"other-requester-broker"),
        ),
    )

    challenge = _challenge_for_prepare(
        foreign_prepare, requester_identity=fixture.route.requester_identity
    )
    _assert_prepare_is_uncertain(fixture, challenge)


@pytest.mark.parametrize(
    ("operation", "method"),
    [
        (TargetExchangeOperation.APPROVE, "approve"),
        (TargetExchangeOperation.CANCEL, "cancel"),
        (TargetExchangeOperation.ACTIVE_RESULT, "active_result"),
    ],
)
def test_result_operations_return_only_a_verified_bound_result(
    operation: TargetExchangeOperation,
    method: Literal["approve", "cancel", "active_result"],
) -> None:
    fixture = _fixture()
    result = _result(fixture, operation)
    response = (
        TargetApproveSuccess(result)
        if operation is TargetExchangeOperation.APPROVE
        else TargetCancelSuccess(result)
        if operation is TargetExchangeOperation.CANCEL
        else TargetActiveResultSuccess(result)
    )
    verifier = Verifier()
    client = _client(encode_target_exchange_response(response), fixture, verifier)

    received = (
        client.approve(fixture.approval)
        if method == "approve"
        else client.cancel(fixture.prepare.attestation.request_id)
        if method == "cancel"
        else client.active_result(fixture.prepare.attestation.request_id)
    )

    assert received == result
    assert verifier.result_pins == [fixture.route.target_broker_pin]
    assert verifier.result_bindings == [
        (fixture.route.route_id, fixture.prepare.attestation.request_id)
    ]


@pytest.mark.parametrize(
    "kind", [TargetOutcomeKind.UNKNOWN, TargetOutcomeKind.NOT_STARTED]
)
def test_approve_rejects_a_signed_nonexecution_outcome(kind: TargetOutcomeKind) -> None:
    fixture = _fixture()
    result = _result(fixture, TargetExchangeOperation.APPROVE, kind=kind)
    response = encode_target_exchange_response(TargetApproveSuccess(result))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture).approve(fixture.approval)


@pytest.mark.parametrize(
    "failure",
    [
        OSError("verifier socket failed"),
        ValueError("verifier rejected malformed signature"),
        VerifierFailure("verifier implementation failed"),
    ],
)
def test_challenge_verifier_failure_is_uncertain(failure: Exception) -> None:
    fixture = _fixture()
    response = encode_target_exchange_response(TargetPrepareSuccess(fixture.challenge))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture, Verifier(failure=failure)).prepare(fixture.prepare)


def test_execution_result_verifier_failure_is_uncertain() -> None:
    fixture = _fixture()
    result = _result(fixture, TargetExchangeOperation.APPROVE)
    response = encode_target_exchange_response(TargetApproveSuccess(result))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(
            response, fixture, Verifier(failure=OSError("verifier unavailable"))
        ).approve(fixture.approval)


def test_explicit_refusal_is_not_an_uncertain_transport_failure() -> None:
    fixture = _fixture()
    response = encode_target_exchange_response(
        TargetExchangeRefusal(
            operation=TargetExchangeOperation.CANCEL,
            error=TargetExchangeError.CANCELLED,
        )
    )

    with pytest.raises(TargetExchangeRefused) as raised:
        _client(response, fixture).cancel(fixture.prepare.attestation.request_id)

    assert raised.value.error is TargetExchangeError.CANCELLED


def test_result_with_another_enrolled_broker_pin_is_uncertain() -> None:
    fixture = _fixture()
    result = _result(
        fixture, TargetExchangeOperation.APPROVE, signer=PublicKey(b"other-broker")
    )
    response = encode_target_exchange_response(TargetApproveSuccess(result))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture).approve(fixture.approval)


def test_result_with_a_changed_request_identifier_is_uncertain() -> None:
    fixture = _fixture()
    result = _result(
        fixture,
        TargetExchangeOperation.CANCEL,
        request_id=bytes(range(101, 117)),
    )
    response = encode_target_exchange_response(TargetCancelSuccess(result))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture).cancel(fixture.prepare.attestation.request_id)


def test_malformed_or_unavailable_exchange_is_uncertain_without_retry() -> None:
    fixture = _fixture()
    malformed = _client(b"not-a-target-response", fixture)
    failed_channel = Channel(b"", failure=OSError("transport lost"))
    failed = TargetExchangeClient(
        route=fixture.route, channel=failed_channel, verifier=Verifier()
    )

    with pytest.raises(TargetExchangeUncertainOutcome):
        malformed.active_result(fixture.prepare.attestation.request_id)
    with pytest.raises(TargetExchangeUncertainOutcome):
        failed.active_result(fixture.prepare.attestation.request_id)

    assert len(failed_channel.sent) == 1


def test_signature_verifier_rejection_is_uncertain() -> None:
    fixture = _fixture()
    response = encode_target_exchange_response(TargetPrepareSuccess(fixture.challenge))

    with pytest.raises(TargetExchangeUncertainOutcome):
        _client(response, fixture, Verifier(challenges=False)).prepare(fixture.prepare)
