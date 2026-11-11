"""RED contract for the uninstalled direct queued guest-proof driver.

These byte-only fixtures exercise Python transport composition only.  They do
not represent a Broker, a seat, an OutcomeStore, or guest-proof authority.
"""

from __future__ import annotations

import hashlib
import os
import socket
import sys
from dataclasses import dataclass, field, replace
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

import pytest
from privilege_direct_queued_controller import (
    DirectQueuedControllerClient,
    DirectQueuedControllerRoute,
    DirectQueuedControllerUnknownOutcome,
    PreparedDirectQueuedCommand,
)
from privilege_direct_queued_wire import (
    PreparedCommandBinding,
    QueuedCommandDispatch,
    QueuedCommandMode,
    QueuedOriginProofSuccess,
    decode_direct_queued_prepare_bind_request,
    encode_direct_queued_prepare_bind_reply,
    encode_queued_origin_proof_reply,
    encode_read_queued_dispatch_reply,
)
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_origin_wire import encode_origin_relay_response
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_requester_proof_wire import (
    encode_invocation_record,
    encode_origin_record,
)
from privilege_seat_approval_session import SeatApprovalOperation, SeatApprovalSession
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
from privilege_target_client import (
    TargetExchangeClient,
    TargetExchangeRoute,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetPrepareSuccess,
    TargetSeatBootProofSuccess,
    TargetSeatObservationSuccess,
    encode_target_exchange_response,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_REPOSITORY = Path(__file__).resolve().parents[1]
_DRIVER_PATH = _REPOSITORY / "privilege/lab/direct-queued-proof.py"
_EXCHANGE_PREFIXES = (b"PIRN\x01", b"PRAQ\x01", b"PIRO\x01", b"PTXQ\x01", b"PIPB\x01")


@dataclass(slots=True)
class _Channel:
    """A byte-only fixture channel, never a replacement Broker transport."""

    responses: list[bytes]
    sent: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        if not self.responses:
            raise AssertionError("unexpected transport request")
        return self.responses.pop(0)


@dataclass(frozen=True, slots=True)
class _Verifier:
    """Accept the fixture's target signature; wire binding stays real client code."""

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
        return False


@dataclass(slots=True)
class _Signer:
    proof: SignedSeatBootProof
    boot_requests: list[SeatSigningBootProofRequest] = field(default_factory=list)
    events: list[str] = field(default_factory=list)

    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        self.events.append("seat boot")
        self.boot_requests.append(request)
        return self.proof

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        return SignedSeatObservation(
            observation=SeatObservation(
                context=challenge.context,
                freshness_nonce=challenge.freshness_nonce,
                sequence=challenge.sequence,
                state=SeatObservationState.UNLOCKED,
            ),
            signature=b"fixture-seat-observation-signature",
        )


@dataclass(slots=True)
class _SeatController:
    approval: ApprovalV2
    origins: list[object] = field(default_factory=list)

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        del envelope
        self.origins.append(origin_sidecar)
        return self.approval


@dataclass(frozen=True, slots=True)
class _Fixture:
    route: DirectQueuedControllerRoute
    dispatch: QueuedCommandDispatch
    notice: OriginRelayPreflightSuccess
    challenge: SignedTargetChallenge
    origin: QueuedOriginProofSuccess


def _fixture() -> _Fixture:
    route_id = bytes(range(1, 17))
    request_id = bytes(range(21, 37))
    nonce = bytes(range(41, 73))
    invocation = Invocation(
        argv=(b"/usr/bin/true",),
        executable_path=b"/usr/bin/true",
        executable_identity=b"device:inode:mode",
        working_directory=b"/",
        environment_policy=b"environment-v1",
        output_machine=b"requester-broker",
        output_uid=1_000,
    )
    canonical_invocation = encode_invocation_record(invocation)
    invocation_digest = hashlib.sha256(canonical_invocation).digest()
    requester_pin = PublicKey(b"requester-broker")
    target_pin = PublicKey(b"target-broker")
    proof = OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=nonce,
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=invocation_digest,
        requester_broker=requester_pin,
    )
    record = encode_origin_record(proof)
    signature = b"origin-signature"
    challenge_value = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=request_id,
        target_preflight_nonce=nonce,
        broker_boot_identity=b"b" * 32,
        policy_generation=7,
        route_id=route_id,
        approval_deadline_ns=120_000_000_000,
        requester=b"requester-machine",
        target=b"target-machine",
        seat=b"seat-machine",
        attested_original_caller_uid=proof.caller_uid,
        attested_original_caller_pid=proof.caller_pid,
        attested_original_caller_start_identity=proof.caller_start_identity,
        execution_uid=0,
        selected_key=b"SHA256:0406",
        administrator_policy=b"administrator-policy-v1",
        origin_proof_binding=origin_proof_binding_digest(record, signature),
        invocation=invocation,
    )
    challenge = SignedTargetChallenge(
        challenge=challenge_value,
        frame=encode_challenge_v2(challenge_value),
        signature=b"target-signature",
        signer=target_pin,
        origin_record=record,
        origin_signature=signature,
        origin_signer=requester_pin,
    )
    route = DirectQueuedControllerRoute(
        route_id=route_id,
        requester_broker_pin=requester_pin,
        target_broker_pin=target_pin,
        target=TargetExchangeClient(
            route=TargetExchangeRoute(
                route_id=route_id,
                target_identity=b"target-machine",
                requester_identity=b"requester-machine",
                target_broker_pin=target_pin,
            ),
            channel=_Channel([]),
            verifier=_Verifier(),
        ),
    )
    dispatch = QueuedCommandDispatch(
        request_id=request_id,
        ticket=b"t" * 32,
        route_id=route_id,
        invocation=invocation,
        canonical_invocation=canonical_invocation,
        invocation_digest=invocation_digest,
        target_broker_pin=target_pin.value,
        requester_broker_pin=requester_pin.value,
        mode=QueuedCommandMode.direct,
        remaining_lifetime_ns=1,
    )
    notice = OriginRelayPreflightSuccess(
        request_id=request_id,
        route_id=route_id,
        target_nonce=nonce,
        target_boot_identity=b"b" * 32,
        policy_generation=7,
        invocation_digest=invocation_digest,
    )
    return _Fixture(
        route=route,
        dispatch=dispatch,
        notice=notice,
        challenge=challenge,
        origin=QueuedOriginProofSuccess(
            proof=proof,
            sidecar=OriginProofSidecar(record=record, signature=signature),
            requester_broker=requester_pin,
        ),
    )


def _seat_proof(challenge: SignedTargetChallenge) -> SignedSeatBootProof:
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
        signature=b"fixture-seat-boot-signature",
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


def _controller(
    fixture: _Fixture, channel: _Channel
) -> tuple[DirectQueuedControllerClient, TargetExchangeClient]:
    target = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=fixture.route.route_id,
            target_identity=b"target-machine",
            requester_identity=b"requester-machine",
            target_broker_pin=fixture.route.target_broker_pin,
        ),
        channel=channel,
        verifier=_Verifier(),
    )
    controller = DirectQueuedControllerClient.for_test(
        route=DirectQueuedControllerRoute(
            route_id=fixture.route.route_id,
            requester_broker_pin=fixture.route.requester_broker_pin,
            target_broker_pin=fixture.route.target_broker_pin,
            target=target,
        ),
        channel=channel,
    )
    return controller, target


def _prepare_responses(fixture: _Fixture, challenge: SignedTargetChallenge) -> list[bytes]:
    digest = approval_record_v2_for_challenge(challenge.challenge).challenge_digest
    return [
        encode_read_queued_dispatch_reply(fixture.dispatch),
        encode_origin_relay_response(fixture.notice),
        encode_queued_origin_proof_reply(fixture.origin),
        encode_target_exchange_response(TargetPrepareSuccess(challenge)),
        encode_direct_queued_prepare_bind_reply(
            PreparedCommandBinding(
                request_id=fixture.dispatch.request_id,
                route_id=fixture.route.route_id,
                target_preflight_nonce=fixture.notice.target_nonce,
                challenge_digest=digest,
            )
        ),
    ]


def _changed_challenge(
    fixture: _Fixture, change: str
) -> SignedTargetChallenge:
    record = fixture.challenge.origin_record
    signature = fixture.challenge.origin_signature
    signer = fixture.challenge.origin_signer
    if change == "record":
        record = encode_origin_record(replace(fixture.origin.proof, caller_pid=4_243))
    elif change == "signature":
        signature = b"different-origin-signature"
    else:
        signer = PublicKey(b"other-requester-broker")
        record = encode_origin_record(
            replace(fixture.origin.proof, requester_broker=signer)
        )
    value = replace(
        fixture.challenge.challenge,
        origin_proof_binding=origin_proof_binding_digest(record, signature),
    )
    return replace(
        fixture.challenge,
        challenge=value,
        frame=encode_challenge_v2(value),
        origin_record=record,
        origin_signature=signature,
        origin_signer=signer,
    )


def _load_driver() -> ModuleType:
    if not _DRIVER_PATH.is_file():
        pytest.fail("direct queued guest-proof driver has not been implemented")
    module = ModuleType("direct_queued_proof")
    sys.modules[module.__name__] = module
    SourceFileLoader(module.__name__, str(_DRIVER_PATH)).exec_module(module)
    return module


def test_leaf_hello_reports_its_client_socket_not_frontend_accepted_socket(
    tmp_path: Path,
) -> None:
    """Connected Unix endpoints have distinct inodes and both roles retain the right one."""
    driver = _load_driver()
    tmp_path.chmod(0o700)
    nonce = bytes(range(32))
    listener = driver.LeafNotificationListener.create(directory=tmp_path, nonce=nonce)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(str(listener.path))
        client_inode = os.fstat(client.fileno()).st_ino
        hello = driver.encode_leaf_hello(
            nonce=nonce, client_socket_inode=client_inode
        )
        assert client.send(hello) == len(hello)

        peer = listener.accept_original_leaf()

        assert peer.client_socket_inode == client_inode
        assert peer.accepted_socket_inode != peer.client_socket_inode
    finally:
        client.close()
        listener.close()


def _open_verified_seat_approval(
    controller: DirectQueuedControllerClient,
    session: SeatApprovalSession,
    target: TargetExchangeClient,
    *,
    after_prepare: Callable[[PreparedDirectQueuedCommand], None] | None = None,
) -> SeatApprovalOperation:
    driver = _load_driver()
    entrypoint = driver.__dict__.get("open_verified_seat_approval")
    if not callable(entrypoint):
        pytest.fail("direct queued guest-proof driver lacks its approval entrypoint")
    arguments: dict[str, object] = {
        "controller": controller,
        "session": session,
        "target": target,
    }
    if after_prepare is not None:
        arguments["after_prepare"] = after_prepare
    operation = entrypoint(**arguments)
    if not isinstance(operation, SeatApprovalOperation):
        pytest.fail("direct queued guest-proof driver returned no seat approval operation")
    return operation


def test_driver_opens_seat_approval_with_the_exact_verified_origin_sidecar() -> None:
    """Changing preparation-to-seat origin transport must stop the future driver."""
    fixture = _fixture()
    proof = _seat_proof(fixture.challenge)
    first_freshness = _freshness(proof, sequence=1)
    responses = _prepare_responses(fixture, fixture.challenge)
    responses.extend(
        (
            encode_target_exchange_response(TargetSeatBootProofSuccess(first_freshness)),
            encode_target_exchange_response(
                TargetSeatObservationSuccess(_freshness(proof, sequence=2))
            ),
        )
    )
    channel = _Channel(responses)
    controller, target = _controller(fixture, channel)
    signer = _Signer(proof)
    seat_controller = _SeatController(
        ApprovalV2(
            approval_record=encode_approval_record_v2(
                approval_record_v2_for_challenge(fixture.challenge.challenge)
            ),
            signature=b"fixture-pap2-signature",
        )
    )
    session = SeatApprovalSession(
        signer=signer,
        controller=seat_controller,
        observation_interval_seconds=1.0,
    )

    operation = _open_verified_seat_approval(controller, session, target)
    try:
        operation.approve()
    finally:
        operation.close_before_commit()

    assert signer.boot_requests == [
        SeatSigningBootProofRequest(fixture.challenge.frame, fixture.challenge.signature)
    ]
    assert seat_controller.origins == [
        OriginProofSidecar(
            record=fixture.challenge.origin_record,
            signature=fixture.challenge.origin_signature,
        )
    ]
    assert fixture.challenge.origin_signer == fixture.route.requester_broker_pin
    assert decode_direct_queued_prepare_bind_request(channel.sent[4])[3] == fixture.challenge
    assert [packet[:5] for packet in channel.sent[:5]] == list(_EXCHANGE_PREFIXES)


def test_driver_runs_turn_barrier_after_pipb_before_opening_the_seat() -> None:
    """Moving the leaf turn barrier before PIPB or after seat open is unsafe."""
    fixture = _fixture()
    proof = _seat_proof(fixture.challenge)
    first_freshness = _freshness(proof, sequence=1)
    responses = _prepare_responses(fixture, fixture.challenge)
    responses.extend(
        (
            encode_target_exchange_response(TargetSeatBootProofSuccess(first_freshness)),
            encode_target_exchange_response(
                TargetSeatObservationSuccess(_freshness(proof, sequence=2))
            ),
        )
    )
    channel = _Channel(responses)
    controller, target = _controller(fixture, channel)
    events: list[str] = []
    signer = _Signer(proof, events=events)
    seat_controller = _SeatController(
        ApprovalV2(
            approval_record=encode_approval_record_v2(
                approval_record_v2_for_challenge(fixture.challenge.challenge)
            ),
            signature=b"fixture-pap2-signature",
        )
    )
    session = SeatApprovalSession(
        signer=signer,
        controller=seat_controller,
        observation_interval_seconds=1.0,
    )
    prepared_values: list[PreparedDirectQueuedCommand] = []

    def attach_turn(prepared: PreparedDirectQueuedCommand) -> None:
        events.append("turn attached")
        prepared_values.append(prepared)
        assert [packet[:5] for packet in channel.sent] == list(_EXCHANGE_PREFIXES)

    operation = _open_verified_seat_approval(
        controller,
        session,
        target,
        after_prepare=attach_turn,
    )
    try:
        operation.approve()
    finally:
        operation.close_before_commit()

    assert prepared_values == [
        PreparedDirectQueuedCommand(
            request_id=fixture.dispatch.request_id,
            route_id=fixture.route.route_id,
            ticket_digest=hashlib.sha256(fixture.dispatch.ticket).digest(),
            target_preflight_nonce=fixture.notice.target_nonce,
            challenge_digest=approval_record_v2_for_challenge(
                fixture.challenge.challenge
            ).challenge_digest,
            challenge=fixture.challenge,
        )
    ]
    assert events == ["turn attached", "seat boot"]


def test_driver_consumes_preparation_when_turn_barrier_refuses() -> None:
    """A failed original-owner acknowledgement may not open the seat or retry PIPB."""
    fixture = _fixture()
    channel = _Channel(_prepare_responses(fixture, fixture.challenge))
    controller, target = _controller(fixture, channel)
    signer = _Signer(_seat_proof(fixture.challenge))
    session = SeatApprovalSession(
        signer=signer,
        controller=_SeatController(
            ApprovalV2(
                approval_record=encode_approval_record_v2(
                    approval_record_v2_for_challenge(fixture.challenge.challenge)
                ),
                signature=b"fixture-pap2-signature",
            )
        ),
    )

    def refuse_turn(prepared: PreparedDirectQueuedCommand) -> None:
        assert prepared.request_id == fixture.dispatch.request_id
        raise RuntimeError("original requester did not attach its turn")

    with pytest.raises(RuntimeError, match="did not attach"):
        _open_verified_seat_approval(
            controller,
            session,
            target,
            after_prepare=refuse_turn,
        )

    assert [packet[:5] for packet in channel.sent] == list(_EXCHANGE_PREFIXES)
    assert signer.boot_requests == []
    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _open_verified_seat_approval(controller, session, target)
    assert [packet[:5] for packet in channel.sent] == list(_EXCHANGE_PREFIXES)


@pytest.mark.parametrize("change", ["record", "signature", "signer"])
def test_driver_refuses_a_changed_target_origin_before_binding_or_seat_open(
    change: str,
) -> None:
    """A target PREPARE reply may not replace the already verified queued origin."""
    fixture = _fixture()
    changed = _changed_challenge(fixture, change)
    channel = _Channel(_prepare_responses(fixture, changed))
    controller, target = _controller(fixture, channel)
    proof = _seat_proof(fixture.challenge)
    signer = _Signer(proof)
    session = SeatApprovalSession(
        signer=signer,
        controller=_SeatController(
            ApprovalV2(
                approval_record=encode_approval_record_v2(
                    approval_record_v2_for_challenge(fixture.challenge.challenge)
                ),
                signature=b"fixture-pap2-signature",
            )
        ),
    )

    with pytest.raises(DirectQueuedControllerUnknownOutcome):
        _open_verified_seat_approval(controller, session, target)

    assert [packet[:5] for packet in channel.sent] == list(_EXCHANGE_PREFIXES[:4])
    assert signer.boot_requests == []
