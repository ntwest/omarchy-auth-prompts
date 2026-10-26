"""One invocation must keep origin, proof, seat, and target bindings together."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_origin_wire import (
    OriginRelayActivateRequest,
    OriginRelayActivateSuccess,
    OriginRelayPreflightSuccess,
    decode_origin_relay_request,
    encode_origin_relay_response,
)
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_v2_for_challenge,
    encode_challenge_v2,
    origin_proof_binding_digest,
)
from privilege_requester_proof_client import RequesterProofClient, RequesterProofRoute
from privilege_requester_proof_wire import (
    RequesterProofSuccess,
    decode_requester_proof_request,
    encode_requester_proof_response,
    invocation_digest,
)
from privilege_run_session import PrivilegeRunSession, RunSessionUnknownOutcome
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetApproval,
    TargetApproveRequest,
    TargetApproveSuccess,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    decode_target_exchange_request,
    encode_target_exchange_response,
    encode_target_execution_result_record,
)

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
TARGET_NONCE = bytes(range(33, 65))
TARGET_BROKER = PublicKey(b"target-broker")
TARGET_IDENTITY = b"target-route"
REQUESTER_BROKER = PublicKey(b"requester-broker")
REQUESTER_IDENTITY = b"requester-machine"
TARGET_BOOT_IDENTITY = b"b" * 32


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


def _origin_record(proof: OriginProof) -> bytes:
    return b"".join(
        (
            b"POR\x01",
            proof.route_id,
            proof.request_id,
            proof.target_preflight_nonce,
            proof.caller_uid.to_bytes(8, "big"),
            proof.caller_pid.to_bytes(8, "big"),
            proof.caller_start_identity.to_bytes(8, "big"),
            len(proof.invocation_digest).to_bytes(4, "big"),
            proof.invocation_digest,
            len(proof.requester_broker.value).to_bytes(4, "big"),
            proof.requester_broker.value,
        )
    )


@dataclass(slots=True)
class _RequesterProofs:
    events: list[str]
    sidecar: OriginProofSidecar

    def submit(
        self, *, notice: OriginRelayPreflightSuccess, invocation: Invocation
    ) -> OriginProofSidecar:
        self.events.append("requester-proof")
        assert notice.request_id == REQUEST_ID
        assert invocation == _invocation()
        return self.sidecar


@dataclass(slots=True)
class _Verifier:
    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        return (
            value.signer == broker_pin
            and value.challenge.route_id == route_id
            and value.challenge.request_id == request_id
        )

    def verify_result(
        self,
        value: SignedTargetExecutionResult,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        return (
            value.signer == broker_pin
            and value.state.outcome.route_id == route_id
            and value.state.outcome.request_id == request_id
        )


@dataclass(slots=True)
class _Relay:
    events: list[str]
    digest: bytes
    latest_challenge: SignedTargetChallenge | None = field(default=None, init=False)
    result: SignedTargetExecutionResult | None = field(default=None, init=False)

    def exchange(self, request: bytes) -> bytes:
        if request.startswith(b"PRAQ\x01"):
            return self._origin(request)
        if request.startswith(b"PRPQ\x01"):
            return self._requester_proof(request)
        return self._target(request)

    def _origin(self, packet: bytes) -> bytes:
        request = decode_origin_relay_request(packet)
        if isinstance(request, OriginRelayActivateRequest):
            self.events.append("activate")
            return encode_origin_relay_response(
                OriginRelayActivateSuccess(route_id=ROUTE_ID)
            )
        self.events.append("preflight")
        assert request.request_id == REQUEST_ID
        assert request.invocation_digest == self.digest
        return encode_origin_relay_response(
            OriginRelayPreflightSuccess(
                request_id=REQUEST_ID,
                route_id=ROUTE_ID,
                target_nonce=TARGET_NONCE,
                target_boot_identity=TARGET_BOOT_IDENTITY,
                policy_generation=7,
                invocation_digest=self.digest,
            )
        )

    def _requester_proof(self, packet: bytes) -> bytes:
        request = decode_requester_proof_request(packet)
        self.events.append("requester-proof")
        assert request.notice.request_id == REQUEST_ID
        assert request.notice.route_id == ROUTE_ID
        assert request.notice.target_nonce == TARGET_NONCE
        assert request.notice.target_boot_identity == TARGET_BOOT_IDENTITY
        assert request.notice.invocation_digest == self.digest
        proof = OriginProof(
            route_id=ROUTE_ID,
            request_id=REQUEST_ID,
            target_preflight_nonce=TARGET_NONCE,
            caller_uid=1_000,
            caller_pid=4_242,
            caller_start_identity=99,
            invocation_digest=self.digest,
            requester_broker=REQUESTER_BROKER,
        )
        sidecar = OriginProofSidecar(
            record=_origin_record(proof), signature=b"origin-signature"
        )
        return encode_requester_proof_response(
            RequesterProofSuccess(proof=proof, sidecar=sidecar)
        )

    def _target(self, packet: bytes) -> bytes:
        request = decode_target_exchange_request(packet, TargetExchangePacketMetadata())
        if isinstance(request, TargetPrepareRequest):
            self.events.append("prepare")
            self.latest_challenge = self._challenge(request)
            return encode_target_exchange_response(
                TargetPrepareSuccess(challenge=self.latest_challenge)
            )
        if not isinstance(request, TargetApproveRequest):
            raise AssertionError("relay received an unexpected target operation")
        self.events.append("approve")
        assert self.latest_challenge is not None
        approval = request.approval
        assert approval.record.request_id == REQUEST_ID
        assert approval.record.route_id == ROUTE_ID
        state = TargetExecutionResult(
            operation=TargetExchangeOperation.APPROVE,
            outcome=TargetExecutionOutcome(
                request_id=REQUEST_ID,
                route_id=ROUTE_ID,
                target_preflight_nonce=TARGET_NONCE,
                challenge_digest=approval.record.challenge_digest,
                kind=TargetOutcomeKind.COMMITTED,
            ),
        )
        self.result = SignedTargetExecutionResult(
            state=state,
            record=encode_target_execution_result_record(state),
            signature=b"target-result-signature",
            signer=TARGET_BROKER,
        )
        return encode_target_exchange_response(TargetApproveSuccess(result=self.result))

    def _challenge(self, request: TargetPrepareRequest) -> SignedTargetChallenge:
        proof = request.attestation
        assert proof.route_id == ROUTE_ID
        assert proof.request_id == REQUEST_ID
        assert proof.target_preflight_nonce == TARGET_NONCE
        assert proof.invocation_digest == self.digest
        challenge = ChallengeV2(
            protocol_version=2,
            purpose=SignaturePurposeV2.CHALLENGE_V2,
            request_id=REQUEST_ID,
            target_preflight_nonce=TARGET_NONCE,
            broker_boot_identity=TARGET_BOOT_IDENTITY,
            policy_generation=7,
            route_id=ROUTE_ID,
            approval_deadline_ns=120_000_000_000,
            requester=REQUESTER_IDENTITY,
            target=TARGET_IDENTITY,
            seat=b"seat-broker",
            attested_original_caller_uid=proof.caller_uid,
            attested_original_caller_pid=proof.caller_pid,
            attested_original_caller_start_identity=proof.caller_start_identity,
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
            signer=TARGET_BROKER,
            origin_record=request.origin_record,
            origin_signature=request.origin_signature,
            origin_signer=REQUESTER_BROKER,
        )


@dataclass(slots=True)
class _SeatOperation:
    challenge: SignedTargetChallenge
    events: list[str]
    fail: bool = False
    cleanup_error: bool = False

    def approve(self) -> TargetApproval:
        self.events.append("seat")
        if self.fail:
            raise RuntimeError("seat cancelled")
        return TargetApproval(
            record=approval_record_v2_for_challenge(self.challenge.challenge),
            signature=b"hardware-approval-signature",
        )

    def check(self) -> None:
        self.events.append("seat-check")

    def close_after_failure(self) -> Exception | None:
        self.events.append("seat-close-failure")
        return RuntimeError("cleanup failed") if self.cleanup_error else None

    def finish_after_target(self) -> Exception | None:
        self.events.append("seat-finish")
        return RuntimeError("cleanup failed") if self.cleanup_error else None


@dataclass(slots=True)
class _Seat:
    events: list[str]
    fail: bool = False
    cleanup_error: bool = False

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: object,
    ) -> _SeatOperation:
        self.events.append("seat-open")
        del target
        assert origin.record == challenge.origin_record
        return _SeatOperation(
            events=self.events,
            fail=self.fail,
            cleanup_error=self.cleanup_error,
            challenge=challenge,
        )


def _session(
    *, seat_fails: bool = False, cleanup_error: bool = False
) -> tuple[PrivilegeRunSession, _Relay, list[str]]:
    invocation = _invocation()
    digest = invocation_digest(invocation)
    proof = OriginProof(
        route_id=ROUTE_ID,
        request_id=REQUEST_ID,
        target_preflight_nonce=TARGET_NONCE,
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=digest,
        requester_broker=REQUESTER_BROKER,
    )
    sidecar = OriginProofSidecar(
        record=_origin_record(proof), signature=b"origin-signature"
    )
    events: list[str] = []
    relay = _Relay(events=events, digest=digest)
    session = PrivilegeRunSession(
        relay_channel=relay,
        route_id=ROUTE_ID,
        target_identity=TARGET_IDENTITY,
        requester_identity=REQUESTER_IDENTITY,
        target_broker_pin=TARGET_BROKER,
        target_verifier=_Verifier(),
        requester_proofs=_RequesterProofs(events=events, sidecar=sidecar),
        seat=_Seat(events=events, fail=seat_fails, cleanup_error=cleanup_error),
    )
    return session, relay, events


def _direct_session() -> tuple[PrivilegeRunSession, _Relay, list[str]]:
    invocation = _invocation()
    events: list[str] = []
    relay = _Relay(events=events, digest=invocation_digest(invocation))
    session = PrivilegeRunSession(
        relay_channel=relay,
        route_id=ROUTE_ID,
        target_identity=TARGET_IDENTITY,
        requester_identity=REQUESTER_IDENTITY,
        target_broker_pin=TARGET_BROKER,
        target_verifier=_Verifier(),
        requester_proofs=RequesterProofClient(
            route=RequesterProofRoute(
                route_id=ROUTE_ID, requester_broker=REQUESTER_BROKER
            ),
            channel=relay,
        ),
        seat=_Seat(events=events),
    )
    return session, relay, events


def test_run_uses_one_shared_relay_before_one_approval() -> None:
    session, relay, events = _session()

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result == relay.result
    assert events == [
        "activate",
        "preflight",
        "requester-proof",
        "prepare",
        "seat-open",
        "seat",
        "seat-check",
        "approve",
        "seat-finish",
    ]


def test_direct_run_keeps_origin_proof_and_prepare_on_the_same_relay() -> None:
    session, relay, events = _direct_session()

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result == relay.result
    assert events[:4] == ["activate", "preflight", "requester-proof", "prepare"]


def test_seat_failure_does_not_approve_or_cancel_automatically() -> None:
    session, _relay, events = _session(seat_fails=True)

    with pytest.raises(RunSessionUnknownOutcome, match="seat approval"):
        session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert events == [
        "activate",
        "preflight",
        "requester-proof",
        "prepare",
        "seat-open",
        "seat",
        "seat-close-failure",
    ]


def test_signed_target_result_survives_late_seat_cleanup_failure() -> None:
    session, relay, events = _session(cleanup_error=True)

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result == relay.result
    assert events[-2:] == ["approve", "seat-finish"]
