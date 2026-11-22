"""One invocation must keep origin, proof, seat, and target bindings together."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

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
from privilege_requester_proof_wire import (
    invocation_digest as canonical_invocation_digest,
)
from privilege_run_session import (
    PrivilegeRunSession,
    RunPreparationObserver,
    RunSessionUnknownOutcome,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetActiveResultRequest,
    TargetActiveResultSuccess,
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

if TYPE_CHECKING:
    from collections.abc import Callable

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
    active_result: SignedTargetExecutionResult | None = field(default=None, init=False)
    active_kinds: list[TargetOutcomeKind] = field(
        default_factory=lambda: [TargetOutcomeKind.EXITED]
    )
    foreign_active_result: bool = False
    active_transport_failure: bool = False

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
        if isinstance(request, TargetActiveResultRequest):
            self.events.append("active-result")
            assert request.request_id == REQUEST_ID
            assert self.result is not None
            if self.active_transport_failure:
                raise ValueError("active result transport failed")
            kind = self.active_kinds.pop(0)
            outcome = replace(
                self.result.state.outcome,
                kind=kind,
                code=(
                    0
                    if kind is TargetOutcomeKind.EXITED
                    else 15
                    if kind is TargetOutcomeKind.SIGNALED
                    else None
                ),
                route_id=b"f" * 16 if self.foreign_active_result else ROUTE_ID,
            )
            state = TargetExecutionResult(
                operation=TargetExchangeOperation.ACTIVE_RESULT,
                outcome=outcome,
            )
            result = SignedTargetExecutionResult(
                state=state,
                record=encode_target_execution_result_record(state),
                signature=b"target-active-result-signature",
                signer=TARGET_BROKER,
            )
            self.active_result = result
            return encode_target_exchange_response(TargetActiveResultSuccess(result))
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


def _zero_clock() -> float:
    return 0.0


def _noop_sleep(_seconds: float) -> None:
    return None


def _session(
    *,
    seat_fails: bool = False,
    prepared_observer: RunPreparationObserver | None = None,
    cleanup_error: bool = False,
    active_kinds: list[TargetOutcomeKind] | None = None,
    foreign_active_result: bool = False,
    active_transport_failure: bool = False,
    clock: Callable[[], float] = _zero_clock,
    sleeper: Callable[[float], None] = _noop_sleep,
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
    relay = _Relay(
        events=events,
        digest=digest,
        active_kinds=(
            [TargetOutcomeKind.EXITED] if active_kinds is None else list(active_kinds)
        ),
        foreign_active_result=foreign_active_result,
        active_transport_failure=active_transport_failure,
    )
    session = PrivilegeRunSession(
        relay_channel=relay,
        route_id=ROUTE_ID,
        target_identity=TARGET_IDENTITY,
        requester_identity=REQUESTER_IDENTITY,
        target_broker_pin=TARGET_BROKER,
        target_verifier=_Verifier(),
        requester_proofs=_RequesterProofs(events=events, sidecar=sidecar),
        seat=_Seat(events=events, fail=seat_fails, cleanup_error=cleanup_error),
        deadline_monotonic=10.0,
        clock=clock,
        sleeper=sleeper,
        prepared_observer=prepared_observer,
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
        deadline_monotonic=10.0,
        clock=lambda: 0.0,
    )
    return session, relay, events


def test_run_uses_one_shared_relay_before_one_approval() -> None:
    session, relay, events = _session()

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result == relay.active_result
    assert events == [
        "activate",
        "preflight",
        "requester-proof",
        "prepare",
        "seat-open",
        "seat",
        "seat-check",
        "approve",
        "active-result",
        "seat-finish",
    ]


def test_direct_run_keeps_origin_proof_and_prepare_on_the_same_relay() -> None:
    session, relay, events = _direct_session()

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result == relay.active_result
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

    assert result == relay.active_result
    assert events[-3:] == ["approve", "active-result", "seat-finish"]


def test_committed_approval_polls_the_same_request_until_exit() -> None:
    sleeps: list[float] = []
    session, _relay, events = _session(
        active_kinds=[TargetOutcomeKind.COMMITTED, TargetOutcomeKind.EXITED],
        sleeper=sleeps.append,
    )

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result.state.operation is TargetExchangeOperation.ACTIVE_RESULT
    assert result.state.outcome.kind is TargetOutcomeKind.EXITED
    assert result.state.outcome.code == 0
    assert events.count("approve") == 1
    assert events.count("active-result") == 2
    assert events[-1] == "seat-finish"
    assert sleeps == [0.05]


def test_committed_approval_returns_a_signed_signal_result() -> None:
    session, _relay, events = _session(active_kinds=[TargetOutcomeKind.SIGNALED])

    result = session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert result.state.operation is TargetExchangeOperation.ACTIVE_RESULT
    assert result.state.outcome.kind is TargetOutcomeKind.SIGNALED
    assert result.state.outcome.code == 15
    assert events.count("approve") == 1
    assert events[-1] == "seat-finish"


@pytest.mark.parametrize(
    ("foreign_active_result", "active_transport_failure", "clock"),
    [
        pytest.param(True, False, _zero_clock, id="foreign-binding"),
        pytest.param(False, True, _zero_clock, id="active-transport-failure"),
        pytest.param(False, False, lambda: 10.0, id="lease-deadline"),
    ],
)
def test_committed_approval_without_a_bound_terminal_result_is_unknown(
    foreign_active_result: bool,
    active_transport_failure: bool,
    clock: Callable[[], float],
) -> None:
    session, _relay, events = _session(
        foreign_active_result=foreign_active_result,
        active_transport_failure=active_transport_failure,
        clock=clock,
    )

    with pytest.raises(RunSessionUnknownOutcome, match="stage=signed-exit"):
        session.run(request_id=REQUEST_ID, invocation=_invocation())

    assert events.count("approve") == 1
    assert events[-1] == "seat-close-failure"


@dataclass
class _PreparationObserver:
    events: list[str] = field(default_factory=list)
    failure: BaseException | None = None
    challenge: SignedTargetChallenge | None = None

    def prepared(
        self, *, challenge: SignedTargetChallenge, invocation_digest: bytes
    ) -> None:
        self.events.append("output-prepared")
        assert invocation_digest == canonical_invocation_digest(_invocation())
        self.challenge = challenge
        if self.failure is not None:
            raise self.failure


def test_prepared_observer_runs_after_verification_before_seat() -> None:
    observer = _PreparationObserver()
    session, relay, events = _session(prepared_observer=observer)
    observer.events = events
    result = session.run(request_id=REQUEST_ID, invocation=_invocation())
    assert result == relay.active_result
    assert observer.challenge == relay.latest_challenge
    assert (
        events.index("prepare")
        < events.index("output-prepared")
        < events.index("seat-open")
    )


@pytest.mark.parametrize("failure", [ValueError("attach"), RuntimeError("start")])
def test_prepared_observer_failure_never_opens_seat(failure: Exception) -> None:
    observer = _PreparationObserver(failure=failure)
    session, _relay, events = _session(prepared_observer=observer)
    observer.events = events
    with pytest.raises(RunSessionUnknownOutcome):
        session.run(request_id=REQUEST_ID, invocation=_invocation())
    assert events == [
        "activate",
        "preflight",
        "requester-proof",
        "prepare",
        "output-prepared",
    ]


def test_prepared_observer_preserves_process_interrupt() -> None:
    observer = _PreparationObserver(failure=KeyboardInterrupt())
    session, _relay, events = _session(prepared_observer=observer)
    observer.events = events
    with pytest.raises(KeyboardInterrupt):
        session.run(request_id=REQUEST_ID, invocation=_invocation())
    assert "seat-open" not in events
    assert "approve" not in events


def test_rejected_challenge_never_reaches_observer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject(
        self: _Verifier,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        del self, value, broker_pin, route_id, request_id
        return False

    monkeypatch.setattr(_Verifier, "verify_challenge", reject)
    observer = _PreparationObserver()
    session, _relay, events = _session(prepared_observer=observer)
    observer.events = events
    with pytest.raises(RunSessionUnknownOutcome):
        session.run(request_id=REQUEST_ID, invocation=_invocation())
    assert observer.challenge is None
    assert "output-prepared" not in events
    assert "seat-open" not in events


# Public software-only fixtures shared by the output-composition suite.
invocation_fixture = _invocation
run_session_fixture = _session
RelayFixture = _Relay
SeatFixture = _Seat
VerifierFixture = _Verifier
