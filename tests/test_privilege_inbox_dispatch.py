"""Socket-fixture tests for the frontend inbox dispatcher."""

from __future__ import annotations

import hashlib
import socket
import time
from dataclasses import dataclass, field, replace
from typing import Never

import pytest
from privilege_direct_queued_controller import PreparedDirectQueuedCommand
from privilege_inbox_freshness_wire import (
    InboxApprovalEnvelope,
    InboxApprovalReply,
    InboxBinding,
    InboxTargetRequest,
    decode_inbox_approval_envelope,
    decode_inbox_target_response,
    encode_inbox_approval_reply_delivery,
    encode_inbox_target_request,
)
from privilege_inbox_wire import InboxRegistrationChallenge
from privilege_origin_v2 import OriginProof
from privilege_protocol import Invocation, PublicKey
from privilege_protocol_v2 import (
    ChallengeV2,
    SignaturePurposeV2,
    approval_record_for_onward_challenge,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    encode_challenge_v2,
    onward_challenge_digest,
    origin_proof_binding_digest,
)
from privilege_queued_requester_wire import (
    QueuedCommandPhase,
    QueuedCommandReadiness,
)
from privilege_requester_proof_wire import (
    encode_invocation_record,
    encode_origin_record,
)
from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbe,
    TargetAdmissionProbeRequest,
    encode_target_admission_probe,
)
from privilege_target_client import TargetExchangeRefused
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetApproval,
    TargetExchangeError,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    encode_target_exchange_request,
    encode_target_prepare_success_tuple,
)

ROUTE_ID = b"r" * 16
SCOPE_ID = b"s" * 16
REQUEST_ID = b"q" * 16
INBOX_NONCE = b"i" * 32
SESSION_NONCE = b"a" * 32
TARGET_NONCE = b"t" * 32


def _binding(challenge: SignedTargetChallenge | None = None) -> InboxBinding:
    return InboxBinding(
        route_id=ROUTE_ID,
        scope_id=SCOPE_ID,
        inbox_nonce=INBOX_NONCE,
        approval_session_nonce=SESSION_NONCE,
        request_id=REQUEST_ID,
        target_preflight_nonce=TARGET_NONCE,
        challenge_digest=(
            b"d" * 32
            if challenge is None
            else onward_challenge_digest(challenge.challenge)
        ),
    )


def _challenge() -> SignedTargetChallenge:
    invocation = Invocation(
        argv=(b"/usr/bin/id",),
        executable_path=b"/usr/bin/id",
        executable_identity=b"dev:ino:mode",
        working_directory=b"/",
        environment_policy=b"environment-policy-v1",
        output_machine=b"requester-broker",
        output_uid=1_000,
    )
    origin_signature = b"origin-signature"
    origin = OriginProof(
        route_id=ROUTE_ID,
        request_id=REQUEST_ID,
        target_preflight_nonce=TARGET_NONCE,
        caller_uid=1_000,
        caller_pid=42,
        caller_start_identity=9,
        invocation_digest=hashlib.sha256(encode_invocation_record(invocation)).digest(),
        requester_broker=PublicKey(b"requester-broker"),
    )
    origin_record = encode_origin_record(origin)
    value = ChallengeV2(
        protocol_version=2,
        purpose=SignaturePurposeV2.CHALLENGE_V2,
        request_id=REQUEST_ID,
        target_preflight_nonce=TARGET_NONCE,
        broker_boot_identity=b"b" * 32,
        policy_generation=7,
        route_id=ROUTE_ID,
        approval_deadline_ns=1_000_000_000,
        requester=origin.requester_broker.value,
        target=b"target",
        seat=b"seat",
        attested_original_caller_uid=1_000,
        attested_original_caller_pid=42,
        attested_original_caller_start_identity=9,
        execution_uid=0,
        selected_key=b"SHA256:key",
        administrator_policy=b"administrator-policy",
        origin_proof_binding=origin_proof_binding_digest(
            origin_record, origin_signature
        ),
        invocation=invocation,
    )
    return SignedTargetChallenge(
        challenge=value,
        frame=encode_challenge_v2(value),
        signature=b"challenge-signature",
        signer=PublicKey(b"target-broker"),
        origin_record=origin_record,
        origin_signature=origin_signature,
        origin_signer=PublicKey(b"requester-broker"),
    )


def _challenge_v4() -> SignedTargetChallenge:
    base = _challenge()
    value = replace(
        base.challenge,
        protocol_version=4,
        purpose=SignaturePurposeV2.CHALLENGE_V4,
        selected_key=b"",
        allowed_keys=(b"SHA256:key-a", b"SHA256:key-b"),
        hint_key=b"SHA256:key-b",
    )
    return replace(base, challenge=value, frame=encode_challenge_v2(value))


def _prepared(challenge: SignedTargetChallenge) -> PreparedDirectQueuedCommand:
    return PreparedDirectQueuedCommand(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        ticket_digest=hashlib.sha256(b"ticket").digest(),
        target_preflight_nonce=TARGET_NONCE,
        challenge_digest=onward_challenge_digest(challenge.challenge),
        challenge=challenge,
    )


def _envelope(
    binding: InboxBinding, challenge: SignedTargetChallenge
) -> InboxApprovalEnvelope:
    return InboxApprovalEnvelope(
        binding=binding,
        challenge=encode_target_prepare_success_tuple(challenge),
        origin_record=challenge.origin_record,
        origin_signature=challenge.origin_signature,
        requester_broker_pin=challenge.origin_signer.value,
    )


def _result(
    challenge: SignedTargetChallenge, operation: TargetExchangeOperation
) -> SignedTargetExecutionResult:
    outcome = TargetExecutionOutcome(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        target_preflight_nonce=TARGET_NONCE,
        challenge_digest=onward_challenge_digest(challenge.challenge),
        kind=TargetOutcomeKind.COMMITTED,
    )
    state = TargetExecutionResult(operation=operation, outcome=outcome)
    from privilege_target_exchange import encode_target_execution_result_record

    return SignedTargetExecutionResult(
        state=state,
        record=encode_target_execution_result_record(state),
        signature=b"result-signature",
        signer=PublicKey(b"target-broker"),
    )


@dataclass(slots=True)
class _Controller:
    prepared: PreparedDirectQueuedCommand
    readiness_replies: list[QueuedCommandReadiness] = field(default_factory=list)
    calls: int = 0

    def prepare_next(self) -> PreparedDirectQueuedCommand:
        self.calls += 1
        return self.prepared

    def readiness(
        self, prepared: PreparedDirectQueuedCommand
    ) -> QueuedCommandReadiness:
        if prepared != self.prepared:
            raise AssertionError("runner changed prepared command")
        return self.readiness_replies.pop(0)


@dataclass(slots=True)
class _Target:
    challenge: SignedTargetChallenge
    wrong_seat_nonce: bool = False
    refuse_probe: bool = False
    cancel_fails: bool = False
    approvals: list[TargetApproval] = field(default_factory=list)
    cancellations: int = 0
    probes: list[bytes] = field(default_factory=list)

    def seat_boot_proof(self, proof: object) -> Never:
        del proof
        raise AssertionError("unexpected boot proof")

    def seat_observation(self, observation: object) -> Never:
        del observation
        raise AssertionError("unexpected observation")

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        if challenge != self.challenge:
            raise AssertionError("dispatcher changed the prepared challenge")
        self.probes.append(seat_nonce)
        if self.refuse_probe:
            raise TargetExchangeRefused(TargetExchangeError.DENIED)
        response_nonce = b"x" * 32 if self.wrong_seat_nonce else seat_nonce
        probe = TargetAdmissionProbe(
            request_id=REQUEST_ID,
            route_id=ROUTE_ID,
            seat_nonce=response_nonce,
            challenge_digest=onward_challenge_digest(self.challenge.challenge),
            target_boot_identity=b"b" * 32,
            remaining_lifetime_ns=1_000_000,
        )
        return SignedTargetAdmissionProbe(
            probe=probe,
            record=encode_target_admission_probe(probe),
            signature=b"probe-signature",
            signer=PublicKey(b"target-broker"),
        )

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        self.approvals.append(approval)
        return _result(self.challenge, TargetExchangeOperation.APPROVE)

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        assert request_id == REQUEST_ID
        self.cancellations += 1
        if self.cancel_fails:
            raise ValueError("target cancellation connection was lost")
        return _result(self.challenge, TargetExchangeOperation.CANCEL)


def _readiness(phase: QueuedCommandPhase) -> QueuedCommandReadiness:
    return QueuedCommandReadiness(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        phase=phase,
        remaining_lifetime_ns=1_000_000_000,
    )


def _registration() -> InboxRegistrationChallenge:
    return InboxRegistrationChallenge(
        route_id=ROUTE_ID,
        scope_id=SCOPE_ID,
        inbox_nonce=INBOX_NONCE,
        selected_key=b"\x04\x07",
        common_generation=9,
    )


def test_runner_does_not_deposit_before_original_owner_confirms_turn() -> None:
    """Changing turn-confirmed to prepared must keep PIFM off the notification socket."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatchRunner,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    controller = _Controller(
        _prepared(challenge), [_readiness(QueuedCommandPhase.prepared)]
    )
    target = _Target(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    ticks = iter((0.0, 0.01))
    try:
        runner = InboxApprovalDispatchRunner.for_test(
            endpoint=frontend,
            controller=controller,
            target=target,
            deadline_monotonic=0.01,
            clock=lambda: next(ticks),
            sleeper=lambda _seconds: None,
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome) as failure:
            runner.run_next(_registration())
        relay.settimeout(0.01)
        with pytest.raises(TimeoutError):
            relay.recv(65_536)
        assert controller.calls == 1
        assert not target.approvals
        assert failure.value.diagnostic.stage == "turn"
        assert failure.value.diagnostic.request_id == REQUEST_ID
    finally:
        frontend.close()
        relay.close()


def test_runner_tightens_its_wait_to_the_native_remaining_lifetime() -> None:
    """Replacing the native lifetime with the initial deadline must still block PIFM."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatchRunner,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    controller = _Controller(
        _prepared(challenge),
        [
            QueuedCommandReadiness(
                REQUEST_ID,
                ROUTE_ID,
                QueuedCommandPhase.prepared,
                1,
            )
        ],
    )
    target = _Target(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    ticks = iter((0.0, 0.000_001))
    try:
        runner = InboxApprovalDispatchRunner.for_test(
            endpoint=frontend,
            controller=controller,
            target=target,
            deadline_monotonic=1.0,
            clock=lambda: next(ticks),
            sleeper=lambda _seconds: None,
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            runner.run_next(_registration())
        relay.settimeout(0.01)
        with pytest.raises(TimeoutError):
            relay.recv(65_536)
    finally:
        frontend.close()
        relay.close()


@pytest.mark.parametrize("cancel_fails", [False, True])
def test_notification_open_failure_cancels_the_prepared_request(
    cancel_fails: bool,
) -> None:
    from privilege_inbox_dispatch import (
        InboxApprovalDispatchRunner,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    controller = _Controller(
        _prepared(challenge), [_readiness(QueuedCommandPhase.turn_confirmed)]
    )
    target = _Target(challenge, cancel_fails=cancel_fails)

    def unavailable() -> Never:
        raise OSError("notification connection unavailable")

    runner = InboxApprovalDispatchRunner(
        endpoint_factory=unavailable,
        controller=controller,
        target=target,
        deadline_monotonic=time.monotonic() + 1,
    )
    with pytest.raises(
        InboxApprovalDispatchUnknownOutcome, match="notification"
    ) as failure:
        runner.run_next(_registration())
    assert target.cancellations == 1
    assert not target.approvals
    assert failure.value.diagnostic.stage == "notification"
    assert failure.value.diagnostic.request_id == REQUEST_ID


def test_runner_keeps_the_prepared_id_when_readiness_reply_is_lost() -> None:
    """A lost readiness reply must not hide the already verified request correlation."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatchRunner,
        InboxApprovalDispatchUnknownOutcome,
    )

    @dataclass(slots=True)
    class LostReadinessController:
        prepared: PreparedDirectQueuedCommand

        def prepare_next(self) -> PreparedDirectQueuedCommand:
            return self.prepared

        def readiness(
            self, prepared: PreparedDirectQueuedCommand
        ) -> QueuedCommandReadiness:
            assert prepared == self.prepared
            raise OSError("transport reply lost")

    challenge = _challenge()

    def unreachable_endpoint() -> socket.socket:
        raise AssertionError("no endpoint")

    runner = InboxApprovalDispatchRunner(
        endpoint_factory=unreachable_endpoint,
        controller=LostReadinessController(_prepared(challenge)),
        target=_Target(challenge),
        deadline_monotonic=time.monotonic() + 1,
    )

    with pytest.raises(InboxApprovalDispatchUnknownOutcome) as failure:
        runner.run_next(_registration())

    assert failure.value.diagnostic.stage == "readiness"
    assert failure.value.diagnostic.request_id == REQUEST_ID


def test_runner_builds_pifm_from_prepared_signed_target_tuple() -> None:
    """Removing the target signature from PIFM must fail before the relay can receive it."""
    from privilege_inbox_dispatch import InboxApprovalDispatchRunner

    challenge = _challenge()
    controller = _Controller(
        _prepared(challenge), [_readiness(QueuedCommandPhase.turn_confirmed)]
    )
    target = _Target(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

    def open_notification() -> socket.socket:
        assert controller.calls == 1
        assert not controller.readiness_replies
        return frontend

    try:
        runner = InboxApprovalDispatchRunner(
            endpoint_factory=open_notification,
            controller=controller,
            target=target,
            deadline_monotonic=time.monotonic() + 1.0,
            session_nonce_factory=lambda: SESSION_NONCE,
        )
        reply = InboxApprovalReply(
            InboxBinding(
                ROUTE_ID,
                SCOPE_ID,
                INBOX_NONCE,
                SESSION_NONCE,
                REQUEST_ID,
                TARGET_NONCE,
                _binding(challenge).challenge_digest,
            ),
            encode_approval_record_v2(
                approval_record_v2_for_challenge(challenge.challenge)
            ),
            b"approval-signature",
        )
        relay.sendall(encode_inbox_approval_reply_delivery(reply))
        assert (
            runner.run_next(_registration()).state.operation
            is TargetExchangeOperation.APPROVE
        )
        envelope = decode_inbox_approval_envelope(relay.recv(65_536))
        assert envelope.challenge == encode_target_prepare_success_tuple(challenge)
        assert envelope.challenge != challenge.frame
        assert relay.recv(65_536).startswith(b"PIFT\x01")
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_refuses_wrong_pif_opcode_and_cancels_once() -> None:
    """Changing a PIFA tag to PIFB must not invoke the target admission operation."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        request = encode_inbox_target_request(
            InboxTargetRequest(
                binding=binding,
                operation=TargetExchangeOperation.ADMISSION_PROBE,
                request=encode_target_exchange_request(
                    TargetAdmissionProbeRequest(REQUEST_ID, ROUTE_ID, b"n" * 32)
                ),
            )
        )
        relay.sendall(b"PIFB\x01" + request[5:])
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert relay.recv(65_536).startswith(b"PIFM\x01")
        response = decode_inbox_target_response(relay.recv(65_536))
        assert response.operation is TargetExchangeOperation.CANCEL
        assert target.cancellations == 1
        assert not target.probes
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_refuses_a_foreign_approval_binding_without_approving() -> None:
    """Replacing a PIFR scope must cancel once and never call target approve."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    foreign = InboxBinding(
        route_id=ROUTE_ID,
        scope_id=b"z" * 16,
        inbox_nonce=INBOX_NONCE,
        approval_session_nonce=SESSION_NONCE,
        request_id=REQUEST_ID,
        target_preflight_nonce=TARGET_NONCE,
        challenge_digest=binding.challenge_digest,
    )
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(
            encode_inbox_approval_reply_delivery(
                InboxApprovalReply(
                    foreign,
                    encode_approval_record_v2(
                        approval_record_v2_for_challenge(challenge.challenge)
                    ),
                    b"approval-signature",
                )
            )
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert not target.approvals
        assert target.cancellations == 1
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_rejects_a_target_probe_with_a_changed_seat_nonce() -> None:
    """A target response that binds another nonce must not reach the relay as success."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge, wrong_seat_nonce=True)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(
            encode_inbox_target_request(
                InboxTargetRequest(
                    binding=binding,
                    operation=TargetExchangeOperation.ADMISSION_PROBE,
                    request=encode_target_exchange_request(
                        TargetAdmissionProbeRequest(REQUEST_ID, ROUTE_ID, b"n" * 32)
                    ),
                )
            )
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert relay.recv(65_536).startswith(b"PIFM\x01")
        response = decode_inbox_target_response(relay.recv(65_536))
        assert response.operation is TargetExchangeOperation.CANCEL
        assert target.probes == [b"n" * 32]
        assert target.cancellations == 1
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_uses_only_the_first_matching_approval_reply() -> None:
    """Processing a queued duplicate PIFR must not submit target approval twice."""
    from privilege_inbox_dispatch import InboxApprovalDispatcher

    challenge = _challenge()
    binding = _binding(challenge)
    reply = encode_inbox_approval_reply_delivery(
        InboxApprovalReply(
            binding,
            encode_approval_record_v2(
                approval_record_v2_for_challenge(challenge.challenge)
            ),
            b"approval-signature",
        )
    )
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(reply)
        relay.sendall(reply)
        result = InboxApprovalDispatcher(notification=notification, target=target).run(
            _envelope(binding, challenge), _prepared(challenge)
        )
        assert result.state.operation is TargetExchangeOperation.APPROVE
        assert relay.recv(65_536).startswith(b"PIFM\x01")
        assert relay.recv(65_536).startswith(b"PIFT\x01")
        assert len(target.approvals) == 1
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_honors_one_pifk_with_one_target_cancellation() -> None:
    """An explicit PIFK cancels once and cannot reach target approval."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(
            b"PIFK\x01"
            + ROUTE_ID
            + SCOPE_ID
            + INBOX_NONCE
            + SESSION_NONCE
            + REQUEST_ID
            + TARGET_NONCE
            + binding.challenge_digest
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert relay.recv(65_536).startswith(b"PIFM\x01")
        response = decode_inbox_target_response(relay.recv(65_536))
        assert response.operation is TargetExchangeOperation.CANCEL
        assert target.cancellations == 1
        assert not target.approvals
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_does_not_retry_a_lost_pifk_cancellation() -> None:
    """A lost cancellation reply must leave the prepared result unknown after one call."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge, cancel_fails=True)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(
            b"PIFK\x01"
            + ROUTE_ID
            + SCOPE_ID
            + INBOX_NONCE
            + SESSION_NONCE
            + REQUEST_ID
            + TARGET_NONCE
            + binding.challenge_digest
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert target.cancellations == 1
    finally:
        frontend.close()
        relay.close()


def test_dispatcher_forwards_a_target_admission_refusal_without_cancelling() -> None:
    """A typed target refusal must remain operation 7 PIFC, not become a second cancel."""
    from privilege_inbox_dispatch import (
        InboxApprovalDispatcher,
        InboxApprovalDispatchUnknownOutcome,
    )

    challenge = _challenge()
    binding = _binding(challenge)
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge, refuse_probe=True)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(
            encode_inbox_target_request(
                InboxTargetRequest(
                    binding=binding,
                    operation=TargetExchangeOperation.ADMISSION_PROBE,
                    request=encode_target_exchange_request(
                        TargetAdmissionProbeRequest(REQUEST_ID, ROUTE_ID, b"n" * 32)
                    ),
                )
            )
        )
        with pytest.raises(InboxApprovalDispatchUnknownOutcome):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert relay.recv(65_536).startswith(b"PIFM\x01")
        response = decode_inbox_target_response(relay.recv(65_536))
        assert response.operation is TargetExchangeOperation.ADMISSION_PROBE
        assert target.cancellations == 0
    finally:
        frontend.close()
        relay.close()


def _v4_run(key: bytes) -> tuple[_Target, object]:
    from privilege_inbox_dispatch import InboxApprovalDispatcher

    challenge = _challenge_v4()
    binding = _binding(challenge)
    reply = encode_inbox_approval_reply_delivery(
        InboxApprovalReply(
            binding,
            encode_approval_record_v2(
                approval_record_for_onward_challenge(challenge.challenge, key)
            ),
            b"approval-signature",
        )
    )
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(reply)
        result = InboxApprovalDispatcher(notification=notification, target=target).run(
            _envelope(binding, challenge), _prepared(challenge)
        )
    finally:
        frontend.close()
        relay.close()
    return target, result


@pytest.mark.parametrize("key", [b"SHA256:key-a", b"SHA256:key-b"])
def test_inbox_dispatch_accepts_pap4_for_listed_key(key: bytes) -> None:
    target, result = _v4_run(key)

    assert len(target.approvals) == 1
    assert target.approvals[0].record.selected_key == key
    assert target.approvals[0].record.protocol_version == 4
    assert result is not None


def test_inbox_dispatch_refuses_pap4_for_unlisted_key_without_approving() -> None:
    from privilege_inbox_dispatch import InboxApprovalDispatcher

    challenge = _challenge_v4()
    binding = _binding(challenge)
    listed = approval_record_for_onward_challenge(challenge.challenge, b"SHA256:key-a")
    reply = encode_inbox_approval_reply_delivery(
        InboxApprovalReply(
            binding,
            encode_approval_record_v2(replace(listed, selected_key=b"SHA256:other")),
            b"approval-signature",
        )
    )
    frontend, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    target = _Target(challenge)
    try:
        notification = InboxApprovalDispatcher.notification_for_test(
            endpoint=frontend,
            binding=binding,
            deadline_monotonic=time.monotonic() + 1.0,
        )
        relay.sendall(reply)
        with pytest.raises(Exception, match="changed prepared challenge"):
            InboxApprovalDispatcher(notification=notification, target=target).run(
                _envelope(binding, challenge), _prepared(challenge)
            )
        assert target.approvals == []
    finally:
        frontend.close()
        relay.close()
