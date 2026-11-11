"""Tests for the controller-created sealed inbox helper protocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Never

import pytest
from privilege_inbox_helper import InboxApprovalTarget, SealedInboxApprovalHelper
from privilege_inbox_helper_wire import (
    InboxHelperCall,
    InboxHelperContext,
    InboxHelperOperation,
    InboxHelperProtocolError,
    decode_inbox_helper_call,
    decode_inbox_helper_context,
    encode_inbox_helper_call,
    encode_inbox_helper_context,
)
from privilege_origin_v2 import OriginProofSidecar
from privilege_protocol_v2 import ChallengeV2
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetApproval,
)


def _context() -> InboxHelperContext:
    return InboxHelperContext(
        approval_session_nonce=b"a" * 32,
        challenge_record=b"challenge",
        challenge_signature=b"challenge-signature",
        origin_record=b"origin",
        origin_signature=b"origin-signature",
        route_id=b"r" * 16,
        scope_id=b"s" * 16,
        inbox_nonce=b"i" * 32,
        request_id=b"q" * 16,
        target_preflight_nonce=b"t" * 32,
        challenge_digest=b"d" * 32,
        target_broker_pin=b"target-pin",
        requester_broker_pin=b"requester-pin",
        seat_broker_pin=b"seat-pin",
    )


def test_sihq_init_round_trips_an_immutable_no_authority_context() -> None:
    """Changing a bound tuple byte must fail before the approval runtime starts."""
    context = _context()
    encoded = encode_inbox_helper_context(context)

    assert encoded[:6] == b"SIHQ\x01\x01"
    assert decode_inbox_helper_context(encoded) == context

    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_context(encoded + b"x")


def test_siha_call_requires_the_controller_nonce_and_closed_operation_set() -> None:
    """A helper cannot turn its sealed socket into an arbitrary controller RPC."""
    call = InboxHelperCall(
        approval_session_nonce=b"a" * 32,
        operation=InboxHelperOperation.ADMISSION_PROBE,
        payload=b"n" * 32,
    )
    encoded = encode_inbox_helper_call(call)

    assert decode_inbox_helper_call(encoded, expected_nonce=b"a" * 32) == call
    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_call(encoded, expected_nonce=b"b" * 32)
    with pytest.raises(InboxHelperProtocolError):
        decode_inbox_helper_call(
            encoded[:38] + b"\x06" + encoded[39:], expected_nonce=b"a" * 32
        )


@dataclass(slots=True)
class _CancelledApprovalOperation:
    closed: bool = False
    cleanup_fails: bool = False

    def approve(self) -> Never:
        raise RuntimeError("purple touch card was cancelled")

    def close_after_failure(self) -> None:
        self.closed = True
        if self.cleanup_fails:
            raise RuntimeError("freshness cleanup failed")

    def finish_after_target(self) -> Never:
        raise AssertionError("cancelled approval must not finish after target approval")


@dataclass(slots=True)
class _CancelledApprovalSession:
    operation: _CancelledApprovalOperation

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: InboxApprovalTarget,
    ) -> _CancelledApprovalOperation:
        del challenge, origin, target
        return self.operation


@dataclass(slots=True)
class _CancellationTarget:
    requests: list[bytes] = field(default_factory=list)
    fail: bool = False

    def seat_boot_proof(self, proof: object) -> Never:
        del proof
        raise AssertionError("cancelled approval must not issue a boot proof")

    def seat_observation(self, observation: object) -> Never:
        del observation
        raise AssertionError("cancelled approval must not issue an observation")

    def admission_probe(
        self, *, challenge: object, seat_nonce: object
    ) -> Never:
        del challenge, seat_nonce
        raise AssertionError("cancelled approval must not issue an admission probe")

    def approve(self, approval: TargetApproval) -> Never:
        del approval
        raise AssertionError("cancelled approval must not reach target approval")

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        self.requests.append(request_id)
        if self.fail:
            raise RuntimeError("target cancellation transport failed")
        return object.__new__(SignedTargetExecutionResult)


def _challenge(request_id: bytes) -> SignedTargetChallenge:
    value = object.__new__(ChallengeV2)
    object.__setattr__(value, "request_id", request_id)
    challenge = object.__new__(SignedTargetChallenge)
    object.__setattr__(challenge, "challenge", value)
    return challenge


def test_helper_cancels_the_target_when_the_visible_approval_is_cancelled() -> None:
    """A card cancellation must reach the target before the sealed helper exits."""
    request_id = b"q" * 16
    operation = _CancelledApprovalOperation()
    target = _CancellationTarget()
    challenge = _challenge(request_id)

    with pytest.raises(RuntimeError, match="purple touch card was cancelled"):
        SealedInboxApprovalHelper(
            approval_session=_CancelledApprovalSession(operation),
            challenge=challenge,
            origin=OriginProofSidecar(b"origin", b"origin-signature"),
            target=target,
        ).run()

    assert operation.closed
    assert target.requests == [request_id]


def test_helper_preserves_card_cancellation_when_target_cancellation_fails() -> None:
    """A failed cancellation delivery must not replace the visible card's outcome."""
    request_id = b"q" * 16
    operation = _CancelledApprovalOperation()
    target = _CancellationTarget(fail=True)
    challenge = _challenge(request_id)

    with pytest.raises(RuntimeError, match="purple touch card was cancelled") as failure:
        SealedInboxApprovalHelper(
            approval_session=_CancelledApprovalSession(operation),
            challenge=challenge,
            origin=OriginProofSidecar(b"origin", b"origin-signature"),
            target=target,
        ).run()

    assert target.requests == [request_id]
    assert "target cancellation also failed" in failure.value.__notes__


def test_helper_cancels_the_target_when_local_cleanup_fails() -> None:
    """Freshness cleanup must not strand a prepared request after the card is cancelled."""
    request_id = b"q" * 16
    operation = _CancelledApprovalOperation(cleanup_fails=True)
    target = _CancellationTarget()

    with pytest.raises(RuntimeError, match="purple touch card was cancelled") as failure:
        SealedInboxApprovalHelper(
            approval_session=_CancelledApprovalSession(operation),
            challenge=_challenge(request_id),
            origin=OriginProofSidecar(b"origin", b"origin-signature"),
            target=target,
        ).run()

    assert operation.closed
    assert target.requests == [request_id]
    assert "local approval cleanup also failed" in failure.value.__notes__
