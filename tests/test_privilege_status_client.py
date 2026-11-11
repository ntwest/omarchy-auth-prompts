"""Detached two-stage status recovery uses one signed proof and no retry."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import pytest
from privilege_cli import TransportUnavailable
from privilege_protocol import PublicKey
from privilege_status import (
    RecoveryStatusKind,
    SignedStatusEnvelope,
    StatusChallengeEnrollment,
    StatusRecoveryVerifier,
    StatusSignaturePurpose,
    VerifiedStatusRecord,
    encode_status_challenge,
    encode_status_proof,
)
from privilege_status_client import (
    InactiveStatusRecoveryClient,
    StatusRecoveryClient,
    StatusRecoveryRequest,
    StatusRecoveryRoute,
)
from privilege_status_wire import (
    StatusAnswerRequest,
    StatusIssueRequest,
    StatusIssueResponse,
    decode_status_wire_request,
    encode_status_wire_response,
)

_REQUEST = bytes(range(1, 17))
_ROUTE = bytes(range(17, 33))
_NONCE = bytes(range(33, 65))
_TARGET = PublicKey(b"target-broker")
_REQUESTER = b"requester-broker"


def _request(*, route_id: bytes = _ROUTE, broker_pin: PublicKey = _TARGET) -> StatusRecoveryRequest:
    return StatusRecoveryRequest(
        request_id=_REQUEST,
        route=StatusRecoveryRoute(route_id=route_id, target_broker_pin=broker_pin),
    )


def test_recovery_route_requires_an_enrolled_target_broker_pin() -> None:
    with pytest.raises(ValueError, match="enrolled target route"):
        StatusRecoveryRoute(route_id=_ROUTE, target_broker_pin=b"not-a-public-key")


def _challenge() -> bytes:
    return encode_status_challenge(
        request_id=_REQUEST,
        route_id=_ROUTE,
        target_nonce=_NONCE,
        target_boot_identity=bytes(range(32)),
        policy_generation=7,
        target_broker=_TARGET.value,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        response_deadline_ns=120_000_000_000,
    )


def _verify(
    record: bytes, signature: bytes, key: PublicKey, purpose: StatusSignaturePurpose
) -> VerifiedStatusRecord:
    if signature != b"target-signature":
        raise ValueError("bad signature")
    return VerifiedStatusRecord(record, key, purpose)


def _recovery() -> StatusRecoveryVerifier:
    enrollment = StatusChallengeEnrollment(
        target_broker=_TARGET,
        route_id=_ROUTE,
        requester_broker=_REQUESTER,
        requester_uid=1000,
        policy_generation=7,
    )
    return StatusRecoveryVerifier(enrollment=enrollment, native_verify=_verify)


@dataclass
class _Exchange:
    responses: list[bytes]
    requests: list[bytes] = field(default_factory=list)

    def __call__(self, request: bytes) -> bytes:
        self.requests.append(request)
        return self.responses.pop(0)


@dataclass
class _Signer:
    calls: list[SignedStatusEnvelope] = field(default_factory=list)

    def __call__(self, target_challenge: SignedStatusEnvelope) -> SignedStatusEnvelope:
        self.calls.append(target_challenge)
        verified = StatusRecoveryVerifier(
            enrollment=StatusChallengeEnrollment(
                target_broker=_TARGET,
                route_id=_ROUTE,
                requester_broker=_REQUESTER,
                requester_uid=1000,
                policy_generation=7,
            ),
            native_verify=_verify,
        ).verify_challenge(
            target_challenge, broker_pin=_TARGET, request_id=_REQUEST
        )
        assert verified is not None
        return SignedStatusEnvelope(encode_status_proof(verified), b"requester-signature")


def test_client_issues_then_answers_once_with_exact_signed_proof() -> None:
    challenge = _challenge()
    outcome = b"".join(
        (
            b"PST\x01\x03",
            _REQUEST,
            _ROUTE,
            _NONCE,
            hashlib.sha256(challenge).digest(),
            b"\x02",
        )
    )
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(challenge, b"target-signature"))
            ),
            b"PSRS\x01\x02\x00"
            + len(outcome).to_bytes(4, "big")
            + outcome
            + len(b"target-signature").to_bytes(4, "big")
            + b"target-signature",
        ]
    )
    signer = _Signer()

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(_request())

    assert result.kind is RecoveryStatusKind.COMMITTED
    assert result.authenticated
    assert len(exchange.requests) == 2
    assert signer.calls == [SignedStatusEnvelope(challenge, b"target-signature")]
    assert isinstance(decode_status_wire_request(exchange.requests[1]), StatusAnswerRequest)
    assert decode_status_wire_request(exchange.requests[0]) == StatusIssueRequest(_REQUEST)


def test_invalid_issue_stops_without_signing_or_retry() -> None:
    exchange = _Exchange([b"malformed"])
    signer = _Signer()

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(_request())

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert not result.authenticated
    assert len(exchange.requests) == 1
    assert signer.calls == []


def test_signer_substitution_stops_before_answer() -> None:
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(_challenge(), b"target-signature"))
            )
        ]
    )

    def substituted(target_challenge: SignedStatusEnvelope) -> SignedStatusEnvelope:
        return SignedStatusEnvelope(target_challenge.record + b"x", b"requester-signature")

    result = StatusRecoveryClient(_recovery(), exchange, substituted).recover(_request())

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert len(exchange.requests) == 1


def test_recovery_refuses_a_target_broker_pin_substitution_before_proof() -> None:
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(_challenge(), b"target-signature"))
            )
        ]
    )
    signer = _Signer()

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(
        _request(broker_pin=PublicKey(b"different-target-broker"))
    )

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert not result.authenticated
    assert len(exchange.requests) == 1
    assert signer.calls == []


def test_recovery_refuses_a_route_substitution_before_proof() -> None:
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(_challenge(), b"target-signature"))
            )
        ]
    )
    signer = _Signer()

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(
        _request(route_id=bytes(range(65, 81)))
    )

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert not result.authenticated
    assert len(exchange.requests) == 1
    assert signer.calls == []


def test_expired_or_missing_durable_result_remains_authenticated_unknown() -> None:
    challenge = _challenge()
    expired = b"".join(
        (
            b"PST\x01\x03",
            _REQUEST,
            _ROUTE,
            _NONCE,
            hashlib.sha256(challenge).digest(),
            b"\x00",
        )
    )
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(challenge, b"target-signature"))
            ),
            b"PSRS\x01\x02\x00"
            + len(expired).to_bytes(4, "big")
            + expired
            + len(b"target-signature").to_bytes(4, "big")
            + b"target-signature",
        ]
    )

    result = StatusRecoveryClient(_recovery(), exchange, _Signer()).recover(_request())

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert result.authenticated
    assert len(exchange.requests) == 2


def test_cross_machine_or_account_proof_refusal_stops_without_a_status_retry() -> None:
    exchange = _Exchange(
        [
            encode_status_wire_response(
                StatusIssueResponse(SignedStatusEnvelope(_challenge(), b"target-signature"))
            )
        ]
    )

    def refused_proof(target_challenge: SignedStatusEnvelope) -> SignedStatusEnvelope:
        del target_challenge
        raise PermissionError("requester broker rejected this caller")

    result = StatusRecoveryClient(_recovery(), exchange, refused_proof).recover(_request())

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert not result.authenticated
    assert len(exchange.requests) == 1


def test_inactive_status_recovery_does_not_open_transport_or_execute_a_command() -> None:
    with pytest.raises(TransportUnavailable, match="refused before SSH"):
        InactiveStatusRecoveryClient().recover(_request())
