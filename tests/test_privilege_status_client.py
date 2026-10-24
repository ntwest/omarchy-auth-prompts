"""Detached two-stage status recovery uses one signed proof and no retry."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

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
from privilege_status_client import StatusRecoveryClient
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

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(
        request_id=_REQUEST, broker_pin=_TARGET
    )

    assert result.kind is RecoveryStatusKind.COMMITTED
    assert result.authenticated
    assert len(exchange.requests) == 2
    assert signer.calls == [SignedStatusEnvelope(challenge, b"target-signature")]
    assert isinstance(decode_status_wire_request(exchange.requests[1]), StatusAnswerRequest)
    assert decode_status_wire_request(exchange.requests[0]) == StatusIssueRequest(_REQUEST)


def test_invalid_issue_stops_without_signing_or_retry() -> None:
    exchange = _Exchange([b"malformed"])
    signer = _Signer()

    result = StatusRecoveryClient(_recovery(), exchange, signer).recover(
        request_id=_REQUEST, broker_pin=_TARGET
    )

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

    result = StatusRecoveryClient(_recovery(), exchange, substituted).recover(
        request_id=_REQUEST, broker_pin=_TARGET
    )

    assert result.kind is RecoveryStatusKind.UNKNOWN
    assert len(exchange.requests) == 1
