"""Fixed target and requester relays for detached recovery status."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import pytest
from privilege_protocol import PublicKey
from privilege_requester_status_proof_wire import (
    RequesterStatusProofRefusal,
    RequesterStatusProofSuccess,
    decode_requester_status_proof_request,
    encode_requester_status_proof_response,
)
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
    StatusRecoveryClient,
    StatusRecoveryRequest,
    StatusRecoveryRoute,
)
from privilege_status_transport import (
    PinnedStatusExchange,
    RequesterStatusProofRpc,
    StatusTransportError,
)
from privilege_status_wire import (
    StatusAnswerRequest,
    StatusAnswerResponse,
    StatusIssueRequest,
    StatusIssueResponse,
    StatusWireError,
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
    record: bytes,
    signature: bytes,
    key: PublicKey,
    purpose: StatusSignaturePurpose,
) -> VerifiedStatusRecord:
    if signature != b"target-signature":
        raise ValueError("bad target signature")
    return VerifiedStatusRecord(record, key, purpose)


def _verifier() -> StatusRecoveryVerifier:
    return StatusRecoveryVerifier(
        enrollment=StatusChallengeEnrollment(
            target_broker=_TARGET,
            route_id=_ROUTE,
            requester_broker=_REQUESTER,
            requester_uid=1000,
            policy_generation=7,
        ),
        native_verify=_verify,
    )


def _request(*, pin: PublicKey = _TARGET) -> StatusRecoveryRequest:
    return StatusRecoveryRequest(
        request_id=_REQUEST,
        route=StatusRecoveryRoute(route_id=_ROUTE, target_broker_pin=pin),
    )


@dataclass
class _TargetRelay:
    challenge: bytes = field(default_factory=_challenge)
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        request = decode_status_wire_request(message)
        if isinstance(request, StatusIssueRequest):
            return encode_status_wire_response(
                StatusIssueResponse(
                    SignedStatusEnvelope(self.challenge, b"target-signature")
                )
            )
        assert isinstance(request, StatusAnswerRequest)
        outcome = b"".join(
            (
                b"PST\x01\x03",
                _REQUEST,
                _ROUTE,
                _NONCE,
                hashlib.sha256(self.challenge).digest(),
                b"\x02",
            )
        )
        return encode_status_wire_response(
            StatusAnswerResponse(SignedStatusEnvelope(outcome, b"target-signature"))
        )


@dataclass
class _RequesterRelay:
    calls: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.calls.append(message)
        request = decode_requester_status_proof_request(message)
        challenge = _verifier().verify_challenge(
            request.challenge,
            broker_pin=_TARGET,
            request_id=_REQUEST,
        )
        assert challenge is not None
        return encode_requester_status_proof_response(
            RequesterStatusProofSuccess(
                SignedStatusEnvelope(
                    encode_status_proof(challenge),
                    b"requester-signature",
                )
            )
        )


@dataclass
class _ForbiddenActions:
    commands: int = 0
    approvals: int = 0
    ensure: int = 0
    routes: int = 0
    authentications: int = 0

    def submit_command(self) -> None:
        self.commands += 1

    def approve(self) -> None:
        self.approvals += 1

    def ensure_route(self) -> None:
        self.ensure += 1

    def open_route(self) -> None:
        self.routes += 1

    def authenticate(self) -> None:
        self.authentications += 1


def test_recovery_uses_distinct_target_and_original_requester_relays() -> None:
    target = _TargetRelay()
    requester = _RequesterRelay()
    seat = _RequesterRelay()
    client = StatusRecoveryClient(
        verifier=_verifier(),
        exchange=PinnedStatusExchange(relay=target),
        signer=RequesterStatusProofRpc(relay=requester),
    )

    recovered = client.recover(_request())

    assert recovered.kind is RecoveryStatusKind.COMMITTED
    assert recovered.authenticated
    assert len(target.calls) == 2
    assert decode_status_wire_request(target.calls[0]) == StatusIssueRequest(_REQUEST)
    assert isinstance(decode_status_wire_request(target.calls[1]), StatusAnswerRequest)
    assert len(requester.calls) == 1
    assert decode_requester_status_proof_request(
        requester.calls[0]
    ).challenge == SignedStatusEnvelope(_challenge(), b"target-signature")
    assert seat.calls == []


def test_recovery_after_expired_execution_scope_never_opens_a_route() -> None:
    target = _TargetRelay()
    requester = _RequesterRelay()
    forbidden = _ForbiddenActions()
    client = StatusRecoveryClient(
        verifier=_verifier(),
        exchange=PinnedStatusExchange(relay=target),
        signer=RequesterStatusProofRpc(relay=requester),
    )

    recovered = client.recover(_request())

    assert recovered.kind is RecoveryStatusKind.COMMITTED
    assert forbidden == _ForbiddenActions()


def test_status_failures_are_unknown_without_second_query() -> None:
    class RefusingRequesterRelay:
        calls: list[bytes]

        def __init__(self) -> None:
            self.calls = []

        def exchange(self, message: bytes) -> bytes:
            self.calls.append(message)
            return encode_requester_status_proof_response(
                RequesterStatusProofRefusal(StatusWireError.DENIED)
            )

    target = _TargetRelay()
    requester = RefusingRequesterRelay()
    client = StatusRecoveryClient(
        verifier=_verifier(),
        exchange=PinnedStatusExchange(relay=target),
        signer=RequesterStatusProofRpc(relay=requester),
    )

    recovered = client.recover(_request())

    assert recovered.kind is RecoveryStatusKind.UNKNOWN
    assert not recovered.authenticated
    assert len(target.calls) == 1
    assert len(requester.calls) == 1


def test_pinned_target_exchange_refuses_a_non_status_frame() -> None:
    target = _TargetRelay()

    with pytest.raises(StatusTransportError):
        PinnedStatusExchange(relay=target)(b"PSPQ\x01")

    assert target.calls == []


def test_requester_rpc_refuses_a_substituted_proof() -> None:
    class SubstitutingRequesterRelay:
        def exchange(self, message: bytes) -> bytes:
            request = decode_requester_status_proof_request(message)
            challenge = _verifier().verify_challenge(
                request.challenge,
                broker_pin=_TARGET,
                request_id=_REQUEST,
            )
            assert challenge is not None
            substituted = bytearray(encode_status_proof(challenge))
            substituted[-1] ^= 1
            return encode_requester_status_proof_response(
                RequesterStatusProofSuccess(
                    SignedStatusEnvelope(
                        bytes(substituted),
                        b"requester-signature",
                    )
                )
            )

    with pytest.raises(StatusTransportError):
        RequesterStatusProofRpc(relay=SubstitutingRequesterRelay())(
            SignedStatusEnvelope(_challenge(), b"target-signature")
        )
