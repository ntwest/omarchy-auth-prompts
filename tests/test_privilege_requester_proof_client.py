"""Contracts for the one-shot requester-origin proof client."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

import pytest
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_protocol import Invocation, PublicKey
from privilege_requester_proof_client import (
    RequesterProofClient,
    RequesterProofRefused,
    RequesterProofRoute,
    RequesterProofUncertainOutcome,
)
from privilege_requester_proof_wire import (
    RequesterProofError,
    RequesterProofRefusal,
    RequesterProofSuccess,
    encode_invocation_record,
    encode_origin_record,
    encode_requester_proof_response,
)

if TYPE_CHECKING:
    from collections.abc import Callable

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
TARGET_NONCE = bytes(range(33, 65))
REQUESTER_BROKER = PublicKey(b"requester-broker")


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


def _notice(invocation: Invocation) -> OriginRelayPreflightSuccess:
    return OriginRelayPreflightSuccess(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        target_nonce=TARGET_NONCE,
        target_boot_identity=bytes(range(65, 97)),
        policy_generation=7,
        invocation_digest=hashlib.sha256(encode_invocation_record(invocation)).digest(),
    )


def _proof(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return OriginProof(
        route_id=notice.route_id,
        request_id=notice.request_id,
        target_preflight_nonce=notice.target_nonce,
        caller_uid=1_000,
        caller_pid=123,
        caller_start_identity=456,
        invocation_digest=notice.invocation_digest,
        requester_broker=REQUESTER_BROKER,
    )


@dataclass(slots=True)
class _Channel:
    replies: list[bytes]
    requests: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.requests.append(request)
        return self.replies.pop(0)


def _client(channel: _Channel) -> RequesterProofClient:
    return RequesterProofClient(
        route=RequesterProofRoute(
            route_id=ROUTE_ID, requester_broker=REQUESTER_BROKER
        ),
        channel=channel,
    )


def _wrong_route(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return replace(_proof(notice), route_id=bytes(range(81, 97)))


def _wrong_request(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return replace(_proof(notice), request_id=bytes(range(97, 113)))


def _wrong_nonce(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return replace(_proof(notice), target_preflight_nonce=bytes(range(1, 33)))


def _wrong_invocation(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return replace(_proof(notice), invocation_digest=bytes(range(1, 33)))


def _wrong_requester_broker(notice: OriginRelayPreflightSuccess) -> OriginProof:
    return replace(_proof(notice), requester_broker=PublicKey(b"other"))


def test_submit_returns_only_a_complete_origin_sidecar() -> None:
    invocation = _invocation()
    notice = _notice(invocation)
    proof = _proof(notice)
    sidecar = OriginProofSidecar(record=encode_origin_record(proof), signature=b"signature")
    channel = _Channel(
        [
            encode_requester_proof_response(
                RequesterProofSuccess(proof=proof, sidecar=sidecar)
            )
        ]
    )

    assert _client(channel).submit(notice=notice, invocation=invocation) == sidecar
    assert len(channel.requests) == 1


@pytest.mark.parametrize(
    "proof",
    [
        pytest.param(
            _wrong_route,
            id="wrong-route",
        ),
        pytest.param(
            _wrong_request,
            id="wrong-request",
        ),
        pytest.param(
            _wrong_nonce,
            id="wrong-nonce",
        ),
        pytest.param(
            _wrong_invocation,
            id="wrong-invocation",
        ),
        pytest.param(
            _wrong_requester_broker,
            id="wrong-requester-broker",
        ),
    ],
)
def test_submit_refuses_each_changed_origin_binding(
    proof: Callable[[OriginRelayPreflightSuccess], OriginProof],
) -> None:
    invocation = _invocation()
    notice = _notice(invocation)
    changed = proof(notice)
    channel = _Channel(
        [
            encode_requester_proof_response(
                RequesterProofSuccess(
                    proof=changed,
                    sidecar=OriginProofSidecar(
                        record=encode_origin_record(changed), signature=b"signature"
                    ),
                )
            )
        ]
    )

    with pytest.raises(RequesterProofUncertainOutcome):
        _client(channel).submit(notice=notice, invocation=invocation)

    assert len(channel.requests) == 1


def test_submit_preserves_a_typed_refusal_without_retrying() -> None:
    invocation = _invocation()
    channel = _Channel(
        [
            encode_requester_proof_response(
                RequesterProofRefusal(RequesterProofError.EXPIRED)
            )
        ]
    )

    with pytest.raises(RequesterProofRefused) as raised:
        _client(channel).submit(notice=_notice(invocation), invocation=invocation)

    assert raised.value.error is RequesterProofError.EXPIRED
    assert len(channel.requests) == 1


def test_submit_refuses_a_notice_with_a_changed_invocation_digest_before_transport() -> None:
    invocation = _invocation()
    notice = replace(_notice(invocation), invocation_digest=bytes(range(1, 33)))
    channel = _Channel([])

    with pytest.raises(RequesterProofUncertainOutcome):
        _client(channel).submit(notice=notice, invocation=invocation)

    assert channel.requests == []
