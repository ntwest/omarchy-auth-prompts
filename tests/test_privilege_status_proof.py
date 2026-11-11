"""Requester-side PST proof bytes match the native status record grammar."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest
from privilege_status import (
    StatusChallengeRecord,
    StatusProtocolError,
    VerifiedStatusChallenge,
    encode_status_challenge,
    encode_status_proof,
)

_REQUEST = bytes(range(1, 17))
_ROUTE = bytes(range(17, 33))
_NONCE = bytes(range(33, 65))
_BOOT = bytes(range(32))
_REQUESTER = b"requester-broker"


def _verified() -> VerifiedStatusChallenge:
    record = StatusChallengeRecord(
        request_id=_REQUEST,
        route_id=_ROUTE,
        target_nonce=_NONCE,
        target_boot_identity=_BOOT,
        policy_generation=7,
        target_broker=b"target-broker",
        requester_broker=_REQUESTER,
        requester_uid=1000,
        response_deadline_ns=120_000_000_000,
    )
    encoded = encode_status_challenge(
        request_id=record.request_id,
        route_id=record.route_id,
        target_nonce=record.target_nonce,
        target_boot_identity=record.target_boot_identity,
        policy_generation=record.policy_generation,
        target_broker=record.target_broker,
        requester_broker=record.requester_broker,
        requester_uid=record.requester_uid,
        response_deadline_ns=record.response_deadline_ns,
    )
    return VerifiedStatusChallenge(record, encoded, hashlib.sha256(encoded).digest())


def test_status_proof_matches_native_record_bytes() -> None:
    challenge = _verified()

    assert encode_status_proof(challenge) == b"".join(
        (
            b"PST\x01\x02",
            _REQUEST,
            _ROUTE,
            _NONCE,
            hashlib.sha256(challenge.encoded).digest(),
            len(_REQUESTER).to_bytes(4, "big"),
            _REQUESTER,
            (1000).to_bytes(4, "big"),
        )
    )


@pytest.mark.parametrize(
    "challenge",
    [
        replace(_verified(), challenge_digest=bytes(32)),
        replace(_verified(), encoded=b"invalid"),
        replace(_verified(), record=replace(_verified().record, requester_uid=0)),
        replace(_verified(), record=replace(_verified().record, target_nonce=bytes(32))),
    ],
)
def test_status_proof_refuses_tampered_verified_challenge(
    challenge: VerifiedStatusChallenge,
) -> None:
    with pytest.raises(StatusProtocolError):
        encode_status_proof(challenge)
