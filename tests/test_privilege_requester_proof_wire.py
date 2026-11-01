"""Canonical PRPQ and PRPA codec contracts."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest
from privilege_origin_relay_client import OriginRelayPreflightSuccess
from privilege_protocol import Invocation
from privilege_requester_proof_wire import (
    RequesterProofProtocolError,
    RequesterProofRequest,
    decode_invocation_record,
    decode_requester_proof_request,
    decode_requester_proof_response,
    encode_invocation_record,
    encode_requester_proof_request,
)

_RAW_ENVIRONMENT_POLICY = bytes.fromhex(
    "3bd28ffc33f578296116b280920079313b69212246ccb37bc4a2438e6c7899bb"
)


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


def _request() -> RequesterProofRequest:
    invocation = _invocation()
    return RequesterProofRequest(
        notice=OriginRelayPreflightSuccess(
            request_id=bytes(range(1, 17)),
            route_id=bytes(range(17, 33)),
            target_nonce=bytes(range(33, 65)),
            target_boot_identity=bytes(range(65, 97)),
            policy_generation=7,
            invocation_digest=hashlib.sha256(encode_invocation_record(invocation)).digest(),
        ),
        invocation=invocation,
    )


def test_prpq_round_trip_preserves_the_complete_target_notice_and_invocation() -> None:
    request = _request()

    assert decode_requester_proof_request(encode_requester_proof_request(request)) == request


def test_prpq_accepts_a_binary_environment_policy_and_rejects_nul_text_fields() -> None:
    invocation = _invocation()
    binary_environment = Invocation(
        argv=invocation.argv,
        executable_path=invocation.executable_path,
        executable_identity=invocation.executable_identity,
        working_directory=invocation.working_directory,
        environment_policy=_RAW_ENVIRONMENT_POLICY,
        output_machine=invocation.output_machine,
        output_uid=invocation.output_uid,
    )
    assert decode_requester_proof_request(
        encode_requester_proof_request(
            RequesterProofRequest(
                notice=replace(
                    _request().notice,
                    invocation_digest=hashlib.sha256(
                        encode_invocation_record(binary_environment)
                    ).digest(),
                ),
                invocation=binary_environment,
            )
        )
    ).invocation == binary_environment

    broken = Invocation(
        argv=invocation.argv,
        executable_path=b"/usr/bin/\0id",
        executable_identity=invocation.executable_identity,
        working_directory=invocation.working_directory,
        environment_policy=invocation.environment_policy,
        output_machine=invocation.output_machine,
        output_uid=invocation.output_uid,
    )

    with pytest.raises(RequesterProofProtocolError):
        encode_invocation_record(broken)


def test_public_piv_decoder_requires_canonical_bytes_and_closed_stdin() -> None:
    """The public PIV parser keeps the same exact record rules as PRPQ."""
    invocation = _invocation()
    record = encode_invocation_record(invocation)

    assert decode_invocation_record(record) == invocation

    stdin_offset = record.index(b"\0", len(b"PIV\x01") + 4)
    with pytest.raises(RequesterProofProtocolError):
        decode_invocation_record(record[:stdin_offset] + b"\x01" + record[stdin_offset + 1 :])
    with pytest.raises(RequesterProofProtocolError):
        decode_invocation_record(record + b"trailing")


@pytest.mark.parametrize(
    "notice",
    [
        pytest.param(
            replace(_request().notice, target_boot_identity=b"too-short"),
            id="short-boot-identity",
        ),
        pytest.param(
            replace(_request().notice, policy_generation=0),
            id="zero-policy-generation",
        ),
    ],
)
def test_prpq_rejects_a_target_notice_outside_the_native_bounds(
    notice: OriginRelayPreflightSuccess,
) -> None:
    request = _request()

    with pytest.raises(RequesterProofProtocolError):
        encode_requester_proof_request(
            RequesterProofRequest(notice=notice, invocation=request.invocation)
        )


def test_prpa_rejects_an_unknown_refusal_value() -> None:
    with pytest.raises(RequesterProofProtocolError):
        decode_requester_proof_response(b"PRPA\x01\xff\x7f")
