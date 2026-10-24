"""Cross-language contract tests for PRAQ/PRAA v1 origin relay packets."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from privilege_origin_wire import (
    OriginRelayActivateRequest,
    OriginRelayActivateSuccess,
    OriginRelayErrorCode,
    OriginRelayOperation,
    OriginRelayPreflightRequest,
    OriginRelayPreflightSuccess,
    OriginRelayProtocolError,
    OriginRelayRefusal,
    decode_origin_relay_request,
    decode_origin_relay_response,
    encode_origin_relay_request,
    encode_origin_relay_response,
)

if TYPE_CHECKING:
    from collections.abc import Callable

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
NONCE = bytes(range(1, 33))
DIGEST = bytes(range(32))


def _preflight_success() -> OriginRelayPreflightSuccess:
    return OriginRelayPreflightSuccess(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        target_nonce=NONCE,
        target_boot_identity=b"boot\x00identity",
        policy_generation=7,
        invocation_digest=DIGEST,
    )


def test_activation_request_matches_native_praq_v1_vector() -> None:
    encoded = encode_origin_relay_request(OriginRelayActivateRequest(ROUTE_ID))

    assert encoded == b"PRAQ\x01\x00" + ROUTE_ID
    assert decode_origin_relay_request(encoded) == OriginRelayActivateRequest(ROUTE_ID)


def test_preflight_request_matches_native_praq_v1_vector() -> None:
    request = OriginRelayPreflightRequest(REQUEST_ID, DIGEST)

    encoded = encode_origin_relay_request(request)

    assert encoded == b"PRAQ\x01\x01" + REQUEST_ID + DIGEST
    assert decode_origin_relay_request(encoded) == request


def test_activation_response_matches_native_praa_v1_vector() -> None:
    encoded = encode_origin_relay_response(OriginRelayActivateSuccess(ROUTE_ID))

    assert encoded == b"PRAA\x01\x00\x00" + ROUTE_ID
    assert decode_origin_relay_response(encoded) == OriginRelayActivateSuccess(ROUTE_ID)


def test_preflight_response_preserves_target_issued_binary_fields() -> None:
    reply = _preflight_success()

    encoded = encode_origin_relay_response(reply)

    assert encoded == (
        b"PRAA\x01\x01\x00"
        + REQUEST_ID
        + ROUTE_ID
        + NONCE
        + b"\x00\x00\x00\rboot\x00identity"
        + b"\x00\x00\x00\x00\x00\x00\x00\x07"
        + DIGEST
    )
    assert decode_origin_relay_response(encoded) == reply


def test_refusal_preserves_operation_and_closed_error_code() -> None:
    refusal = OriginRelayRefusal(
        operation=OriginRelayOperation.preflight,
        code=OriginRelayErrorCode.expired,
    )
    encoded = encode_origin_relay_response(refusal)

    assert encoded == b"PRAA\x01\x01\xff\x03"
    with pytest.raises(OriginRelayRefusal) as raised:
        decode_origin_relay_response(encoded)
    assert raised.value.operation.value == 1
    assert raised.value.code is OriginRelayErrorCode.expired


def test_encoders_refuse_arbitrary_values_and_invalid_refusal_members() -> None:
    refusal = OriginRelayRefusal(
        operation=OriginRelayOperation.preflight,
        code=OriginRelayErrorCode.expired,
    )
    object.__setattr__(refusal, "operation", 9)

    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_request(object())
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_response(object())
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_response(refusal)

    object.__setattr__(refusal, "operation", OriginRelayOperation.preflight)
    object.__setattr__(refusal, "code", 8)
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_response(refusal)


def _truncated(value: bytes) -> bytes:
    return value[:-1]


def _trailing(value: bytes) -> bytes:
    return value + b"\x00"


def _unsupported_operation(value: bytes) -> bytes:
    return value[:5] + b"\x02" + value[6:]


def _zero_identifier(value: bytes) -> bytes:
    return value[:6] + (b"\x00" * 16) + value[22:]


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(_truncated, id="truncated"),
        pytest.param(_trailing, id="trailing"),
        pytest.param(_unsupported_operation, id="unsupported-operation"),
        pytest.param(_zero_identifier, id="zero-route"),
    ],
)
def test_request_decoder_refuses_noncanonical_packets(
    mutation: Callable[[bytes], bytes],
) -> None:
    with pytest.raises(OriginRelayProtocolError):
        decode_origin_relay_request(
            mutation(encode_origin_relay_request(OriginRelayActivateRequest(ROUTE_ID)))
        )


def test_request_encoder_refuses_zero_identifiers_and_wrong_digest_size() -> None:
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_request(OriginRelayActivateRequest(b"\x00" * 16))
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_request(OriginRelayPreflightRequest(REQUEST_ID, b"short"))


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(
            replace(_preflight_success(), target_nonce=b"\x00" * 32), id="zero-nonce"
        ),
        pytest.param(
            replace(_preflight_success(), target_boot_identity=b""), id="empty-boot"
        ),
        pytest.param(
            replace(_preflight_success(), policy_generation=0), id="zero-generation"
        ),
        pytest.param(
            replace(_preflight_success(), invocation_digest=b"short"), id="short-digest"
        ),
    ],
)
def test_response_encoder_refuses_invalid_target_issued_fields(
    reply: OriginRelayPreflightSuccess,
) -> None:
    with pytest.raises(OriginRelayProtocolError):
        encode_origin_relay_response(reply)


def test_response_decoder_refuses_unknown_tag_and_refusal_code() -> None:
    response = encode_origin_relay_response(_preflight_success())
    unknown_tag = response[:6] + b"\x10" + response[7:]

    with pytest.raises(OriginRelayProtocolError):
        decode_origin_relay_response(unknown_tag)
    with pytest.raises(OriginRelayProtocolError):
        decode_origin_relay_response(b"PRAA\x01\x01\xff\x07")
