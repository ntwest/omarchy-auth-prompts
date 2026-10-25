"""Typed origin-relay client behavior over an existing persistent stream."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

import pytest
from privilege_origin_relay_client import (
    OriginRelayClient,
    OriginRelayClientError,
    OriginRelayRefused,
    OriginRelayRoute,
    OriginRelayUncertainOutcome,
)
from privilege_origin_wire import (
    OriginRelayActivateSuccess,
    OriginRelayErrorCode,
    OriginRelayOperation,
    OriginRelayPreflightSuccess,
    OriginRelayRefusal,
    encode_origin_relay_response,
)

ROUTE_ID = bytes(range(1, 17))
REQUEST_ID = bytes(range(17, 33))
INVOCATION_DIGEST = bytes(range(32))
TARGET_NONCE = bytes(range(32, 64))


@dataclass(slots=True)
class _Channel:
    replies: list[bytes]
    requests: list[bytes] = field(default_factory=list)

    def exchange(self, request: bytes) -> bytes:
        self.requests.append(request)
        return self.replies.pop(0)


def _preflight_reply() -> OriginRelayPreflightSuccess:
    return OriginRelayPreflightSuccess(
        request_id=REQUEST_ID,
        route_id=ROUTE_ID,
        target_nonce=TARGET_NONCE,
        target_boot_identity=b"boot-identity",
        policy_generation=7,
        invocation_digest=INVOCATION_DIGEST,
    )


def _client(channel: _Channel) -> OriginRelayClient:
    return OriginRelayClient(route=OriginRelayRoute(route_id=ROUTE_ID), channel=channel)


def test_activate_accepts_only_the_enrolled_route() -> None:
    channel = _Channel(
        [encode_origin_relay_response(OriginRelayActivateSuccess(ROUTE_ID))]
    )

    _client(channel).activate()

    assert channel.requests == [b"PRAQ\x01\x00" + ROUTE_ID]


def test_activate_refuses_a_response_for_another_route() -> None:
    channel = _Channel(
        [encode_origin_relay_response(OriginRelayActivateSuccess(bytes(range(33, 49))))]
    )

    with pytest.raises(OriginRelayUncertainOutcome):
        _client(channel).activate()

    assert len(channel.requests) == 1


def test_preflight_returns_only_the_target_reply_bound_to_the_route_and_request() -> (
    None
):
    reply = _preflight_reply()
    channel = _Channel([encode_origin_relay_response(reply)])
    client = _client(channel)

    assert (
        client.preflight(request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST)
        == reply
    )
    assert channel.requests == [b"PRAQ\x01\x01" + REQUEST_ID + INVOCATION_DIGEST]


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(
            replace(_preflight_reply(), route_id=bytes(range(33, 49))),
            id="wrong-route",
        ),
        pytest.param(
            replace(_preflight_reply(), request_id=bytes(range(49, 65))),
            id="wrong-request",
        ),
        pytest.param(
            replace(_preflight_reply(), invocation_digest=bytes(range(64, 96))),
            id="wrong-invocation",
        ),
    ],
)
def test_preflight_refuses_a_target_reply_with_changed_bound_fields(
    reply: OriginRelayPreflightSuccess,
) -> None:
    channel = _Channel([encode_origin_relay_response(reply)])

    with pytest.raises(OriginRelayClientError):
        _client(channel).preflight(
            request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST
        )

    assert len(channel.requests) == 1


def test_preflight_preserves_a_matching_typed_refusal_without_retrying() -> None:
    channel = _Channel(
        [
            encode_origin_relay_response(
                OriginRelayRefusal(
                    operation=OriginRelayOperation.preflight,
                    code=OriginRelayErrorCode.expired,
                )
            )
        ]
    )

    with pytest.raises(OriginRelayRefused) as raised:
        _client(channel).preflight(
            request_id=REQUEST_ID, invocation_digest=INVOCATION_DIGEST
        )

    assert raised.value.code is OriginRelayErrorCode.expired
    assert len(channel.requests) == 1
