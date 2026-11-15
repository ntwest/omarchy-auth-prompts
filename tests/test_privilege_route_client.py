"""PRPC v1 route-only client codecs with a software packet transport."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest
from privilege_route_client import (
    LaunchRoute,
    OpenRoute,
    RouteProtocolError,
    encode_launch,
    encode_open,
)

if TYPE_CHECKING:
    from types import ModuleType


@runtime_checkable
class _PacketTransport(Protocol):
    def exchange(self, message: bytes) -> bytes:
        """Exchange exactly one packet without reconnecting or retrying."""
        ...


@dataclass
class _Transport:
    replies: list[bytes]
    sent: list[bytes] = field(default_factory=list)

    def exchange(self, message: bytes) -> bytes:
        self.sent.append(message)
        if not self.replies:
            raise AssertionError("route client attempted an unexpected retry")
        return self.replies.pop(0)


def _route_module() -> ModuleType:
    return import_module("privilege_route_client")


def _reply(operation: int, payload: bytes) -> bytes:
    return b"PRPS\x01" + bytes((operation,)) + len(payload).to_bytes(4, "big") + payload


ROUTE_A = bytes(range(16))
ROUTE_B = bytes(range(16, 32))
SCOPE_A = bytes(range(32, 48))


def test_open_request_matches_the_native_prpc_v1_fixture() -> None:
    """The Python encoder has the same bytes as broker_wire.cpp's open frame."""
    module = _route_module()
    request = module.OpenRoute(
        route_id=ROUTE_A,
        requested_lifetime_ns=600_000_000_000,
        selected_key=b"0407",
    )

    encoded = module.encode_open(request)

    assert encoded == (
        b"PRPC\x01\x01"
        + ROUTE_A
        + (600_000_000_000).to_bytes(8, "big")
        + b"\x00\x00\x00\x04"
        b"0407"
    )


def test_launch_request_preserves_ordered_binary_argv_without_a_shell() -> None:
    module = _route_module()
    request = module.LaunchRoute(route_id=ROUTE_A, argv=(b"/usr/bin/id", b"-u"))

    encoded = module.encode_launch(request)

    assert encoded == (
        b"PRPC\x01\x02" + ROUTE_A + b"\x00\x00\x00\x02"
        b"\x00\x00\x00\x0b/usr/bin/id\x00\x00\x00\x02-u"
    )


def test_client_binds_open_reply_to_the_submitted_route_and_calls_transport_once() -> (
    None
):
    module = _route_module()
    lease = (
        ROUTE_A + (598_000_000_000).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0407"
    )
    transport = _Transport(replies=[_reply(1, lease)])
    client = module.RouteClient(transport=transport)

    result = client.open(
        module.OpenRoute(
            ROUTE_A, requested_lifetime_ns=600_000_000_000, selected_key=b"0407"
        )
    )

    assert result.route_id == ROUTE_A
    assert result.remaining_lifetime_ns == 598_000_000_000
    assert result.selected_key == b"0407"
    assert len(transport.sent) == 1


def test_client_refuses_a_substituted_open_route_without_a_second_call() -> None:
    module = _route_module()
    lease = (
        ROUTE_B + (598_000_000_000).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0407"
    )
    transport = _Transport(replies=[_reply(1, lease)])

    with pytest.raises(module.RouteProtocolError):
        module.RouteClient(transport=transport).open(
            module.OpenRoute(
                ROUTE_A, requested_lifetime_ns=600_000_000_000, selected_key=b"0407"
            )
        )
    assert len(transport.sent) == 1


def test_launch_reply_binds_route_and_returns_one_scoped_reference() -> None:
    module = _route_module()
    payload = ROUTE_A + SCOPE_A + (120_000_000_000).to_bytes(8, "big")
    transport = _Transport(replies=[_reply(2, payload)])

    result = module.RouteClient(transport=transport).launch(
        module.LaunchRoute(ROUTE_A, argv=(b"/usr/bin/id", b"-u"))
    )

    assert result.route_id == ROUTE_A
    assert result.scope_id == SCOPE_A
    assert result.remaining_lifetime_ns == 120_000_000_000
    assert len(transport.sent) == 1


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"\x00", ("local", None)),
        (b"\x01" + ROUTE_B, ("remote", ROUTE_B)),
        (b"\x02", ("refuse", None)),
        (b"\x02" + ROUTE_A, ("refuse", ROUTE_A)),
    ],
)
def test_classify_decodes_only_canonical_native_dispositions(
    payload: bytes, expected: tuple[str, bytes | None]
) -> None:
    module = _route_module()
    transport = _Transport(replies=[_reply(3, payload)])

    result = module.RouteClient(transport=transport).classify()

    assert (result.disposition, result.route_id) == expected
    assert len(transport.sent) == 1


def test_list_decodes_bounded_canonical_leases() -> None:
    module = _route_module()
    first = ROUTE_A + (3).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0406"
    second = ROUTE_B + (2).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0407"
    transport = _Transport(replies=[_reply(7, b"\x00\x00\x00\x02" + first + second)])

    result = module.RouteClient(transport=transport).list_routes()

    assert result == (
        module.RouteLease(ROUTE_A, remaining_lifetime_ns=3, selected_key=b"0406"),
        module.RouteLease(ROUTE_B, remaining_lifetime_ns=2, selected_key=b"0407"),
    )


def test_close_reply_requires_zero_remaining_lifetime_and_same_route() -> None:
    module = _route_module()
    payload = ROUTE_A + (0).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0406"
    transport = _Transport(replies=[_reply(9, payload)])

    result = module.RouteClient(transport=transport).close(ROUTE_A)

    assert result.remaining_lifetime_ns == 0
    assert transport.sent == [b"PRPC\x01\x09" + ROUTE_A]


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        _reply(2, b""),
        b"PRPX\x01\x03\x00\x00\x00\x01\x00",
        _reply(3, b"\x03"),
        _reply(3, b"\x01" + ROUTE_A + b"trailing"),
        _reply(3, b"\x02" + ROUTE_A[:-1]),
        _reply(7, b"\x00\x00\x00\x09"),
        _reply(9, ROUTE_A + (1).to_bytes(8, "big") + b"\x00\x00\x00\x04" + b"0406"),
    ],
)
def test_client_refuses_malformed_wrong_operation_or_noncanonical_replies(
    reply: bytes,
) -> None:
    module = _route_module()
    transport = _Transport(replies=[reply])

    with pytest.raises(module.RouteProtocolError):
        module.RouteClient(transport=transport).classify()
    assert len(transport.sent) == 1


def test_native_error_reply_is_a_refusal_and_never_falls_back() -> None:
    module = _route_module()
    transport = _Transport(replies=[_reply(3, b"\xff\x02")])

    with pytest.raises(module.BrokerRouteRefusal) as raised:
        module.RouteClient(transport=transport).classify()

    assert raised.value.code == "denied"
    assert len(transport.sent) == 1


@pytest.mark.parametrize(
    "invalid_request",
    [
        OpenRoute(b"short", requested_lifetime_ns=1, selected_key=b"0406"),
        OpenRoute(ROUTE_A, requested_lifetime_ns=0, selected_key=b"0406"),
        OpenRoute(ROUTE_A, requested_lifetime_ns=1, selected_key=b"bad\x00"),
    ],
)
def test_open_encoder_refuses_invalid_client_requests(
    invalid_request: OpenRoute,
) -> None:
    with pytest.raises(RouteProtocolError):
        encode_open(invalid_request)


def test_open_encoder_refuses_a_selected_key_that_exceeds_the_full_frame_bound() -> (
    None
):
    """A field below its own limit still cannot push a complete PRPC frame over 64 KiB."""
    oversized = OpenRoute(
        ROUTE_A,
        requested_lifetime_ns=1,
        selected_key=b"k" * 65_503,
    )

    with pytest.raises(RouteProtocolError):
        encode_open(oversized)


@pytest.mark.parametrize(
    "invalid_request",
    [
        LaunchRoute(ROUTE_A, argv=()),
        LaunchRoute(ROUTE_A, argv=(b"",)),
        LaunchRoute(ROUTE_A, argv=(b"a" * 4097,)),
    ],
)
def test_launch_encoder_refuses_invalid_client_requests(
    invalid_request: LaunchRoute,
) -> None:
    with pytest.raises(RouteProtocolError):
        encode_launch(invalid_request)


def test_encode_open_appends_scope_byte_only_when_narrowed() -> None:
    """The narrowed frame is the native v1 open frame plus one 0x01 byte (broker_wire_test)."""
    module = _route_module()
    plain = module.encode_open(
        module.OpenRoute(
            route_id=ROUTE_A, requested_lifetime_ns=600_000_000_000, selected_key=b"0407"
        )
    )
    narrowed = module.encode_open(
        module.OpenRoute(
            route_id=ROUTE_A,
            requested_lifetime_ns=600_000_000_000,
            selected_key=b"0407",
            only_selected_key=True,
        )
    )

    assert module.OpenRoute(ROUTE_A, 1, b"0407").only_selected_key is False
    assert plain.endswith(b"0407")
    assert narrowed == plain + b"\x01"
