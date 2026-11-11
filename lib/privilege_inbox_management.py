"""Root seat inbox lifecycle over the fixed, credential-checked management socket."""

from __future__ import annotations

import time
from enum import IntEnum
from pathlib import Path
from typing import TYPE_CHECKING, final

from privilege_local_channel import BrokerSocketEndpoint, LocalBrokerChannel

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_route_client import PacketExchange


class InboxManagementError(ValueError):
    """The root seat service cannot confirm this controller's lifecycle state."""


class InboxState(IntEnum):
    closed = 1
    opening = 2
    ready = 3
    unavailable = 4


class _Operation(IntEnum):
    open = 1
    status = 2
    close = 3


def _endpoint() -> BrokerSocketEndpoint:
    return BrokerSocketEndpoint(
        anchor=Path("/run"),
        path=Path("/run/omarchy-privilege-seat/inbox-management.sock"),
        owner_uid=0,
        group_gid=0,
        parent_mode=0o711,
        socket_mode=0o666,
    )


@final
class InboxManagementClient:
    """Mutate once; only read readiness while the original open remains pending."""

    def __init__(
        self,
        *,
        exchange: PacketExchange | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._exchange = (
            LocalBrokerChannel(endpoint=_endpoint()) if exchange is None else exchange
        )
        self._clock = clock
        self._sleeper = sleeper

    def _request(
        self, operation: _Operation, route_id: bytes, selected_key: bytes
    ) -> InboxState:
        if len(route_id) != 16 or not any(route_id) or not 0 < len(selected_key) <= 512:
            raise InboxManagementError("inbox route or key is invalid")
        packet = (
            b"SIMQ\1"
            + bytes((operation,))
            + route_id
            + len(selected_key).to_bytes(2, "big")
            + selected_key
        )
        try:
            reply = self._exchange.exchange(packet)
        except (OSError, TypeError, ValueError) as error:
            raise InboxManagementError(
                "root inbox management exchange is unknown"
            ) from error
        if (
            len(reply) != 8
            or reply[:5] != b"SIMA\1"
            or reply[6] != operation
            or reply[5] != 0
        ):
            raise InboxManagementError(
                "root inbox management refused or changed its response"
            )
        try:
            return InboxState(reply[7])
        except ValueError as error:
            raise InboxManagementError(
                "root inbox management returned an invalid state"
            ) from error

    def open(self, route_id: bytes, selected_key: bytes) -> InboxState:
        deadline = self._clock() + 5.0
        state = self._request(_Operation.open, route_id, selected_key)
        attempts = 0
        while (
            state is InboxState.opening and self._clock() < deadline and attempts < 200
        ):
            self._sleeper(min(0.025, max(0.0, deadline - self._clock())))
            state = self._request(_Operation.status, route_id, selected_key)
            attempts += 1
        if state is not InboxState.ready:
            raise InboxManagementError("root inbox controller is not ready")
        return state

    def status(self, route_id: bytes, selected_key: bytes) -> InboxState:
        return self._request(_Operation.status, route_id, selected_key)

    def close(self, route_id: bytes, selected_key: bytes) -> InboxState:
        state = self._request(_Operation.close, route_id, selected_key)
        if state is not InboxState.closed:
            raise InboxManagementError("root inbox controller closure is unknown")
        return state
