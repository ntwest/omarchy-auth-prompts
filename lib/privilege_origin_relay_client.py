"""Typed PRAQ/PRAA client over one already-open target SSH relay stream.

This module does not create an SSH connection, access a security key, or retry
an uncertain exchange.  It binds the target broker's activation and preflight
responses to the enrolled route and the request sent on the supplied channel.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_origin_wire import (
    OriginRelayActivateRequest,
    OriginRelayActivateSuccess,
    OriginRelayErrorCode,
    OriginRelayOperation,
    OriginRelayPreflightRequest,
    OriginRelayPreflightSuccess,
    OriginRelayProtocolError,
    OriginRelayRefusal,
    decode_origin_relay_response,
    encode_origin_relay_request,
)

if TYPE_CHECKING:
    from privilege_origin_wire import OriginRelayReply, OriginRelayRequest


class OriginRelayClientError(ValueError):
    """The origin-relay client cannot establish a safely bound result."""


class OriginRelayUncertainOutcome(OriginRelayClientError):
    """One relay exchange has no safely bound result and cannot retry here."""


class OriginRelayRefused(OriginRelayClientError):
    """The target broker explicitly refused the requested origin operation."""

    code: OriginRelayErrorCode

    def __init__(self, code: OriginRelayErrorCode) -> None:
        super().__init__(f"origin relay refused ({code.name})")
        self.code = code


class OriginRelayChannel(Protocol):
    """An existing authenticated stream that preserves one opaque exchange."""

    def exchange(self, request: bytes) -> bytes:
        """Return one framed relay response without reconnecting or retrying."""
        ...


@dataclass(frozen=True, slots=True)
class OriginRelayRoute:
    """The immutable enrolled route activated through the remote scoped relay."""

    route_id: bytes

    def __post_init__(self) -> None:
        if len(self.route_id) != 16 or not any(self.route_id):
            raise OriginRelayClientError("origin relay route is not enrolled")


@final
class OriginRelayClient:
    """Activate and preflight one route over an already-open persistent relay."""

    def __init__(self, *, route: OriginRelayRoute, channel: OriginRelayChannel) -> None:
        self._route = route
        self._channel = channel

    def activate(self) -> None:
        """Activate only this enrolled route on the remote scoped relay."""
        reply = self._exchange(
            OriginRelayActivateRequest(route_id=self._route.route_id)
        )
        if (
            not isinstance(reply, OriginRelayActivateSuccess)
            or reply.route_id != self._route.route_id
        ):
            raise OriginRelayUncertainOutcome(
                "origin relay activation did not bind the enrolled route"
            )

    def preflight(
        self, *, request_id: bytes, invocation_digest: bytes
    ) -> OriginRelayPreflightSuccess:
        """Return target fields only when bound to this route and request."""
        request = OriginRelayPreflightRequest(
            request_id=request_id, invocation_digest=invocation_digest
        )
        reply = self._exchange(request)
        if (
            not isinstance(reply, OriginRelayPreflightSuccess)
            or reply.route_id != self._route.route_id
            or reply.request_id != request_id
            or reply.invocation_digest != invocation_digest
        ):
            raise OriginRelayUncertainOutcome(
                "origin relay preflight did not bind route, request, and invocation"
            )
        return reply

    def _exchange(self, request: OriginRelayRequest) -> OriginRelayReply:
        operation = (
            OriginRelayOperation.activate
            if isinstance(request, OriginRelayActivateRequest)
            else OriginRelayOperation.preflight
        )
        try:
            response = self._channel.exchange(encode_origin_relay_request(request))
            return decode_origin_relay_response(response)
        except OriginRelayRefusal as error:
            if error.operation is not operation:
                raise OriginRelayUncertainOutcome(
                    "origin relay refusal did not match the requested operation"
                ) from error
            raise OriginRelayRefused(error.code) from error
        except (OSError, TypeError, ValueError, OriginRelayProtocolError) as error:
            raise OriginRelayUncertainOutcome(
                "origin relay ended without a bound response"
            ) from error
