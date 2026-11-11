"""One-shot requester-origin proof submission over an injected local channel."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_requester_proof_wire import (
    RequesterProofError,
    RequesterProofProtocolError,
    RequesterProofRefusal,
    RequesterProofRequest,
    RequesterProofSuccess,
    decode_requester_proof_response,
    encode_requester_proof_request,
    invocation_digest,
)

if TYPE_CHECKING:
    from privilege_origin_relay_client import OriginRelayPreflightSuccess
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_protocol import Invocation, PublicKey


class RequesterProofClientError(ValueError):
    """A requester proof could not establish a safely bound origin sidecar."""


class RequesterProofUncertainOutcome(RequesterProofClientError):
    """The local exchange ended without a safely bound result and cannot retry."""


class RequesterProofRefused(RequesterProofClientError):
    """The requester broker explicitly refused the origin proof request."""

    error: RequesterProofError

    def __init__(self, error: RequesterProofError) -> None:
        super().__init__(f"requester proof refused ({error.name.lower()})")
        self.error = error


class RequesterProofChannel(Protocol):
    """An existing verified local broker channel for one bounded exchange."""

    def exchange(self, request: bytes) -> bytes:
        """Return one PRPA response without connecting, retrying, or signing."""
        ...


@dataclass(frozen=True, slots=True)
class RequesterProofRoute:
    """The route and requester-broker identity fixed by root enrollment."""

    route_id: bytes
    requester_broker: PublicKey

    def __post_init__(self) -> None:
        if len(self.route_id) != 16 or not any(self.route_id) or not self.requester_broker.value:
            raise RequesterProofClientError("requester proof route is not enrolled")


@final
class RequesterProofClient:
    """Obtain one origin proof only if every response binding matches enrollment."""

    def __init__(self, *, route: RequesterProofRoute, channel: RequesterProofChannel) -> None:
        self._route = route
        self._channel = channel

    def submit(
        self, *, notice: OriginRelayPreflightSuccess, invocation: Invocation
    ) -> OriginProofSidecar:
        """Return a route-bound POR sidecar without retrying an uncertain exchange."""
        if notice.route_id != self._route.route_id or notice.invocation_digest != invocation_digest(
            invocation
        ):
            raise RequesterProofUncertainOutcome(
                "target preflight did not bind this enrolled route and invocation"
            )
        request = RequesterProofRequest(notice=notice, invocation=invocation)
        try:
            response = decode_requester_proof_response(
                self._channel.exchange(encode_requester_proof_request(request))
            )
        except RequesterProofRefusal as error:
            raise RequesterProofRefused(error.error) from error
        except (OSError, TypeError, ValueError, RequesterProofProtocolError) as error:
            raise RequesterProofUncertainOutcome(
                "requester proof exchange ended without a bound response"
            ) from error
        if not self._matches(response, request):
            raise RequesterProofUncertainOutcome(
                "requester proof response did not bind the route, preflight, and invocation"
            )
        return response.sidecar

    def _matches(self, response: RequesterProofSuccess, request: RequesterProofRequest) -> bool:
        proof = response.proof
        notice = request.notice
        return (
            proof.route_id == self._route.route_id == notice.route_id
            and proof.request_id == notice.request_id
            and proof.target_preflight_nonce == notice.target_nonce
            and proof.invocation_digest == notice.invocation_digest
            and proof.requester_broker == self._route.requester_broker
            and bool(response.sidecar.record)
            and bool(response.sidecar.signature)
        )
