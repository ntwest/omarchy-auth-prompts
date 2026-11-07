"""Prepare one direct queued command for the registered local controller only."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_direct_queued_wire import (
    DirectQueuedProtocolError,
    DirectQueuedRefusal,
    QueuedCommandMode,
    QueuedOriginProofRequest,
    ReadQueuedDispatchRequest,
    decode_direct_queued_prepare_bind_reply,
    decode_queued_origin_proof_reply,
    decode_read_queued_dispatch_reply,
    encode_direct_queued_prepare_bind_request,
    encode_queued_origin_proof_request,
    encode_read_queued_dispatch_request,
)
from privilege_local_channel import LocalBrokerChannel, LocalBrokerChannelError
from privilege_origin_relay_client import (
    OriginRelayPreflightSuccess,
    OriginRelayRefused,
)
from privilege_origin_wire import (
    OriginRelayOperation,
    OriginRelayPreflightRequest,
    OriginRelayProtocolError,
    OriginRelayRefusal,
    decode_origin_relay_response,
    encode_origin_relay_request,
)
from privilege_protocol_v2 import approval_record_v2_for_challenge
from privilege_queued_requester_wire import QueryQueuedCommandRequest
from privilege_route_client import BrokerErrorCode
from privilege_safe_diagnostic import QueuedDiagnostic
from privilege_target_client import (
    TargetExchangeClientError,
    TargetExchangeRefused,
)
from privilege_target_exchange import TargetPrepareRequest

if TYPE_CHECKING:
    from privilege_direct_queued_wire import (
        PreparedCommandBinding,
        QueuedCommandDispatch,
        QueuedOriginProofSuccess,
    )
    from privilege_protocol import PublicKey
    from privilege_queued_requester_wire import QueuedCommandReadiness
    from privilege_safe_diagnostic import DiagnosticStage
    from privilege_target_client import TargetExchangeClient
    from privilege_target_exchange import SignedTargetChallenge


class DirectQueuedControllerError(ValueError):
    """The registered controller cannot establish one bound preparation result."""


class DirectQueuedControllerEmptyQueue(DirectQueuedControllerError):
    """Only the initial read-dispatch explicitly reported no pending command."""


class DirectQueuedControllerUnknownOutcome(DirectQueuedControllerError):
    """One command may remain queued or prepared, so this client must not retry it."""

    def __init__(
        self, message: str, *, diagnostic: QueuedDiagnostic | None = None
    ) -> None:
        super().__init__(message)
        self.diagnostic: QueuedDiagnostic = (
            QueuedDiagnostic("prepare") if diagnostic is None else diagnostic
        )


class PacketExchange(Protocol):
    """One complete descriptor-free local Broker exchange."""

    def exchange(self, request: bytes) -> bytes:
        """Return one reply without retrying or reconnecting the command state."""
        ...


@dataclass(frozen=True, slots=True)
class DirectQueuedControllerRoute:
    """Enrollment-owned facts for one released direct command controller."""

    route_id: bytes
    requester_broker_pin: PublicKey
    target_broker_pin: PublicKey
    target: TargetExchangeClient

    def __post_init__(self) -> None:
        if (
            len(self.route_id) != 16
            or not any(self.route_id)
            or not self.requester_broker_pin.value
            or not self.target_broker_pin.value
        ):
            raise DirectQueuedControllerError("direct queued route is not enrolled")


@dataclass(frozen=True, slots=True)
class PreparedDirectQueuedCommand:
    """Correlation from one verified direct prepare and Broker output binding."""

    request_id: bytes
    route_id: bytes
    ticket_digest: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes
    challenge: SignedTargetChallenge


@final
class DirectQueuedControllerClient:
    """Perform one exact PIRN/PRAQ/PIRO/PTXQ/PIPB preparation sequence."""

    def __init__(
        self,
        *,
        route: DirectQueuedControllerRoute,
    ) -> None:
        self._initialize(
            route=route, channel=_LocalPacketExchange(LocalBrokerChannel())
        )

    def _initialize(
        self, *, route: DirectQueuedControllerRoute, channel: PacketExchange
    ) -> None:
        self._route = route
        self._channel = channel
        self._consumed = False
        self._prepared: PreparedDirectQueuedCommand | None = None
        self._readiness_request: QueryQueuedCommandRequest | None = None
        self._request_id: bytes | None = None

    def _unknown(
        self, label: str, *, stage: DiagnosticStage = "prepare"
    ) -> DirectQueuedControllerUnknownOutcome:
        return DirectQueuedControllerUnknownOutcome(
            f"direct queued {label} ended without a bound preparation result",
            diagnostic=QueuedDiagnostic(stage, self._request_id),
        )

    @classmethod
    def for_test(
        cls, *, route: DirectQueuedControllerRoute, channel: PacketExchange
    ) -> DirectQueuedControllerClient:
        """Construct a byte-only fixture client without changing the production endpoint."""
        client = cls.__new__(cls)
        client._initialize(route=route, channel=channel)
        return client

    def prepare_next(self) -> PreparedDirectQueuedCommand:
        """Prepare and bind one delivered direct command without approving or retrying it."""
        if self._consumed:
            raise self._unknown("preparation was already consumed")
        self._consumed = True
        dispatch = self._read_dispatch()
        self._validate_dispatch(dispatch)
        self._request_id = dispatch.request_id
        notice = self._preflight(dispatch)
        origin = self._claim_origin(dispatch, notice)
        self._validate_origin(dispatch, notice, origin)
        challenge = self._prepare_target(dispatch, origin)
        self._validate_challenge(dispatch, notice, challenge)
        binding = self._bind_output(dispatch, challenge)
        self._validate_binding(dispatch, challenge, binding)
        prepared = PreparedDirectQueuedCommand(
            request_id=dispatch.request_id,
            route_id=dispatch.route_id,
            ticket_digest=hashlib.sha256(dispatch.ticket).digest(),
            target_preflight_nonce=challenge.challenge.target_preflight_nonce,
            challenge_digest=binding.challenge_digest,
            challenge=challenge,
        )
        self._readiness_request = QueryQueuedCommandRequest(
            request_id=dispatch.request_id,
            ticket=dispatch.ticket,
            route_id=dispatch.route_id,
        )
        self._prepared = prepared
        return prepared

    def readiness(
        self, prepared: PreparedDirectQueuedCommand, /
    ) -> QueuedCommandReadiness:
        """Read only PIRT for the delivered direct command after native preparation."""
        from privilege_queued_requester_wire import (
            decode_queued_readiness_reply,
            encode_queued_readiness_request,
        )

        request = self._readiness_request
        if (
            request is None
            or self._prepared != prepared
            or prepared.request_id != request.request_id
            or prepared.route_id != request.route_id
        ):
            raise self._unknown(
                "readiness has no matching prepared command", stage="readiness"
            )
        try:
            readiness = decode_queued_readiness_reply(
                self._exchange(
                    encode_queued_readiness_request(request), label="turn readiness"
                )
            )
        except DirectQueuedRefusal:
            raise
        except DirectQueuedProtocolError as error:
            raise self._unknown("turn readiness", stage="readiness") from error
        if (
            readiness.request_id != prepared.request_id
            or readiness.route_id != prepared.route_id
        ):
            raise self._unknown(
                "readiness changed prepared bindings", stage="readiness"
            )
        return readiness

    def _exchange(self, request: bytes, *, label: str) -> bytes:
        try:
            return self._channel.exchange(request)
        except (LocalBrokerChannelError, OSError, TypeError, ValueError) as error:
            raise self._unknown(label) from error

    def _read_dispatch(self) -> QueuedCommandDispatch:
        request = encode_read_queued_dispatch_request(
            ReadQueuedDispatchRequest(route_id=self._route.route_id)
        )
        try:
            return decode_read_queued_dispatch_reply(
                self._exchange(request, label="dispatch")
            )
        except DirectQueuedRefusal as error:
            if error.code is BrokerErrorCode.unavailable:
                raise DirectQueuedControllerEmptyQueue("no queued command") from error
            raise
        except DirectQueuedProtocolError as error:
            raise self._unknown("dispatch") from error

    def _validate_dispatch(self, dispatch: QueuedCommandDispatch) -> None:
        if (
            dispatch.route_id != self._route.route_id
            or dispatch.mode is not QueuedCommandMode.direct
            or dispatch.target_broker_pin != self._route.target_broker_pin.value
            or dispatch.requester_broker_pin != self._route.requester_broker_pin.value
            or dispatch.remaining_lifetime_ns <= 0
            or hashlib.sha256(dispatch.canonical_invocation).digest()
            != dispatch.invocation_digest
        ):
            raise self._unknown("dispatch does not match its enrolled bindings")

    def _preflight(
        self, dispatch: QueuedCommandDispatch
    ) -> OriginRelayPreflightSuccess:
        request = encode_origin_relay_request(
            OriginRelayPreflightRequest(
                request_id=dispatch.request_id,
                invocation_digest=dispatch.invocation_digest,
            )
        )
        try:
            reply = decode_origin_relay_response(
                self._exchange(request, label="preflight")
            )
        except OriginRelayRefusal as error:
            if error.operation is not OriginRelayOperation.preflight:
                raise self._unknown("preflight") from error
            raise OriginRelayRefused(error.code) from error
        except OriginRelayProtocolError as error:
            raise self._unknown("preflight") from error
        if not isinstance(reply, OriginRelayPreflightSuccess):
            raise self._unknown("preflight returned the wrong operation")
        if (
            reply.route_id != dispatch.route_id
            or reply.request_id != dispatch.request_id
            or reply.invocation_digest != dispatch.invocation_digest
        ):
            raise self._unknown("preflight changed its dispatch bindings")
        return reply

    def _claim_origin(
        self,
        dispatch: QueuedCommandDispatch,
        notice: OriginRelayPreflightSuccess,
    ) -> QueuedOriginProofSuccess:
        request = encode_queued_origin_proof_request(
            QueuedOriginProofRequest(
                route_id=dispatch.route_id,
                request_id=dispatch.request_id,
                ticket=dispatch.ticket,
                notice=notice,
            )
        )
        try:
            return decode_queued_origin_proof_reply(
                self._exchange(request, label="origin proof")
            )
        except DirectQueuedRefusal:
            raise
        except DirectQueuedProtocolError as error:
            raise self._unknown("origin proof") from error

    def _validate_origin(
        self,
        dispatch: QueuedCommandDispatch,
        notice: OriginRelayPreflightSuccess,
        origin: QueuedOriginProofSuccess,
    ) -> None:
        proof = origin.proof
        if (
            proof.route_id != dispatch.route_id
            or proof.request_id != dispatch.request_id
            or proof.target_preflight_nonce != notice.target_nonce
            or proof.invocation_digest != dispatch.invocation_digest
            or origin.requester_broker != self._route.requester_broker_pin
            or proof.requester_broker != self._route.requester_broker_pin
        ):
            raise self._unknown("origin proof changed its bound request")

    def _prepare_target(
        self,
        dispatch: QueuedCommandDispatch,
        origin: QueuedOriginProofSuccess,
    ) -> SignedTargetChallenge:
        try:
            return self._route.target.prepare(
                TargetPrepareRequest(
                    invocation=dispatch.invocation,
                    attestation=origin.proof,
                    origin_record=origin.sidecar.record,
                    origin_signature=origin.sidecar.signature,
                )
            )
        except TargetExchangeRefused:
            raise
        except TargetExchangeClientError as error:
            raise self._unknown("target prepare") from error

    def _validate_challenge(
        self,
        dispatch: QueuedCommandDispatch,
        notice: OriginRelayPreflightSuccess,
        challenge: SignedTargetChallenge,
    ) -> None:
        if (
            challenge.signer != self._route.target_broker_pin
            or challenge.challenge.route_id != dispatch.route_id
            or challenge.challenge.request_id != dispatch.request_id
            or challenge.challenge.target_preflight_nonce != notice.target_nonce
            or challenge.challenge.broker_boot_identity != notice.target_boot_identity
            or challenge.challenge.policy_generation != notice.policy_generation
        ):
            raise self._unknown("target challenge changed its prepared bindings")

    def _bind_output(
        self,
        dispatch: QueuedCommandDispatch,
        challenge: SignedTargetChallenge,
    ) -> PreparedCommandBinding:
        request = encode_direct_queued_prepare_bind_request(
            dispatch.route_id,
            dispatch.request_id,
            dispatch.ticket,
            challenge,
        )
        try:
            return decode_direct_queued_prepare_bind_reply(
                self._exchange(request, label="prepared output binding")
            )
        except DirectQueuedRefusal:
            raise
        except DirectQueuedProtocolError as error:
            raise self._unknown("prepared output binding") from error

    def _validate_binding(
        self,
        dispatch: QueuedCommandDispatch,
        challenge: SignedTargetChallenge,
        binding: PreparedCommandBinding,
    ) -> None:
        expected_digest = approval_record_v2_for_challenge(
            challenge.challenge
        ).challenge_digest
        if (
            binding.request_id != dispatch.request_id
            or binding.route_id != dispatch.route_id
            or binding.target_preflight_nonce
            != challenge.challenge.target_preflight_nonce
            or binding.challenge_digest != expected_digest
        ):
            raise self._unknown("output binding changed its prepared challenge")


@dataclass(frozen=True, slots=True)
class _LocalPacketExchange:
    """Adapt the production local-channel parameter names to the shared test protocol."""

    channel: LocalBrokerChannel

    def exchange(self, request: bytes) -> bytes:
        """Send one exact packet through the fixed production endpoint."""
        return self.channel.exchange(request)
