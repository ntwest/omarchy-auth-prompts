"""Verified, one-shot target-exchange requests over an injected channel.

This client does not establish SSH, access a security key, or retry an uncertain
exchange.  The supplied channel must already authenticate the selected target
broker.  Every successful signed challenge or execution result is verified
against that broker's enrolled public key before it reaches the caller.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from threading import Lock
from typing import TYPE_CHECKING, Protocol, final, runtime_checkable

from privilege_target_admission_probe import (
    SignedTargetAdmissionProbe,
    TargetAdmissionProbeRequest,
)
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetActiveResultRequest,
    TargetActiveResultSuccess,
    TargetAdmissionProbeSuccess,
    TargetApproval,
    TargetApproveRequest,
    TargetApproveSuccess,
    TargetCancelRequest,
    TargetCancelSuccess,
    TargetExchangeError,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetExchangeRefusal,
    TargetExchangeRequest,
    TargetOutcomeKind,
    TargetPrepareRequest,
    TargetPrepareSuccess,
    TargetSeatBootProofRequest,
    TargetSeatBootProofSuccess,
    TargetSeatObservationRequest,
    TargetSeatObservationSuccess,
    decode_target_exchange_response,
    encode_target_exchange_request,
)

if TYPE_CHECKING:
    from privilege_protocol import PublicKey
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )


class TargetExchangeClientError(ValueError):
    """The caller supplied an invalid route or request binding."""


class TargetExchangeUncertainOutcome(TargetExchangeClientError):
    """The exchange cannot prove a verified result and must not be retried here."""


class TargetExchangeRefused(TargetExchangeClientError):
    """The target explicitly refused one completed target-exchange request."""

    error: TargetExchangeError

    def __init__(self, error: TargetExchangeError) -> None:
        super().__init__(f"target exchange refused ({error.name.lower()})")
        self.error = error


class TargetExchangeCommitVerified(TargetExchangeClientError):
    """A verified signed commit closed this exact request's observation chain."""


class TargetExchangeChannel(Protocol):
    """An already authenticated, one-request target-exchange transport."""

    def exchange(self, request: bytes, /) -> bytes:
        """Return one target response without reconnecting or retrying."""
        ...


class TargetExchangeSignatureVerifier(Protocol):
    """Verify the detached target-broker signatures in canonical PTX records."""

    def verify_challenge(
        self,
        value: SignedTargetChallenge,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        """Return whether ``value`` has a valid target-broker challenge signature."""
        ...

    def verify_result(
        self,
        value: SignedTargetExecutionResult,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
    ) -> bool:
        """Return whether ``value`` has a valid target-broker result signature."""
        ...


@runtime_checkable
class TargetAdmissionProbeSignatureVerifier(Protocol):
    """The optional, separately-versioned verifier capability for PTX probe 7."""

    def verify_admission_probe(
        self,
        value: SignedTargetAdmissionProbe,
        *,
        broker_pin: PublicKey,
        route_id: bytes,
        request_id: bytes,
        seat_nonce: bytes,
        challenge_digest: bytes,
        target_boot_identity: bytes,
    ) -> bool:
        """Return whether one live target proof binds the retained challenge."""
        ...


type _TargetExchangeSuccess = (
    TargetPrepareSuccess
    | TargetApproveSuccess
    | TargetCancelSuccess
    | TargetActiveResultSuccess
    | TargetSeatBootProofSuccess
    | TargetSeatObservationSuccess
    | TargetAdmissionProbeSuccess
)
type _TargetExecutionResultRequest = (
    TargetApproveRequest | TargetCancelRequest | TargetActiveResultRequest
)


@dataclass(frozen=True, slots=True)
class _ApprovedRequestContext:
    """The approval bindings an active result must retain for one request."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes

    def matches_result(self, result: SignedTargetExecutionResult) -> bool:
        outcome = result.state.outcome
        return (
            outcome.request_id == self.request_id
            and outcome.route_id == self.route_id
            and outcome.target_preflight_nonce == self.target_preflight_nonce
            and outcome.challenge_digest == self.challenge_digest
        )

    def matches_observation(self, observation: SignedSeatObservation) -> bool:
        context = observation.observation.context
        return (
            context.request_id == self.request_id
            and context.route_id == self.route_id
            and context.target_preflight_nonce == self.target_preflight_nonce
        )


@dataclass(frozen=True, slots=True)
class TargetExchangeRoute:
    """The fixed route, target identity, and broker signing key from enrollment."""

    route_id: bytes
    target_identity: bytes
    requester_identity: bytes
    target_broker_pin: PublicKey

    def __post_init__(self) -> None:
        if (
            len(self.route_id) != 16
            or not any(self.route_id)
            or not self.target_identity
            or not self.requester_identity
            or not self.target_broker_pin.value
        ):
            raise TargetExchangeClientError("target exchange route is not enrolled")


def _request_operation(request: TargetExchangeRequest) -> TargetExchangeOperation:
    if isinstance(request, TargetPrepareRequest):
        return TargetExchangeOperation.PREPARE
    if isinstance(request, TargetApproveRequest):
        return TargetExchangeOperation.APPROVE
    if isinstance(request, TargetSeatBootProofRequest):
        return TargetExchangeOperation.SEAT_BOOT_PROOF
    if isinstance(request, TargetSeatObservationRequest):
        return TargetExchangeOperation.SEAT_OBSERVATION
    if isinstance(request, TargetAdmissionProbeRequest):
        return TargetExchangeOperation.ADMISSION_PROBE
    if isinstance(request, TargetCancelRequest):
        return TargetExchangeOperation.CANCEL
    return TargetExchangeOperation.ACTIVE_RESULT


def _request_id(request: TargetExchangeRequest) -> bytes:
    if isinstance(request, TargetPrepareRequest):
        return request.attestation.request_id
    if isinstance(request, TargetApproveRequest):
        return request.approval.record.request_id
    if isinstance(request, TargetSeatBootProofRequest):
        return request.proof.proof.request_id
    if isinstance(request, TargetSeatObservationRequest):
        return request.observation.observation.context.request_id
    if isinstance(request, TargetAdmissionProbeRequest):
        return request.request_id
    return request.request_id


def _route_id(request: TargetExchangeRequest) -> bytes:
    if isinstance(request, TargetPrepareRequest):
        return request.attestation.route_id
    if isinstance(request, TargetApproveRequest):
        return request.approval.record.route_id
    if isinstance(request, TargetSeatBootProofRequest):
        return request.proof.proof.route_id
    if isinstance(request, TargetSeatObservationRequest):
        return request.observation.observation.context.route_id
    if isinstance(request, TargetAdmissionProbeRequest):
        return request.route_id
    return b""


def _approved_bindings_match(
    result: SignedTargetExecutionResult, approval: TargetApproval
) -> bool:
    outcome = result.state.outcome
    return (
        outcome.target_preflight_nonce == approval.record.target_preflight_nonce
        and outcome.challenge_digest == approval.record.challenge_digest
    )


def _boot_proof_challenge_matches(
    challenge: SeatFreshnessChallenge, proof: SignedSeatBootProof
) -> bool:
    context = challenge.context
    submitted = proof.proof
    return (
        context.request_id == submitted.request_id
        and context.route_id == submitted.route_id
        and context.target_preflight_nonce == submitted.target_preflight_nonce
        and context.seat_broker == submitted.seat_broker
        and context.seat_boot_identity == submitted.seat_boot_identity
    )


def _observation_next_challenge_matches(
    challenge: SeatFreshnessChallenge, observation: SignedSeatObservation
) -> bool:
    submitted = observation.observation
    return (
        challenge.context == submitted.context
        and challenge.sequence == submitted.sequence + 1
        and challenge.freshness_nonce != submitted.freshness_nonce
    )


def _canonical_boot_identity(wire_boot_identity: bytes) -> bytes | None:
    """Return the raw, nonzero 32-byte boot identity carried by ChallengeV2."""
    if len(wire_boot_identity) != 32 or not any(wire_boot_identity):
        return None
    return wire_boot_identity


@final
class TargetExchangeClient:
    """Send exactly one verified target-exchange request on an injected channel."""

    def __init__(
        self,
        *,
        route: TargetExchangeRoute,
        channel: TargetExchangeChannel,
        verifier: TargetExchangeSignatureVerifier,
    ) -> None:
        self._route = route
        self._channel = channel
        self._verifier = verifier
        self._result_lock = Lock()
        self._approved_request: _ApprovedRequestContext | None = None
        self._committed_request: _ApprovedRequestContext | None = None

    def prepare(self, request: TargetPrepareRequest) -> SignedTargetChallenge:
        """Prepare one route-bound invocation and return its verified target challenge."""
        response = self._exchange(request)
        if not isinstance(response, TargetPrepareSuccess):
            raise TargetExchangeUncertainOutcome(
                "target returned the wrong prepare response"
            )
        challenge = response.challenge
        if (
            challenge.signer != self._route.target_broker_pin
            or challenge.challenge.target != self._route.target_identity
            or challenge.challenge.route_id != self._route.route_id
            or challenge.challenge.route_id != request.attestation.route_id
            or challenge.challenge.request_id != request.attestation.request_id
            or (
                challenge.challenge.target_preflight_nonce
                != request.attestation.target_preflight_nonce
            )
            or challenge.challenge.requester
            != self._route.requester_identity
            or challenge.challenge.invocation != request.invocation
            or challenge.origin_signer != request.attestation.requester_broker
            or challenge.origin_record != request.origin_record
            or challenge.origin_signature != request.origin_signature
            or not self._challenge_verifies(
                challenge,
                request_id=request.attestation.request_id,
            )
        ):
            raise TargetExchangeUncertainOutcome(
                "target challenge did not verify for this route"
            )
        return challenge

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        """Submit one hardware approval and return a verified execution result."""
        request = TargetApproveRequest(approval=approval)
        with self._result_lock:
            result = self._result(self._exchange(request), request)
            if not _approved_bindings_match(result, approval):
                raise TargetExchangeUncertainOutcome(
                    "approval result changed its challenge binding"
                )
            if result.state.outcome.kind not in (
                TargetOutcomeKind.COMMITTED,
                TargetOutcomeKind.EXITED,
                TargetOutcomeKind.SIGNALED,
            ):
                raise TargetExchangeUncertainOutcome(
                    "approval result does not establish target execution"
                )
            approved_request = _ApprovedRequestContext(
                request_id=approval.record.request_id,
                route_id=approval.record.route_id,
                target_preflight_nonce=approval.record.target_preflight_nonce,
                challenge_digest=approval.record.challenge_digest,
            )
            self._approved_request = approved_request
            self._committed_request = approved_request
            return result

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        """Cancel one request and return its verified terminal target result."""
        request = TargetCancelRequest(request_id=request_id)
        return self._result(self._exchange(request), request)

    def active_result(self, request_id: bytes) -> SignedTargetExecutionResult:
        """Retrieve the verified active state of one exact request."""
        request = TargetActiveResultRequest(request_id=request_id)
        with self._result_lock:
            result = self._result(self._exchange(request), request)
            approved_request = self._approved_request
            if (
                approved_request is not None
                and approved_request.request_id == request_id
                and not approved_request.matches_result(result)
            ):
                raise TargetExchangeUncertainOutcome(
                    "target active result changed its approval binding"
                )
            return result

    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Submit one SBP v1 proof and return its route-bound SOFQ challenge."""
        request = TargetSeatBootProofRequest(proof=proof)
        response = self._exchange(request)
        if not isinstance(response, TargetSeatBootProofSuccess):
            raise TargetExchangeUncertainOutcome(
                "target returned the wrong seat boot-proof response"
            )
        if (
            request.proof.proof.route_id != self._route.route_id
            or not _boot_proof_challenge_matches(response.challenge, request.proof)
        ):
            raise TargetExchangeUncertainOutcome(
                "target freshness challenge did not bind the seat boot proof"
            )
        return response.challenge

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        """Submit one SOB v1 observation and return its exact next SOFQ challenge."""
        with self._result_lock:
            committed_request = self._committed_request
            if (
                committed_request is not None
                and committed_request.matches_observation(observation)
            ):
                raise TargetExchangeCommitVerified(
                    "target approval was already verified as committed"
                )
            request = TargetSeatObservationRequest(observation=observation)
            response = self._exchange(request)
            if not isinstance(response, TargetSeatObservationSuccess):
                raise TargetExchangeUncertainOutcome(
                    "target returned the wrong seat observation response"
                )
            if (
                observation.observation.context.route_id != self._route.route_id
                or not _observation_next_challenge_matches(
                    response.next_challenge, request.observation
                )
            ):
                raise TargetExchangeUncertainOutcome(
                    "target freshness challenge did not bind the seat observation"
                )
            return response.next_challenge

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return one target-signed proof for the still-held challenge only."""
        request = TargetAdmissionProbeRequest(
            request_id=challenge.challenge.request_id,
            route_id=challenge.challenge.route_id,
            seat_nonce=seat_nonce,
        )
        response = self._exchange(request)
        if not isinstance(response, TargetAdmissionProbeSuccess):
            raise TargetExchangeUncertainOutcome(
                "target returned the wrong admission proof response"
            )
        value = response.probe
        if (
            challenge.signer != self._route.target_broker_pin
            or challenge.challenge.route_id != self._route.route_id
            or value.probe.request_id != challenge.challenge.request_id
            or value.probe.route_id != challenge.challenge.route_id
            or value.probe.seat_nonce != seat_nonce
            or not self._admission_probe_verifies(
                value, challenge=challenge, seat_nonce=seat_nonce
            )
        ):
            raise TargetExchangeUncertainOutcome(
                "target admission proof did not verify for its pending challenge"
            )
        return value

    def _exchange(self, request: TargetExchangeRequest) -> _TargetExchangeSuccess:
        operation = _request_operation(request)
        try:
            frame = encode_target_exchange_request(request)
            response = self._channel.exchange(frame)
            decoded = decode_target_exchange_response(
                response, TargetExchangePacketMetadata(), operation
            )
        except (OSError, TypeError, ValueError, TargetExchangeProtocolError) as error:
            raise TargetExchangeUncertainOutcome(
                "target exchange ended without a verified response"
            ) from error
        if isinstance(decoded, TargetExchangeRefusal):
            raise TargetExchangeRefused(decoded.error)
        return decoded

    def _result(
        self, response: _TargetExchangeSuccess, request: _TargetExecutionResultRequest
    ) -> SignedTargetExecutionResult:
        if isinstance(
            response,
            TargetApproveSuccess | TargetCancelSuccess | TargetActiveResultSuccess,
        ):
            result = response.result
        else:
            raise TargetExchangeUncertainOutcome(
                "target returned a non-result response"
            )
        operation = _request_operation(request)
        outcome = result.state.outcome
        if (
            result.signer != self._route.target_broker_pin
            or result.state.operation is not operation
            or outcome.route_id != self._route.route_id
            or outcome.request_id != _request_id(request)
            or (_route_id(request) and _route_id(request) != self._route.route_id)
            or not self._result_verifies(
                result,
                request_id=_request_id(request),
            )
        ):
            raise TargetExchangeUncertainOutcome(
                "target execution result did not verify"
            )
        return result

    def _challenge_verifies(
        self, challenge: SignedTargetChallenge, *, request_id: bytes
    ) -> bool:
        try:
            return self._verifier.verify_challenge(
                challenge,
                broker_pin=self._route.target_broker_pin,
                route_id=self._route.route_id,
                request_id=request_id,
            )
        except Exception as error:
            raise TargetExchangeUncertainOutcome(
                "target challenge verifier did not complete"
            ) from error

    def _result_verifies(
        self, result: SignedTargetExecutionResult, *, request_id: bytes
    ) -> bool:
        try:
            return self._verifier.verify_result(
                result,
                broker_pin=self._route.target_broker_pin,
                route_id=self._route.route_id,
                request_id=request_id,
            )
        except Exception as error:
            raise TargetExchangeUncertainOutcome(
                "target execution-result verifier did not complete"
            ) from error

    def _admission_probe_verifies(
        self,
        value: SignedTargetAdmissionProbe,
        *,
        challenge: SignedTargetChallenge,
        seat_nonce: bytes,
    ) -> bool:
        if not isinstance(self._verifier, TargetAdmissionProbeSignatureVerifier):
            return False
        target_boot_identity = _canonical_boot_identity(
            challenge.challenge.broker_boot_identity
        )
        if target_boot_identity is None:
            return False
        try:
            return self._verifier.verify_admission_probe(
                value,
                broker_pin=self._route.target_broker_pin,
                route_id=self._route.route_id,
                request_id=challenge.challenge.request_id,
                seat_nonce=seat_nonce,
                challenge_digest=hashlib.sha256(challenge.frame).digest(),
                target_boot_identity=target_boot_identity,
            )
        except Exception as error:
            raise TargetExchangeUncertainOutcome(
                "target admission-proof verifier did not complete"
            ) from error
