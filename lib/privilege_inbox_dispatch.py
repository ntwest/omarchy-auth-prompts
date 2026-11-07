"""Frontend-only dispatch for one prepared inbox approval session."""

from __future__ import annotations

import time
from dataclasses import dataclass
from secrets import token_bytes
from typing import TYPE_CHECKING, Protocol, final

from privilege_direct_queued_controller import (
    DirectQueuedControllerEmptyQueue,
    DirectQueuedControllerUnknownOutcome,
)
from privilege_inbox_freshness_wire import (
    InboxApprovalEnvelope,
    InboxBinding,
    InboxFreshnessProtocolError,
    InboxTargetResponse,
    decode_inbox_approval_reply_delivery,
    decode_inbox_target_request,
)
from privilege_inbox_frontend import InboxNotificationClient, InboxNotificationError
from privilege_protocol_v2 import (
    approval_record_v2_for_challenge,
    decode_approval_record_v2,
)
from privilege_queued_requester_wire import QueuedCommandPhase
from privilege_safe_diagnostic import QueuedDiagnostic
from privilege_target_admission_probe import TargetAdmissionProbeRequest
from privilege_target_client import TargetExchangeRefused
from privilege_target_exchange import (
    SignedTargetChallenge,
    SignedTargetExecutionResult,
    TargetAdmissionProbeSuccess,
    TargetApproval,
    TargetCancelSuccess,
    TargetExchangeOperation,
    TargetExchangePacketMetadata,
    TargetExchangeProtocolError,
    TargetExchangeRefusal,
    TargetSeatBootProofRequest,
    TargetSeatBootProofSuccess,
    TargetSeatObservationRequest,
    TargetSeatObservationSuccess,
    decode_target_exchange_request,
    encode_target_exchange_response,
    encode_target_prepare_success_tuple,
)

if TYPE_CHECKING:
    import socket
    from collections.abc import Callable

    from privilege_direct_queued_controller import PreparedDirectQueuedCommand
    from privilege_inbox_wire import InboxRegistrationChallenge
    from privilege_queued_requester_wire import QueuedCommandReadiness
    from privilege_safe_diagnostic import DiagnosticStage
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )
    from privilege_target_admission_probe import SignedTargetAdmissionProbe


class InboxApprovalDispatchError(ValueError):
    """An inbox approval packet cannot safely continue its prepared command."""


class InboxApprovalDispatchUnknownOutcome(InboxApprovalDispatchError):
    """The prepared command may still have a native outcome, so it must not replay."""

    def __init__(
        self, message: str, *, diagnostic: QueuedDiagnostic | None = None
    ) -> None:
        super().__init__(message)
        self.diagnostic: QueuedDiagnostic = (
            QueuedDiagnostic("notification") if diagnostic is None else diagnostic
        )


class PreparedInboxController(Protocol):
    """The delivered frontend's bounded preparation and read-only readiness view."""

    def prepare_next(self) -> PreparedDirectQueuedCommand:
        """Prepare exactly one delivered direct command without submitting a command."""
        ...

    def readiness(
        self, prepared: PreparedDirectQueuedCommand, /
    ) -> QueuedCommandReadiness:
        """Read only the native phase for this retained delivered command."""
        ...


class InboxTargetExchange(Protocol):
    """The existing prepared target client, limited to inbox operations."""

    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Return the first target freshness challenge."""
        ...

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        """Return the next target freshness challenge."""
        ...

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return a verified target proof for this exact admission nonce."""
        ...

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        """Commit one verified hardware approval without retrying it."""
        ...

    def cancel(self, request_id: bytes) -> SignedTargetExecutionResult:
        """Cancel the one uncommitted request if the target remains reachable."""
        ...


def _unknown(
    message: str,
    *,
    stage: DiagnosticStage = "notification",
    request_id: bytes | None = None,
) -> InboxApprovalDispatchUnknownOutcome:
    return InboxApprovalDispatchUnknownOutcome(
        f"inbox approval outcome is unknown; do not replay ({message})",
        diagnostic=QueuedDiagnostic(stage, request_id),
    )


def _with_request_id(
    error: InboxApprovalDispatchUnknownOutcome, request_id: bytes
) -> InboxApprovalDispatchUnknownOutcome:
    if error.diagnostic.request_id is not None:
        return error
    return InboxApprovalDispatchUnknownOutcome(
        str(error),
        diagnostic=QueuedDiagnostic(error.diagnostic.stage, request_id),
    )


def _pif_cancel(binding: InboxBinding) -> bytes:
    return b"PIFK\x01" + b"".join(
        (
            binding.route_id,
            binding.scope_id,
            binding.inbox_nonce,
            binding.approval_session_nonce,
            binding.request_id,
            binding.target_preflight_nonce,
            binding.challenge_digest,
        )
    )


def _validate_envelope(
    envelope: InboxApprovalEnvelope, prepared: PreparedDirectQueuedCommand
) -> None:
    binding = envelope.binding
    expected_digest = approval_record_v2_for_challenge(
        prepared.challenge.challenge
    ).challenge_digest
    if (
        binding.request_id != prepared.request_id
        or binding.route_id != prepared.route_id
        or binding.target_preflight_nonce != prepared.target_preflight_nonce
        or binding.challenge_digest != prepared.challenge_digest
        or prepared.challenge_digest != expected_digest
        or envelope.challenge != encode_target_prepare_success_tuple(prepared.challenge)
        or envelope.origin_record != prepared.challenge.origin_record
        or envelope.origin_signature != prepared.challenge.origin_signature
        or envelope.requester_broker_pin != prepared.challenge.origin_signer.value
    ):
        raise _unknown("approval envelope changed prepared bindings")


def _freshness_matches_binding(
    challenge: SeatFreshnessChallenge, binding: InboxBinding
) -> bool:
    context = challenge.context
    return (
        context.request_id == binding.request_id
        and context.route_id == binding.route_id
        and context.target_preflight_nonce == binding.target_preflight_nonce
    )


@dataclass(frozen=True, slots=True)
class InboxApprovalDispatchFactory:
    """Root CLI composition input for one same-F notification socket and direct controller."""

    controller: PreparedInboxController
    target: InboxTargetExchange
    endpoint_factory: Callable[[], socket.socket]
    deadline_monotonic: float
    session_nonce_factory: Callable[[], bytes] = token_bytes

    def build(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> InboxApprovalDispatchRunner:
        """Build the F-local runner; no requester submission or turn attachment is exposed."""
        return InboxApprovalDispatchRunner(
            endpoint_factory=self.endpoint_factory,
            controller=self.controller,
            target=self.target,
            deadline_monotonic=self.deadline_monotonic,
            clock=clock,
            sleeper=sleeper,
            session_nonce_factory=self.session_nonce_factory,
        )

    def run_next(
        self, registration: InboxRegistrationChallenge
    ) -> SignedTargetExecutionResult:
        """Prepare once and construct PIFM only from a verified PICA registration."""
        return self.build().run_next(registration)


@final
class InboxApprovalDispatchRunner:
    """Prepare once, wait only for native turn confirmation, then run one PIF session."""

    def __init__(
        self,
        *,
        endpoint_factory: Callable[[], socket.socket],
        controller: PreparedInboxController,
        target: InboxTargetExchange,
        deadline_monotonic: float,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        session_nonce_factory: Callable[[], bytes] = token_bytes,
    ) -> None:
        self._endpoint_factory = endpoint_factory
        self._controller = controller
        self._target = target
        self._deadline_monotonic = deadline_monotonic
        self._clock = clock
        self._sleeper = sleeper
        self._session_nonce_factory = session_nonce_factory
        self._consumed = False

    @classmethod
    def for_test(
        cls,
        *,
        endpoint: socket.socket,
        controller: PreparedInboxController,
        target: InboxTargetExchange,
        deadline_monotonic: float,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        session_nonce_factory: Callable[[], bytes] = token_bytes,
    ) -> InboxApprovalDispatchRunner:
        """Build a socket-fixture runner without opening a production endpoint."""
        return cls(
            endpoint_factory=lambda: endpoint,
            controller=controller,
            target=target,
            deadline_monotonic=deadline_monotonic,
            clock=clock,
            sleeper=sleeper,
            session_nonce_factory=session_nonce_factory,
        )

    def run_next(
        self, registration: InboxRegistrationChallenge
    ) -> SignedTargetExecutionResult:
        """Prepare once, then build PIFM from verified registration facts."""
        if self._consumed:
            raise _unknown("dispatch was already consumed")
        self._consumed = True
        prepared = self._prepare()
        envelope = self._envelope(registration, prepared)
        self._wait_for_turn(prepared)
        try:
            endpoint = self._endpoint_factory()
        except (OSError, TypeError, ValueError) as error:
            try:
                self._target.cancel(prepared.request_id)
            except (OSError, TypeError, ValueError) as cancel_error:
                raise _unknown(
                    "notification endpoint and cancellation are unavailable",
                    request_id=prepared.request_id,
                ) from cancel_error
            raise _unknown(
                "notification endpoint could not open", request_id=prepared.request_id
            ) from error
        notification = InboxNotificationClient(
            endpoint=endpoint,
            binding=envelope.binding,
            deadline_monotonic=self._deadline_monotonic,
        )
        return InboxApprovalDispatcher(
            notification=notification, target=self._target
        ).run(envelope, prepared)

    def _envelope(
        self,
        registration: InboxRegistrationChallenge,
        prepared: PreparedDirectQueuedCommand,
    ) -> InboxApprovalEnvelope:
        nonce = self._session_nonce_factory()
        if (
            registration.route_id != prepared.route_id
            or len(nonce) != 32
            or not any(nonce)
        ):
            raise _unknown(
                "inbox registration did not match prepared command",
                stage="prepare",
                request_id=prepared.request_id,
            )
        return InboxApprovalEnvelope(
            binding=InboxBinding(
                route_id=registration.route_id,
                scope_id=registration.scope_id,
                inbox_nonce=registration.inbox_nonce,
                approval_session_nonce=nonce,
                request_id=prepared.request_id,
                target_preflight_nonce=prepared.target_preflight_nonce,
                challenge_digest=prepared.challenge_digest,
            ),
            challenge=encode_target_prepare_success_tuple(prepared.challenge),
            origin_record=prepared.challenge.origin_record,
            origin_signature=prepared.challenge.origin_signature,
            requester_broker_pin=prepared.challenge.origin_signer.value,
        )

    def _prepare(self) -> PreparedDirectQueuedCommand:
        try:
            return self._controller.prepare_next()
        except DirectQueuedControllerEmptyQueue:
            raise
        except DirectQueuedControllerUnknownOutcome as error:
            raise InboxApprovalDispatchUnknownOutcome(
                "inbox preparation did not finish",
                diagnostic=error.diagnostic,
            ) from error
        except (OSError, TypeError, ValueError) as error:
            raise _unknown("direct preparation failed", stage="prepare") from error

    def _wait_for_turn(self, prepared: PreparedDirectQueuedCommand) -> None:
        deadline = self._deadline_monotonic
        while True:
            now = self._clock()
            if now >= deadline:
                raise _unknown(
                    "original owner did not confirm its authentication turn",
                    stage="turn",
                    request_id=prepared.request_id,
                )
            try:
                readiness = self._controller.readiness(prepared)
            except (OSError, TypeError, ValueError) as error:
                raise _unknown(
                    "native turn readiness was unavailable",
                    stage="readiness",
                    request_id=prepared.request_id,
                ) from error
            if (
                readiness.request_id != prepared.request_id
                or readiness.route_id != prepared.route_id
                or readiness.remaining_lifetime_ns <= 0
            ):
                raise _unknown(
                    "native turn readiness changed the prepared command",
                    stage="readiness",
                    request_id=prepared.request_id,
                )
            deadline = min(
                deadline, now + readiness.remaining_lifetime_ns / 1_000_000_000
            )
            if readiness.phase is QueuedCommandPhase.turn_confirmed:
                return
            if readiness.phase is not QueuedCommandPhase.prepared:
                raise _unknown(
                    "native turn readiness regressed before confirmation",
                    stage="turn",
                    request_id=prepared.request_id,
                )
            wait_seconds = min(
                0.025,
                deadline - now,
                readiness.remaining_lifetime_ns / 1_000_000_000,
            )
            if wait_seconds <= 0.0:
                raise _unknown(
                    "native turn readiness expired",
                    stage="turn",
                    request_id=prepared.request_id,
                )
            self._sleeper(wait_seconds)


@final
class InboxApprovalDispatcher:
    """Dispatch only the closed PIF target operation set over one notification socket."""

    def __init__(
        self, *, notification: InboxNotificationClient, target: InboxTargetExchange
    ) -> None:
        self._notification = notification
        self._target = target
        self._cancelled = False
        self._committed = False

    @staticmethod
    def notification_for_test(
        *, endpoint: socket.socket, binding: InboxBinding, deadline_monotonic: float
    ) -> InboxNotificationClient:
        """Construct a real notification client for a local seqpacket fixture."""
        return InboxNotificationClient(
            endpoint=endpoint,
            binding=binding,
            deadline_monotonic=deadline_monotonic,
        )

    def run(
        self,
        envelope: InboxApprovalEnvelope,
        prepared: PreparedDirectQueuedCommand,
    ) -> SignedTargetExecutionResult:
        """Deliver one envelope and process pushes until cancellation or one target result."""
        _validate_envelope(envelope, prepared)
        try:
            self._notification.begin(envelope)
            while True:
                frame = self._notification.receive()
                if frame.startswith(b"PIFR\x01"):
                    return self._approve(frame, envelope.binding, prepared)
                if frame == _pif_cancel(envelope.binding):
                    self._cancelled = True
                    result = self._target.cancel(envelope.binding.request_id)
                    self._send_target_result(
                        envelope.binding,
                        TargetExchangeOperation.CANCEL,
                        TargetCancelSuccess(result),
                    )
                    raise _unknown("seat cancelled the prepared command")
                self._dispatch_target_request(frame, envelope.binding, prepared)
        except InboxApprovalDispatchUnknownOutcome as error:
            self._cancel_after_failure(envelope.binding)
            raise _with_request_id(error, envelope.binding.request_id) from error
        except (
            InboxFreshnessProtocolError,
            InboxNotificationError,
            TargetExchangeProtocolError,
            ValueError,
        ) as error:
            self._cancel_after_failure(envelope.binding)
            raise _unknown(
                "inbox frame or target exchange was invalid",
                request_id=envelope.binding.request_id,
            ) from error

    def _dispatch_target_request(
        self,
        frame: bytes,
        binding: InboxBinding,
        prepared: PreparedDirectQueuedCommand,
    ) -> None:
        request = decode_inbox_target_request(frame, expected_binding=binding)
        try:
            decoded = decode_target_exchange_request(
                request.request, TargetExchangePacketMetadata()
            )
        except TargetExchangeProtocolError as error:
            raise _unknown("PIF target request was not canonical") from error
        if request.operation is TargetExchangeOperation.SEAT_BOOT_PROOF:
            if not isinstance(decoded, TargetSeatBootProofRequest):
                raise _unknown("PIF boot request changed operation")
            proof = decoded.proof.proof
            if (
                proof.request_id != binding.request_id
                or proof.route_id != binding.route_id
                or proof.target_preflight_nonce != binding.target_preflight_nonce
            ):
                raise _unknown("PIF boot proof changed prepared bindings")
            try:
                freshness = self._target.seat_boot_proof(decoded.proof)
            except TargetExchangeRefused as error:
                self._send_target_result(
                    binding,
                    request.operation,
                    TargetExchangeRefusal(request.operation, error.error),
                )
                self._cancelled = True
                raise _unknown("target refused the boot proof") from error
            if not _freshness_matches_binding(freshness, binding):
                raise _unknown("target boot response changed prepared bindings")
            response = TargetSeatBootProofSuccess(freshness)
        elif request.operation is TargetExchangeOperation.SEAT_OBSERVATION:
            if not isinstance(decoded, TargetSeatObservationRequest):
                raise _unknown("PIF observation request changed operation")
            context = decoded.observation.observation.context
            if (
                context.request_id != binding.request_id
                or context.route_id != binding.route_id
                or context.target_preflight_nonce != binding.target_preflight_nonce
            ):
                raise _unknown("PIF observation changed prepared bindings")
            try:
                freshness = self._target.seat_observation(decoded.observation)
            except TargetExchangeRefused as error:
                self._send_target_result(
                    binding,
                    request.operation,
                    TargetExchangeRefusal(request.operation, error.error),
                )
                self._cancelled = True
                raise _unknown("target refused the observation") from error
            if not _freshness_matches_binding(freshness, binding):
                raise _unknown("target observation response changed prepared bindings")
            response = TargetSeatObservationSuccess(freshness)
        elif request.operation is TargetExchangeOperation.ADMISSION_PROBE:
            if not isinstance(decoded, TargetAdmissionProbeRequest):
                raise _unknown("PIF admission request changed operation")
            try:
                probe = self._target.admission_probe(
                    challenge=prepared.challenge, seat_nonce=decoded.seat_nonce
                )
            except TargetExchangeRefused as error:
                self._send_target_result(
                    binding,
                    request.operation,
                    TargetExchangeRefusal(request.operation, error.error),
                )
                self._cancelled = True
                raise _unknown("target refused the admission proof") from error
            if (
                probe.probe.request_id != binding.request_id
                or probe.probe.route_id != binding.route_id
                or probe.probe.seat_nonce != decoded.seat_nonce
                or probe.probe.challenge_digest != binding.challenge_digest
            ):
                raise _unknown("target admission proof changed its binding")
            response = TargetAdmissionProbeSuccess(probe)
        else:
            raise _unknown("PIF request operation is not permitted")
        self._send_target_result(binding, request.operation, response)

    def _approve(
        self,
        frame: bytes,
        binding: InboxBinding,
        prepared: PreparedDirectQueuedCommand,
    ) -> SignedTargetExecutionResult:
        if self._committed:
            raise _unknown("approval reply was duplicated")
        try:
            reply = decode_inbox_approval_reply_delivery(frame)
            if reply.binding != binding:
                raise InboxApprovalDispatchError("approval reply changed binding")
            approval = TargetApproval(
                record=decode_approval_record_v2(reply.approval_record),
                signature=reply.approval_signature,
            )
        except ValueError as error:
            raise _unknown("approval reply was invalid") from error
        expected = approval_record_v2_for_challenge(prepared.challenge.challenge)
        if approval.record != expected:
            raise _unknown("approval reply changed prepared challenge")
        self._committed = True
        result = self._target.approve(approval)
        outcome = result.state.outcome
        if (
            result.state.operation is not TargetExchangeOperation.APPROVE
            or outcome.request_id != binding.request_id
            or outcome.route_id != binding.route_id
            or outcome.target_preflight_nonce != binding.target_preflight_nonce
            or outcome.challenge_digest != binding.challenge_digest
        ):
            raise _unknown("target approval result changed prepared bindings")
        self._notification.send_approval_result(result)
        return result

    def _send_target_result(
        self,
        binding: InboxBinding,
        operation: TargetExchangeOperation,
        response: TargetSeatBootProofSuccess
        | TargetSeatObservationSuccess
        | TargetAdmissionProbeSuccess
        | TargetCancelSuccess
        | TargetExchangeRefusal,
    ) -> None:
        self._notification.send_target_response(
            InboxTargetResponse(
                binding=binding,
                operation=operation,
                response=encode_target_exchange_response(response),
            )
        )

    def _cancel_after_failure(self, binding: InboxBinding) -> None:
        if self._cancelled or self._committed:
            return
        self._cancelled = True
        try:
            result = self._target.cancel(binding.request_id)
            self._send_target_result(
                binding, TargetExchangeOperation.CANCEL, TargetCancelSuccess(result)
            )
        except OSError, TypeError, ValueError, TargetExchangeProtocolError:
            return
