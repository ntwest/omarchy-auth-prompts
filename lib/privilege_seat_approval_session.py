"""Keep target seat freshness alive while a verified local approval is displayed."""

from __future__ import annotations

from dataclasses import dataclass
from threading import Event, Lock, Thread
from typing import TYPE_CHECKING, Protocol, final

from privilege_challenge_v2 import SignedChallengeV2Envelope
from privilege_protocol_v2 import (
    approval_record_matches_challenge,
    decode_approval_record_v2,
)
from privilege_seat_signing_wire import SeatSigningBootProofRequest
from privilege_seat_wire import SeatObservationState
from privilege_target_client import (
    TargetApproval,
    TargetExchangeCommitVerified,
)

if TYPE_CHECKING:
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_seat_v2 import ApprovalV2
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )
    from privilege_target_exchange import SignedTargetChallenge

_DEFAULT_OBSERVATION_INTERVAL_SECONDS = 0.5
_MAX_OBSERVATION_INTERVAL_SECONDS = 1.0
_DEFAULT_JOIN_TIMEOUT_SECONDS = 1.0
_MAX_JOIN_TIMEOUT_SECONDS = 1.0


class SeatApprovalSessionError(ValueError):
    """The local seat could not preserve a target-bound approval session."""


class SeatApprovalSessionUncertainOutcome(SeatApprovalSessionError):
    """A target seat proof or freshness observation could not be established."""


class SeatApprovalSessionCleanupFailed(RuntimeError):
    """The freshness worker did not stop cleanly before target commitment."""


class _SeatSigner(Protocol):
    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        """Issue one proof for the exact signed target challenge."""
        ...

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        """Issue one unlocked observation for one target freshness request."""
        ...


class _TargetSeatExchange(Protocol):
    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Submit one signed boot proof and return one target freshness request."""
        ...

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        """Submit one signed observation and return its one-use successor."""
        ...


class _SeatController(Protocol):
    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        """Display one verified approval and return its signed PAP2 record."""
        ...


def _boot_proof_matches(
    proof: SignedSeatBootProof, challenge: SignedTargetChallenge
) -> bool:
    """Require every challenge-derived SBP field before target admission."""
    signed = challenge.challenge
    issued = proof.proof
    return (
        issued.request_id == signed.request_id
        and issued.route_id == signed.route_id
        and issued.target_preflight_nonce == signed.target_preflight_nonce
        and issued.target_broker == challenge.signer
        and issued.target_route.value == signed.target
        and issued.seat_route.value == signed.seat
        and issued.target_boot_identity == signed.broker_boot_identity
        and bool(proof.signature)
    )


@final
class _FreshnessPump:
    """A one-way chain of target-issued unlocked-state observations."""

    def __init__(
        self,
        *,
        signer: _SeatSigner,
        target: _TargetSeatExchange,
        challenge: SeatFreshnessChallenge,
        interval_seconds: float,
    ) -> None:
        self._signer = signer
        self._target = target
        self._challenge = challenge
        self._interval_seconds = interval_seconds
        self._stop = Event()
        self._error: Exception | None = None
        self._error_lock = Lock()
        self._thread = Thread(target=self._run, daemon=True, name="seat-freshness")

    def start(self) -> None:
        """Start the pump before the blocking hardware approval begins."""
        self._thread.start()

    def check(self) -> None:
        """Raise if the target no longer has a continuous unlocked observation chain."""
        with self._error_lock:
            error = self._error
        if error is not None:
            raise SeatApprovalSessionUncertainOutcome(
                "seat freshness observation failed"
            ) from error

    def close(self, *, timeout_seconds: float) -> None:
        """Stop the worker and prove it terminated before the caller can continue."""
        self._stop.set()
        self._thread.join(timeout_seconds)
        if self._thread.is_alive():
            raise SeatApprovalSessionCleanupFailed("seat freshness thread did not stop")
        self.check()

    def _run(self) -> None:
        challenge = self._challenge
        try:
            while not self._stop.is_set():
                observation = self._signer.observation(challenge)
                if (
                    observation.observation.context != challenge.context
                    or observation.observation.freshness_nonce
                    != challenge.freshness_nonce
                    or observation.observation.sequence != challenge.sequence
                    or observation.observation.state
                    is not SeatObservationState.UNLOCKED
                    or not observation.signature
                ):
                    raise ValueError("seat returned an invalid unlocked observation")
                challenge = self._target.seat_observation(observation)
                if self._stop.wait(self._interval_seconds):
                    return
        except TargetExchangeCommitVerified:
            return
        except Exception as error:
            with self._error_lock:
                self._error = error


@final
class SeatApprovalOperation:
    """A live target observation chain around one local hardware approval."""

    def __init__(
        self,
        *,
        controller: _SeatController,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        pump: _FreshnessPump,
        join_timeout_seconds: float,
    ) -> None:
        self._controller = controller
        self._challenge = challenge
        self._origin = origin
        self._pump = pump
        self._join_timeout_seconds = join_timeout_seconds
        self._closing = False

    def approve(self) -> TargetApproval:
        """Run one visible local PIN and touch approval while pumping freshness."""
        self.check()
        try:
            approval = self._controller.run(
                SignedChallengeV2Envelope(
                    frame=self._challenge.frame,
                    signature=self._challenge.signature,
                ),
                self._origin,
            )
            record = decode_approval_record_v2(approval.approval_record)
        except Exception as error:
            raise SeatApprovalSessionUncertainOutcome(
                "seat hardware approval did not complete"
            ) from error
        if (
            not approval_record_matches_challenge(self._challenge.challenge, record)
            or not approval.signature
        ):
            raise SeatApprovalSessionUncertainOutcome(
                "seat hardware approval was not bound to the target challenge"
            )
        self.check()
        return TargetApproval(record=record, signature=approval.signature)

    def check(self) -> None:
        """Prove the observation worker remains healthy before target commitment."""
        if self._closing:
            raise SeatApprovalSessionUncertainOutcome(
                "seat approval operation is closing"
            )
        self._pump.check()

    def close_before_commit(self) -> None:
        """Stop before target approval and report any cleanup failure to the caller."""
        self._closing = True
        self._pump.close(timeout_seconds=self._join_timeout_seconds)

    def close_after_failure(self) -> Exception | None:
        """Stop after a prior failure without replacing that failure's outcome."""
        return self._close_without_replacing()

    def finish_after_target(self) -> Exception | None:
        """Stop after a signed target result without replacing that final result."""
        return self._close_without_replacing()

    def _close_without_replacing(self) -> Exception | None:
        self._closing = True
        try:
            self._pump.close(timeout_seconds=self._join_timeout_seconds)
        except Exception as error:
            return error
        return None


@dataclass(frozen=True, slots=True)
class SeatApprovalSession:
    """Open a verified seat proof and preserve it through target approval."""

    signer: _SeatSigner
    controller: _SeatController
    observation_interval_seconds: float = _DEFAULT_OBSERVATION_INTERVAL_SECONDS
    join_timeout_seconds: float = _DEFAULT_JOIN_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        for value, maximum, label in (
            (
                self.observation_interval_seconds,
                _MAX_OBSERVATION_INTERVAL_SECONDS,
                "seat observation interval",
            ),
            (
                self.join_timeout_seconds,
                _MAX_JOIN_TIMEOUT_SECONDS,
                "seat observation join timeout",
            ),
        ):
            if not isinstance(value, float) or not 0.0 < value <= maximum:
                raise ValueError(f"{label} must be finite and bounded")

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: _TargetSeatExchange,
    ) -> SeatApprovalOperation:
        """Start one target-bound freshness chain before showing the approval popup."""
        try:
            proof = self.signer.boot_proof(
                SeatSigningBootProofRequest(
                    target_challenge_record=challenge.frame,
                    target_challenge_signature=challenge.signature,
                )
            )
            if not _boot_proof_matches(proof, challenge):
                raise ValueError("seat boot proof did not bind the target challenge")
            freshness = target.seat_boot_proof(proof)
        except Exception as error:
            raise SeatApprovalSessionUncertainOutcome(
                "seat boot proof could not establish target freshness"
            ) from error
        pump = _FreshnessPump(
            signer=self.signer,
            target=target,
            challenge=freshness,
            interval_seconds=self.observation_interval_seconds,
        )
        try:
            pump.start()
        except RuntimeError as error:
            raise SeatApprovalSessionUncertainOutcome(
                "seat freshness worker could not start"
            ) from error
        return SeatApprovalOperation(
            controller=self.controller,
            challenge=challenge,
            origin=origin,
            pump=pump,
            join_timeout_seconds=self.join_timeout_seconds,
        )
