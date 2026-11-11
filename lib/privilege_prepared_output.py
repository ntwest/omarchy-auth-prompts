"""Correlate verified preparation with a separately authenticated output pump.

Only the native capability can authorize an endpoint. These checks retain the
control facts before approval; none of these Python objects grants authority.
"""

from __future__ import annotations

import hashlib
import math
from typing import TYPE_CHECKING, final

from privilege_entry_contracts import ExpectedExecutionBinding, OutputCompletion
from privilege_protocol_v2 import encode_challenge_v2
from privilege_requester_proof_wire import (
    invocation_digest as canonical_invocation_digest,
)
from privilege_run_session import PrivilegeRunSession
from privilege_target_exchange import TargetOutcomeKind

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_entry_contracts import (
        AuthenticatedStdioCapability,
        ByteSink,
        CheckedCommandScope,
        ExecutionOutputPump,
    )
    from privilege_origin_relay_client import OriginRelayChannel
    from privilege_protocol import PublicKey
    from privilege_run_session import RequesterProofSession, SeatApprovalSession
    from privilege_target_client import TargetExchangeSignatureVerifier
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )


@final
class PreparedOutputObserver:
    """Attach one request's output before approval and retain its expected binding."""

    def __init__(
        self,
        *,
        scope: CheckedCommandScope,
        capability: AuthenticatedStdioCapability,
        stdout: ByteSink,
        stderr: ByteSink,
        deadline_monotonic: float,
    ) -> None:
        if (
            isinstance(deadline_monotonic, bool)
            or not math.isfinite(deadline_monotonic)
            or deadline_monotonic <= 0
        ):
            raise ValueError("output deadline is invalid")
        self._scope = scope
        self._capability = capability
        self._stdout = stdout
        self._stderr = stderr
        self._deadline = deadline_monotonic
        self._expected: ExpectedExecutionBinding | None = None
        self._pump: ExecutionOutputPump | None = None
        self._completion: OutputCompletion | None = None
        self._preparation_seen = False
        self._closed = False

    def prepared(
        self, *, challenge: SignedTargetChallenge, invocation_digest: bytes
    ) -> None:
        """Accept one verified challenge and start draining before the seat opens."""
        if self._preparation_seen or self._closed:
            raise ValueError("output preparation is already consumed")
        self._preparation_seen = True
        value = challenge.challenge
        if (
            value.route_id != self._scope.route_id
            or len(value.request_id) != 16
            or not any(value.request_id)
            or len(value.target_preflight_nonce) != 32
            or not any(value.target_preflight_nonce)
            or challenge.frame != encode_challenge_v2(value)
            or canonical_invocation_digest(value.invocation) != invocation_digest
        ):
            raise ValueError("output preparation does not bind the invocation")
        expected = ExpectedExecutionBinding(
            request_id=value.request_id,
            route_id=value.route_id,
            target_preflight_nonce=value.target_preflight_nonce,
            challenge_digest=hashlib.sha256(challenge.frame).digest(),
        )
        self._expected = expected
        binding = self._capability.bind_prepared(
            scope=self._scope, challenge=challenge, invocation_digest=invocation_digest
        )
        if (
            binding.request_id != expected.request_id
            or binding.route_id != expected.route_id
            or binding.invocation_digest != invocation_digest
            or binding.target_preflight_nonce != expected.target_preflight_nonce
            or binding.challenge_digest != expected.challenge_digest
        ):
            raise ValueError("native output receipt changed the prepared binding")
        # The capability checks the opaque native receipt again. Its start operation owns
        # closing any descriptors it acquires if it fails before returning a pump.
        self._pump = self._capability.start(
            binding=binding,
            stdout=self._stdout,
            stderr=self._stderr,
            deadline_monotonic=self._deadline,
        )

    def expected_binding(self, *, request_id: bytes) -> ExpectedExecutionBinding:
        """Return only facts captured before approval, never from an execution result."""
        expected = self._expected
        if expected is None or expected.request_id != request_id:
            raise ValueError("prepared output binding is unavailable")
        return expected

    def completion(
        self, *, request_id: bytes, result: SignedTargetExecutionResult
    ) -> OutputCompletion:
        """Drain once after the same verified terminal result, before closing output."""
        expected = self.expected_binding(request_id=request_id)
        outcome = result.state.outcome
        if (
            self._closed
            or self._pump is None
            or outcome.request_id != expected.request_id
            or outcome.route_id != expected.route_id
            or outcome.target_preflight_nonce != expected.target_preflight_nonce
            or outcome.challenge_digest != expected.challenge_digest
            or outcome.kind
            not in {
                TargetOutcomeKind.EXITED,
                TargetOutcomeKind.SIGNALED,
                TargetOutcomeKind.NOT_STARTED,
            }
        ):
            raise ValueError("output completion does not bind the terminal result")
        if self._completion is None:
            try:
                self._completion = self._pump.finished(result=result)
            except Exception:
                self._completion = OutputCompletion(
                    False, "authenticated output completion failed"
                )
        return self._completion

    def close(self) -> None:
        """Close request-owned output once without changing command or parent state."""
        if self._closed:
            return
        self._closed = True
        if self._pump is not None:
            self._pump.close()


@final
class PreparedOutputSessionFactory:
    """Inject output observation through the driver's existing session factory."""

    def __init__(self, *, observer: PreparedOutputObserver) -> None:
        self._observer = observer

    def __call__(
        self,
        *,
        relay_channel: OriginRelayChannel,
        route_id: bytes,
        target_identity: bytes,
        requester_identity: bytes,
        target_broker_pin: PublicKey,
        target_verifier: TargetExchangeSignatureVerifier,
        requester_proofs: RequesterProofSession,
        seat: SeatApprovalSession,
        deadline_monotonic: float,
        clock: Callable[[], float],
    ) -> PrivilegeRunSession:
        return PrivilegeRunSession(
            relay_channel=relay_channel,
            route_id=route_id,
            target_identity=target_identity,
            requester_identity=requester_identity,
            target_broker_pin=target_broker_pin,
            target_verifier=target_verifier,
            requester_proofs=requester_proofs,
            seat=seat,
            deadline_monotonic=deadline_monotonic,
            clock=clock,
            prepared_observer=self._observer,
        )
