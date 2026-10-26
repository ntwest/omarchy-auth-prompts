"""One bounded PREPARE, seat approval, and APPROVE exchange.

The caller supplies already-open, authenticated clients.  This module neither
opens SSH nor accesses a security key.  It keeps the request on one route and
does not retry, cancel, or resubmit after a failed exchange.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_origin_relay_client import OriginRelayClient, OriginRelayRoute
from privilege_origin_v2 import OriginProof, OriginProofSidecar
from privilege_requester_proof_wire import (
    invocation_digest as canonical_invocation_digest,
)
from privilege_target_client import TargetExchangeClient, TargetExchangeRoute
from privilege_target_exchange import TargetPrepareRequest

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_origin_relay_client import (
        OriginRelayChannel,
        OriginRelayPreflightSuccess,
    )
    from privilege_protocol import Invocation, PublicKey
    from privilege_target_client import TargetApproval, TargetExchangeSignatureVerifier
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )


class PrivilegeRunSessionError(ValueError):
    """The invocation could not retain one verified remote approval sequence."""


class RunSessionUnknownOutcome(PrivilegeRunSessionError):
    """A request may remain prepared or committed, so it must not be retried."""


class RequesterProofSession(Protocol):
    """The existing typed PRPQ/PRPA requester-proof client boundary."""

    def submit(
        self, *, notice: OriginRelayPreflightSuccess, invocation: Invocation
    ) -> OriginProofSidecar:
        """Return the verified requester-origin sidecar for the target notice."""
        ...


class SeatApprovalOperation(Protocol):
    """A live freshness chain held through the target's final approval reply."""

    def approve(self) -> TargetApproval:
        """Return one bound hardware approval while the chain remains live."""
        ...

    def check(self) -> None:
        """Refuse if observation failed before sending the approval."""
        ...

    def close_after_failure(self) -> Exception | None:
        """Stop after an error without replacing the existing outcome."""
        ...

    def finish_after_target(self) -> Exception | None:
        """Stop after a signed result without replacing that result."""
        ...


class SeatApprovalSession(Protocol):
    """Open one seat-owned boot proof and continuing freshness chain."""

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: TargetExchangeClient,
    ) -> SeatApprovalOperation:
        """Start one bound approval operation before displaying its popup."""
        ...


def _close_after_failure(
    operation: SeatApprovalOperation, error: BaseException
) -> None:
    """Keep the first failure authoritative even if observation cleanup fails."""
    try:
        cleanup = operation.close_after_failure()
    except BaseException as cleanup_error:
        cleanup = cleanup_error
    if cleanup is not None:
        error.add_note("seat observation cleanup also failed")


def _finish_after_result(operation: SeatApprovalOperation) -> None:
    """Report cleanup trouble without discarding a signed target result."""
    try:
        cleanup = operation.finish_after_target()
    except BaseException as cleanup_error:
        cleanup = cleanup_error
    if cleanup is not None:
        print(
            "privilege-seat: seat observation cleanup incomplete after signed target result",
            file=sys.stderr,
        )


@dataclass(frozen=True, slots=True)
class _OriginReader:
    contents: bytes
    position: int = 0

    def take(self, size: int) -> tuple[bytes, _OriginReader]:
        if size < 0 or size > len(self.contents) - self.position:
            raise PrivilegeRunSessionError("requester origin record is truncated")
        end = self.position + size
        return self.contents[self.position : end], _OriginReader(self.contents, end)

    def u32(self) -> tuple[int, _OriginReader]:
        value, following = self.take(4)
        return int.from_bytes(value, "big"), following

    def u64(self) -> tuple[int, _OriginReader]:
        value, following = self.take(8)
        return int.from_bytes(value, "big"), following

    def field(self) -> tuple[bytes, _OriginReader]:
        size, following = self.u32()
        return following.take(size)


def _origin_proof(sidecar: OriginProofSidecar) -> OriginProof:
    reader = _OriginReader(sidecar.record)
    magic, reader = reader.take(4)
    if magic != b"POR\x01":
        raise PrivilegeRunSessionError("requester origin record has the wrong format")
    route_id, reader = reader.take(16)
    request_id, reader = reader.take(16)
    target_nonce, reader = reader.take(32)
    caller_uid, reader = reader.u64()
    caller_pid, reader = reader.u64()
    caller_start_identity, reader = reader.u64()
    invocation, reader = reader.field()
    requester_broker, reader = reader.field()
    if reader.position != len(reader.contents):
        raise PrivilegeRunSessionError("requester origin record has trailing data")
    if (
        not any(route_id)
        or not any(request_id)
        or not any(target_nonce)
        or not 0 < caller_uid <= 0xFFFF_FFFF
        or not 0 < caller_pid <= 0x7FFF_FFFF
        or caller_start_identity <= 0
        or len(invocation) != 32
        or not requester_broker
        or not sidecar.signature
    ):
        raise PrivilegeRunSessionError("requester origin record is invalid")
    from privilege_protocol import PublicKey

    return OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=target_nonce,
        caller_uid=caller_uid,
        caller_pid=caller_pid,
        caller_start_identity=caller_start_identity,
        invocation_digest=invocation,
        requester_broker=PublicKey(requester_broker),
    )


def _bound_origin(
    sidecar: OriginProofSidecar,
    *,
    notice: OriginRelayPreflightSuccess,
    request_id: bytes,
    invocation_digest: bytes,
) -> OriginProof:
    proof = _origin_proof(sidecar)
    if (
        proof.request_id != request_id
        or proof.request_id != notice.request_id
        or proof.route_id != notice.route_id
        or proof.target_preflight_nonce != notice.target_nonce
        or proof.invocation_digest != invocation_digest
        or proof.invocation_digest != notice.invocation_digest
    ):
        raise PrivilegeRunSessionError(
            "requester origin record does not bind the target preflight"
        )
    return proof


@final
class PrivilegeRunSession:
    """Run one invocation through the existing origin, seat, and target clients."""

    def __init__(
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
        invocation_digest: Callable[[Invocation], bytes] = canonical_invocation_digest,
    ) -> None:
        self._origin_relay = OriginRelayClient(
            route=OriginRelayRoute(route_id=route_id), channel=relay_channel
        )
        self._requester_proofs = requester_proofs
        self._target = TargetExchangeClient(
            route=TargetExchangeRoute(
                route_id=route_id,
                target_identity=target_identity,
                requester_identity=requester_identity,
                target_broker_pin=target_broker_pin,
            ),
            channel=relay_channel,
            verifier=target_verifier,
        )
        self._seat = seat
        self._invocation_digest = invocation_digest

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        """Perform one non-retryable PREPARE, seat approval, and APPROVE sequence."""
        if len(request_id) != 16 or not any(request_id):
            raise PrivilegeRunSessionError("request ID is not a nonzero 16-byte value")
        try:
            digest = self._invocation_digest(invocation)
        except ValueError as error:
            raise PrivilegeRunSessionError(
                "canonical invocation digest is invalid"
            ) from error
        if len(digest) != 32:
            raise PrivilegeRunSessionError("canonical invocation digest is invalid")
        try:
            self._origin_relay.activate()
            notice = self._origin_relay.preflight(
                request_id=request_id, invocation_digest=digest
            )
            sidecar = self._requester_proofs.submit(
                notice=notice, invocation=invocation
            )
            proof = _bound_origin(
                sidecar,
                notice=notice,
                request_id=request_id,
                invocation_digest=digest,
            )
            challenge = self._target.prepare(
                TargetPrepareRequest(
                    invocation=invocation,
                    attestation=proof,
                    origin_record=sidecar.record,
                    origin_signature=sidecar.signature,
                )
            )
        except ValueError as error:
            raise RunSessionUnknownOutcome(
                "remote preparation ended without a final signed result"
            ) from error
        try:
            operation = self._seat.open(
                challenge=challenge, origin=sidecar, target=self._target
            )
        except Exception as error:
            raise RunSessionUnknownOutcome(
                "seat approval ended without a final signed result"
            ) from error
        try:
            approval = operation.approve()
            operation.check()
        except BaseException as error:
            _close_after_failure(operation, error)
            if not isinstance(error, Exception):
                raise
            raise RunSessionUnknownOutcome(
                "seat approval ended without a final signed result"
            ) from error
        try:
            result = self._target.approve(approval)
        except BaseException as error:
            _close_after_failure(operation, error)
            if not isinstance(error, Exception):
                raise
            raise RunSessionUnknownOutcome(
                "target approval ended without a final signed result"
            ) from error
        _finish_after_result(operation)
        return result

    def cancel(self, *, request_id: bytes) -> SignedTargetExecutionResult:
        """Send one explicit cancellation; this class never cancels automatically."""
        if len(request_id) != 16 or not any(request_id):
            raise PrivilegeRunSessionError("request ID is not a nonzero 16-byte value")
        try:
            return self._target.cancel(request_id)
        except ValueError as error:
            raise RunSessionUnknownOutcome(
                "target cancellation ended without a final signed result"
            ) from error
