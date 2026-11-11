"""Compose one verified remote privilege run over an already bound SSH relay.

This boundary deliberately does not open SSH, choose a key, or run a popup.  Its
caller supplies an already-open, root-enrolled route and the seat's one-use
approval session.  A malformed or stale binding is refused before the local
broker or target exchange sees a request.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, final

from privilege_local_channel import LocalBrokerChannel
from privilege_origin_relay_client import OriginRelayChannel
from privilege_requester_proof_client import (
    RequesterProofChannel,
    RequesterProofClient,
    RequesterProofRoute,
)
from privilege_run_session import (
    PrivilegeRunSession,
    RequesterProofSession,
    RunSessionUnknownOutcome,
    SeatApprovalSession,
)
from privilege_target_client import (
    TargetExchangeChannel,
    TargetExchangeSignatureVerifier,
)
from privilege_target_ssh import TargetExchangeSshChannel
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from privilege_enrollment import SelectedRoute
    from privilege_protocol import Invocation, PublicKey
    from privilege_ssh import PrivilegeSshLease, RuntimeInspector, SshRunner
    from privilege_target_exchange import SignedTargetExecutionResult


class PrivilegeRunDriverError(ValueError):
    """The supplied route, private SSH lease, or target relay is not bound."""


class BoundTargetExchangeRelay(
    OriginRelayChannel, RequesterProofChannel, TargetExchangeChannel, Protocol
):
    """A persistent target relay that remains tied to one checked private lease."""

    plan: PrivateRoutePlan
    lease: PrivilegeSshLease

    def close(self) -> None:
        """Release the SSH passenger and its deadline watcher."""


class PrivilegeRunSessionResult(Protocol):
    """The small part of the run-session API this composition layer needs."""

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        """Run exactly one non-retryable invocation."""
        ...


class PrivilegeRunSessionFactory(Protocol):
    """Construct one run session after every route binding has been checked."""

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
    ) -> PrivilegeRunSessionResult:
        """Return one session for the supplied fixed identities."""
        ...


class TargetRelayFactory(Protocol):
    """Open the one checked target-exchange relay for a bound private lease."""

    def __call__(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        ssh: str,
        clock: Callable[[], float],
        uid: int,
        inspector: RuntimeInspector,
        runner: SshRunner,
        environment: Mapping[str, str],
    ) -> BoundTargetExchangeRelay:
        """Return one live relay for the exact plan and lease."""
        ...


def _require_bound_lease(lease: PrivilegeSshLease, plan: PrivateRoutePlan) -> None:
    if lease.host != plan.host:
        raise PrivilegeRunDriverError(
            "private SSH lease does not match the enrolled target"
        )
    if (
        lease.owner is None
        or lease.control_device is None
        or lease.control_inode is None
    ):
        raise PrivilegeRunDriverError(
            "private SSH lease is not bound to a live control master"
        )


@final
class _LocalRequesterProofChannel:
    """Give the fixed local broker its typed requester-proof interface."""

    def __init__(self) -> None:
        self._channel = LocalBrokerChannel()

    def exchange(self, request: bytes) -> bytes:
        """Exchange one requester-proof packet through the verified root socket."""
        return self._channel.exchange(request)


def _close_after_final_result(relay: BoundTargetExchangeRelay) -> None:
    """Release a relay without discarding a verified target result on close failure."""
    try:
        relay.close()
    except Exception:
        # The target result was already signature-verified. A local relay teardown failure
        # cannot revoke it and must not make the caller retry its invocation.
        return


def _close_while_preserving_unknown(relay: BoundTargetExchangeRelay) -> None:
    """Release a relay without replacing its existing unknown result."""
    try:
        relay.close()
    except Exception:
        # The preceding unknown result remains authoritative for the caller's no-retry rule.
        return


def _close_while_preserving_process_control(relay: BoundTargetExchangeRelay) -> None:
    """Release a relay without replacing an interrupt or process-exit request."""
    try:
        relay.close()
    except BaseException:
        # The caller's process-control exception must remain visible even when cleanup fails.
        return


@final
class PrivilegeRunDriver:
    """Run one invocation through a bound target relay and enrolled requester broker."""

    def __init__(
        self,
        *,
        selected_route: SelectedRoute,
        lease: PrivilegeSshLease,
        ssh: str,
        clock: Callable[[], float],
        uid: int,
        inspector: RuntimeInspector,
        runner: SshRunner,
        environment: Mapping[str, str],
        seat: SeatApprovalSession,
        requester_broker: RequesterProofChannel | None = None,
        target_verifier: TargetExchangeSignatureVerifier | None = None,
        session_factory: PrivilegeRunSessionFactory = PrivilegeRunSession,
        relay_factory: TargetRelayFactory = TargetExchangeSshChannel,
    ) -> None:
        self._selected_route = selected_route
        self._lease = lease
        self._ssh = ssh
        self._clock = clock
        self._uid = uid
        self._inspector = inspector
        self._runner = runner
        self._environment = dict(environment)
        self._requester_broker = requester_broker
        self._seat = seat
        self._target_verifier = (
            NativeTargetExchangeSignatureVerifier()
            if target_verifier is None
            else target_verifier
        )
        self._session_factory = session_factory
        self._relay_factory = relay_factory

    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult:
        """Run once and always close the checked SSH relay before returning."""
        plan = PrivateRoutePlan.from_selected_route(self._selected_route)
        _require_bound_lease(self._lease, plan)
        relay = self._relay_factory(
            plan=plan,
            lease=self._lease,
            ssh=self._ssh,
            clock=self._clock,
            uid=self._uid,
            inspector=self._inspector,
            runner=self._runner,
            environment=self._environment,
        )
        try:
            if relay.plan != plan or relay.lease != self._lease:
                raise PrivilegeRunDriverError(
                    "target relay does not match the enrolled route and bound SSH lease"
                )
            requester_channel = self._requester_proof_channel(relay)
            requester_proofs = RequesterProofClient(
                route=RequesterProofRoute(
                    route_id=plan.route_id,
                    requester_broker=self._selected_route.requester.broker_public_key,
                ),
                channel=requester_channel,
            )
            session = self._session_factory(
                relay_channel=relay,
                route_id=plan.route_id,
                target_identity=plan.target_machine.encode("utf-8"),
                requester_identity=self._selected_route.requester.machine_id.encode(
                    "utf-8"
                ),
                target_broker_pin=plan.target_broker_pin,
                target_verifier=self._target_verifier,
                requester_proofs=requester_proofs,
                seat=self._seat,
                deadline_monotonic=self._lease.deadline_monotonic,
                clock=self._clock,
            )
            result = session.run(request_id=request_id, invocation=invocation)
        except PrivilegeRunDriverError, RunSessionUnknownOutcome:
            _close_while_preserving_unknown(relay)
            raise
        except Exception:
            try:
                relay.close()
            except Exception as error:
                raise RunSessionUnknownOutcome(
                    "target relay closed without a final signed result"
                ) from error
            raise
        except BaseException:
            _close_while_preserving_process_control(relay)
            raise
        _close_after_final_result(relay)
        return result

    def _requester_proof_channel(
        self, relay: BoundTargetExchangeRelay
    ) -> RequesterProofChannel:
        if self._requester_broker is not None:
            return self._requester_broker
        if (
            self._selected_route.requester.machine_id
            == self._selected_route.target.machine_id
        ):
            return relay
        return _LocalRequesterProofChannel()
