"""Detached status composition over two independently selected existing masters."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

import settings
from privilege_cli import ParsedRequest, PrivilegeCLIResponse
from privilege_connection import ManagedMasterProvider
from privilege_enrollment import (
    EnrollmentError,
    PrivilegeEnrollment,
    SelectedRoute,
    load_production_enrollment,
)
from privilege_master_provider import SubprocessPrivilegeSshRunner
from privilege_remote_broker import RemoteBrokerSshExchange
from privilege_ssh import LocalRuntimeInspector
from privilege_status import NativeStatusRecordVerifier as StatusVerifier
from privilege_status import (
    RecoveredStatus,
    RecoveryStatusKind,
    StatusChallengeEnrollment,
    StatusRecoveryVerifier,
)
from privilege_status_client import (
    StatusRecoveryClient,
    StatusRecoveryRequest,
    StatusRecoveryRoute,
)
from privilege_status_native import NativeStatusRecordVerifier
from privilege_status_transport import PinnedStatusExchange, RequesterStatusProofRpc
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_connection import ConnectionStatus
    from privilege_ssh import PrivilegeSshLease
    from privilege_status_transport import FixedRelayExchange


@dataclass(frozen=True, slots=True)
class StatusRuntimeContext:
    enrollment: StatusChallengeEnrollment
    target_relay: FixedRelayExchange
    requester_relay: FixedRelayExchange


class StatusContextResolver(Protocol):
    def resolve(self, request: ParsedRequest) -> StatusRuntimeContext: ...


class _ExistingMaster(Protocol):
    def status(self) -> ConnectionStatus: ...


class _ExchangeFactory(Protocol):
    def __call__(
        self, selected: SelectedRoute, lease: PrivilegeSshLease, /
    ) -> FixedRelayExchange: ...


def _provider(selected: SelectedRoute) -> _ExistingMaster:
    askpass = settings.tool("seat-askpass")
    if askpass is None:
        raise ValueError("checked privilege connection installation is unavailable")
    return ManagedMasterProvider(selected_route=selected, askpass=askpass)


def _exchange(selected: SelectedRoute, lease: PrivilegeSshLease) -> FixedRelayExchange:
    return RemoteBrokerSshExchange(
        plan=PrivateRoutePlan.from_selected_route(selected),
        lease=lease,
        clock=time.monotonic,
        uid=os.getuid(),
        inspector=LocalRuntimeInspector(),
        runner=SubprocessPrivilegeSshRunner(),
        environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"},
    )


@final
class ProductionStatusResolver:
    """Resolve trusted pins/generation and existing transport; never open or renew it."""

    def __init__(
        self,
        *,
        enrollment_loader: Callable[
            [], PrivilegeEnrollment
        ] = load_production_enrollment,
        provider_factory: Callable[[SelectedRoute], _ExistingMaster] = _provider,
        exchange_factory: _ExchangeFactory = _exchange,
    ) -> None:
        self._enrollment_loader = enrollment_loader
        self._provider_factory = provider_factory
        self._exchange_factory = exchange_factory

    def _existing(
        self, enrollment: PrivilegeEnrollment, *, requester: str, target: str
    ) -> tuple[SelectedRoute, PrivilegeSshLease]:
        for label in enrollment.enrolled_key_labels():
            try:
                selected = enrollment.select_by_key_label(
                    requester=requester,
                    target=target,
                    seat=enrollment.local_machine,
                    key_label=label,
                )
                state = self._provider_factory(selected).status()
            except OSError, ValueError:
                continue
            lease = state.lease
            if (
                state.state != "connected"
                or state.remaining_seconds <= 0
                or lease is None
            ):
                continue
            if (
                lease.host != selected.host
                or lease.owner is None
                or lease.owner.uid != 1000
                or lease.control_device is None
                or lease.control_inode is None
            ):
                raise EnrollmentError("status master changed its enrolled binding")
            return selected, lease
        raise EnrollmentError("status requires an already checked enrolled master")

    def resolve(self, request: ParsedRequest) -> StatusRuntimeContext:
        if (
            request.operation != "status"
            or request.on is None
            or request.target is None
            or request.argv
            or os.getuid() != 1000
        ):
            raise EnrollmentError(
                "status request is not an enrolled recovery operation"
            )
        enrollment = self._enrollment_loader()
        seat_generation = enrollment.policy_generation
        target, target_lease = self._existing(
            enrollment, requester=request.on, target=request.target
        )
        requester, requester_lease = self._existing(
            enrollment, requester=request.on, target=request.on
        )
        if requester.requester != target.requester or requester.seat != target.seat:
            raise EnrollmentError(
                "status relays have different enrolled requester or seat"
            )
        generation: int | None = seat_generation
        if target.requester.machine_id == target.target.machine_id:
            # The live native requester proof checks this target's current policy and
            # durable submission. The seat's generation cannot fence a different machine.
            generation = None
        constraints = StatusChallengeEnrollment(
            target_broker=target.target.broker_public_key,
            route_id=target.route_id,
            requester_broker=target.requester.broker_public_key.value,
            requester_uid=1000,
            policy_generation=generation,
        )
        return StatusRuntimeContext(
            constraints,
            self._exchange_factory(target, target_lease),
            self._exchange_factory(requester, requester_lease),
        )


@final
class DetachedStatusRuntime:
    """Recover once without submitting commands, opening routes, or authenticating."""

    def __init__(
        self,
        *,
        resolver: StatusContextResolver | None = None,
        native_verify: StatusVerifier | None = None,
    ) -> None:
        self._resolver = ProductionStatusResolver() if resolver is None else resolver
        self._native_verify: StatusVerifier = (
            NativeStatusRecordVerifier() if native_verify is None else native_verify
        )

    def request(self, request: ParsedRequest) -> PrivilegeCLIResponse:
        request_id = "unavailable"
        try:
            if request.operation != "status" or request.request_id is None:
                raise ValueError("status request is malformed")
            identifier = bytes.fromhex(request.request_id)
            if len(identifier) != 16 or not any(identifier):
                raise ValueError("status request identifier is invalid")
            request_id = identifier.hex()
            context = self._resolver.resolve(request)
            verifier = StatusRecoveryVerifier(
                enrollment=context.enrollment, native_verify=self._native_verify
            )
            client = StatusRecoveryClient(
                verifier=verifier,
                exchange=PinnedStatusExchange(relay=context.target_relay),
                signer=RequesterStatusProofRpc(relay=context.requester_relay),
            )
            result = client.recover(
                StatusRecoveryRequest(
                    identifier,
                    StatusRecoveryRoute(
                        context.enrollment.route_id, context.enrollment.target_broker
                    ),
                )
            )
        except OSError, TypeError, ValueError:
            result = RecoveredStatus(RecoveryStatusKind.UNKNOWN, None, False)
        if not result.authenticated or result.kind is RecoveryStatusKind.UNKNOWN:
            return PrivilegeCLIResponse(
                74,
                f"request {request_id}: unknown",
                "do not resubmit an uncertain command",
            )
        if result.kind is RecoveryStatusKind.EXITED and result.code is not None:
            return PrivilegeCLIResponse(
                result.code, f"request {request_id}: exited {result.code}"
            )
        if (
            result.kind is RecoveryStatusKind.SIGNALED
            and result.code is not None
            and 0 < result.code <= 64
        ):
            return PrivilegeCLIResponse(
                128 + result.code, f"request {request_id}: signaled {result.code}"
            )
        if result.kind is RecoveryStatusKind.NOT_STARTED:
            return PrivilegeCLIResponse(69, f"request {request_id}: not started")
        return PrivilegeCLIResponse(
            74,
            f"request {request_id}: committed",
            "the final command outcome remains unknown; do not resubmit",
        )
