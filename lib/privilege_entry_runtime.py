"""Compose one approved command through a borrowed checked remote scope.

This adapter never opens, renews, replaces, or closes a parent route. The
released driver factory owns request-scoped resources and authenticated output.
"""

from __future__ import annotations

import math
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final, override

from privilege_entry_contracts import (
    AuthenticatedStdioCapability,
    ByteSink,
    CheckedCommandScope,
    CommandScopeClassifier,
    ExecutionOutputBinding,
    ExpectedExecutionBinding,
    OutputCompletion,
    ReleasedEntryDriver,
    ReleasedEntryDriverFactory,
    ReleasedOutputObserver,
    VerifiedRootOutputContext,
)
from privilege_run_session import RunSessionUnknownOutcome
from privilege_target_exchange import TargetExchangeOperation, TargetOutcomeKind
from privilege_transport import PrivateRoutePlan

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_enrollment import SelectedRoute
    from privilege_protocol import Invocation
    from privilege_run_session import SeatApprovalSession
    from privilege_ssh import PrivilegeSshLease
    from privilege_target_exchange import SignedTargetExecutionResult


_REQUEST_ID_BYTES = 16
_MINIMUM_LIFETIME_SECONDS = 120
_MINIMUM_LIFETIME_NS = _MINIMUM_LIFETIME_SECONDS * 1_000_000_000
_MAX_PARENT_LIFETIME_NS = 86_400 * 1_000_000_000
_MAX_EXIT_STATUS = 255
_MAX_SIGNAL = 64


class EntryRefused(ValueError):
    """The checked parent scope cannot safely prepare a command."""

    request_id: None

    @override
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.request_id = None


class PrivilegeEntryUnknownOutcome(RunSessionUnknownOutcome):
    """A reported command lacks a verified terminal result and must not be retried."""

    request_id: bytes | None

    @override
    def __init__(self, message: str, *, request_id: bytes | None) -> None:
        super().__init__(message)
        self.request_id = request_id


@dataclass(frozen=True, slots=True)
class PrivilegeEntryResult:
    """A verified terminal result with independent command and client statuses."""

    request_id: bytes
    result: SignedTargetExecutionResult
    command_exit_status: int | None
    client_exit_status: int
    output_complete: bool
    diagnostic: str | None


class _MasterProvider(Protocol):
    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        """Verify an existing private transport without creating one."""
        ...


class _InvocationInspector(Protocol):
    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        """Inspect a command through the supplied checked scope."""
        ...


class _InvocationInspectorFactory(Protocol):
    def __call__(self, scope: CheckedCommandScope) -> _InvocationInspector:
        """Create an inspector bound to one already checked scope."""
        ...


class _SeatFactory(Protocol):
    def __call__(self, selected_route: SelectedRoute) -> SeatApprovalSession:
        """Create one request-owned approval session for the selected route."""
        ...


def _request_id() -> bytes:
    request_id = secrets.token_bytes(_REQUEST_ID_BYTES)
    while not any(request_id):
        request_id = secrets.token_bytes(_REQUEST_ID_BYTES)
    return request_id


@final
class PrivilegeEntryRuntime:
    """Run one command without taking ownership of its parent route or transport."""

    def __init__(
        self,
        *,
        classifier: CommandScopeClassifier,
        master_provider: _MasterProvider,
        invocation_inspector_factory: _InvocationInspectorFactory,
        seat_factory: _SeatFactory,
        driver_factory: ReleasedEntryDriverFactory,
        capability: AuthenticatedStdioCapability | None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        request_id_factory: Callable[[], bytes] = _request_id,
    ) -> None:
        self._classifier = classifier
        self._master_provider = master_provider
        self._invocation_inspector_factory = invocation_inspector_factory
        self._seat_factory = seat_factory
        self._driver_factory = driver_factory
        self._capability = capability
        self._monotonic_clock = monotonic_clock
        self._request_id_factory = request_id_factory

    def run(
        self,
        *,
        selected_route: SelectedRoute,
        argv: tuple[bytes, ...],
        stdout: ByteSink,
        stderr: ByteSink,
        report_request_id: Callable[[bytes], None],
    ) -> PrivilegeEntryResult:
        """Run one command without retrying or changing a borrowed parent lease."""
        scope = self._require_checked_scope(selected_route)
        capability = self._require_capability(scope)
        self._verify_parent_transport(scope)
        invocation = self._inspect(scope, argv)
        request_id = self._new_request_id()
        report_request_id(request_id)
        driver, observer = self._build_driver(
            scope=scope,
            capability=capability,
            stdout=stdout,
            stderr=stderr,
            request_id=request_id,
        )
        try:
            result = self._run_driver(
                driver, request_id=request_id, invocation=invocation
            )
            expected_binding = self._expected_binding(
                observer, scope=scope, request_id=request_id
            )
            command_exit_status = self._require_terminal_result(
                result,
                scope=scope,
                request_id=request_id,
                expected_binding=expected_binding,
            )
            completion = self._output_completion(
                observer, request_id=request_id, result=result
            )
        except BaseException:
            self._close_after_failure(observer)
            raise
        try:
            observer.close()
        except BaseException:
            # A verified terminal result remains known after a cleanup interruption.
            completion = OutputCompletion(
                output_complete=False,
                diagnostic="authenticated output cleanup failed",
            )
        client_exit_status = self._client_exit_status(command_exit_status, completion)
        return PrivilegeEntryResult(
            request_id=request_id,
            result=result,
            command_exit_status=command_exit_status,
            client_exit_status=client_exit_status,
            output_complete=completion.output_complete,
            diagnostic=completion.diagnostic,
        )

    @staticmethod
    def _close_after_failure(observer: ReleasedOutputObserver) -> None:
        try:
            observer.close()
        except BaseException:
            # Preserve the already active unknown outcome or process-control exception.
            return

    def _require_checked_scope(
        self, selected_route: SelectedRoute
    ) -> CheckedCommandScope:
        try:
            scope = self._classifier.require_remote_command_scope(
                selected_route=selected_route
            )
            expected_plan = PrivateRoutePlan.from_selected_route(selected_route)
            self._validate_scope(
                scope,
                selected_route=selected_route,
                expected_plan=expected_plan,
                now=self._finite_monotonic(self._monotonic_clock()),
            )
        except Exception as error:
            raise EntryRefused(
                "the remote command scope is unavailable or malformed"
            ) from error
        return scope

    def _require_capability(
        self, scope: CheckedCommandScope
    ) -> AuthenticatedStdioCapability:
        capability = self._capability
        if capability is None:
            raise EntryRefused("authenticated command output is unavailable")
        try:
            capability.preflight(plan=scope.plan)
        except Exception as error:
            raise EntryRefused("authenticated command output is unavailable") from error
        return capability

    def _verify_parent_transport(self, scope: CheckedCommandScope) -> None:
        try:
            self._master_provider.verify(
                plan=scope.plan,
                lease=scope.ssh_lease,
                minimum_lifetime_seconds=_MINIMUM_LIFETIME_SECONDS,
            )
        except Exception as error:
            raise EntryRefused(
                "the checked private transport is unavailable"
            ) from error

    def _inspect(
        self, scope: CheckedCommandScope, argv: tuple[bytes, ...]
    ) -> Invocation:
        try:
            return self._invocation_inspector_factory(scope).inspect(argv)
        except Exception as error:
            raise EntryRefused(
                "the command cannot be inspected through the checked scope"
            ) from error

    def _new_request_id(self) -> bytes:
        try:
            request_id = self._request_id_factory()
        except Exception as error:
            raise EntryRefused(
                "the command request identifier is unavailable"
            ) from error
        if len(request_id) != _REQUEST_ID_BYTES or not any(request_id):
            raise EntryRefused("the command request identifier is invalid")
        return request_id

    def _build_driver(
        self,
        *,
        scope: CheckedCommandScope,
        capability: AuthenticatedStdioCapability,
        stdout: ByteSink,
        stderr: ByteSink,
        request_id: bytes,
    ) -> tuple[ReleasedEntryDriver, ReleasedOutputObserver]:
        try:
            return self._driver_factory(
                scope=scope,
                capability=capability,
                stdout=stdout,
                stderr=stderr,
                seat=self._seat_factory(scope.selected_route),
            )
        except Exception as error:
            raise PrivilegeEntryUnknownOutcome(
                "command setup ended without a final signed result",
                request_id=request_id,
            ) from error

    @staticmethod
    def _run_driver(
        driver: ReleasedEntryDriver,
        *,
        request_id: bytes,
        invocation: Invocation,
    ) -> SignedTargetExecutionResult:
        try:
            return driver.run(request_id=request_id, invocation=invocation)
        except Exception as error:
            raise PrivilegeEntryUnknownOutcome(
                "command execution ended without a final signed result",
                request_id=request_id,
            ) from error

    @staticmethod
    def _expected_binding(
        observer: ReleasedOutputObserver,
        *,
        scope: CheckedCommandScope,
        request_id: bytes,
    ) -> ExpectedExecutionBinding:
        try:
            expected = observer.expected_binding(request_id=request_id)
            if (
                expected.request_id != request_id
                or expected.route_id != scope.route_id
                or len(expected.target_preflight_nonce) != 32
                or not any(expected.target_preflight_nonce)
                or len(expected.challenge_digest) != 32
                or not any(expected.challenge_digest)
            ):
                raise ValueError("pre-approval execution binding is malformed")
        except Exception as error:
            raise PrivilegeEntryUnknownOutcome(
                "the driver did not retain a verified pre-approval binding",
                request_id=request_id,
            ) from error
        return expected

    @staticmethod
    def _output_completion(
        observer: ReleasedOutputObserver,
        *,
        request_id: bytes,
        result: SignedTargetExecutionResult,
    ) -> OutputCompletion:
        try:
            completion = observer.completion(request_id=request_id, result=result)
        except BaseException:
            # Output teardown cannot revoke a result verified before this boundary.
            return OutputCompletion(
                output_complete=False,
                diagnostic="authenticated output completion failed",
            )
        return completion

    @staticmethod
    def _client_exit_status(
        command_exit_status: int | None, completion: OutputCompletion
    ) -> int:
        if command_exit_status is None:
            return 69
        if not completion.output_complete:
            return 74
        return command_exit_status

    @staticmethod
    def _require_terminal_result(
        result: SignedTargetExecutionResult,
        *,
        scope: CheckedCommandScope,
        request_id: bytes,
        expected_binding: ExpectedExecutionBinding,
    ) -> int | None:
        try:
            outcome = result.state.outcome
            binding_valid = (
                result.state.operation
                in {
                    TargetExchangeOperation.APPROVE,
                    TargetExchangeOperation.ACTIVE_RESULT,
                }
                and outcome.request_id == expected_binding.request_id
                and outcome.route_id == expected_binding.route_id == scope.route_id
                and outcome.target_preflight_nonce
                == expected_binding.target_preflight_nonce
                and outcome.challenge_digest == expected_binding.challenge_digest
            )
        except (AttributeError, TypeError) as error:
            raise PrivilegeEntryUnknownOutcome(
                "the signed target result did not bind the command request",
                request_id=request_id,
            ) from error
        if not binding_valid:
            raise PrivilegeEntryUnknownOutcome(
                "the signed target result did not bind the command request",
                request_id=request_id,
            )
        code = outcome.code
        if (
            outcome.kind is TargetOutcomeKind.EXITED
            and _valid_code(code, minimum=0, maximum=_MAX_EXIT_STATUS)
            and code is not None
        ):
            return code
        if (
            outcome.kind is TargetOutcomeKind.SIGNALED
            and _valid_code(code, minimum=1, maximum=_MAX_SIGNAL)
            and code is not None
        ):
            return 128 + code
        if outcome.kind is TargetOutcomeKind.NOT_STARTED and code is None:
            return None
        raise PrivilegeEntryUnknownOutcome(
            "the signed target result did not confirm a terminal command outcome",
            request_id=request_id,
        )

    @staticmethod
    def _finite_monotonic(value: object) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError("monotonic clock is not finite")
        return float(value)

    @staticmethod
    def _validate_scope(
        scope: CheckedCommandScope,
        *,
        selected_route: SelectedRoute,
        expected_plan: PrivateRoutePlan,
        now: float,
    ) -> None:
        if (
            scope.selected_route != selected_route
            or scope.plan != expected_plan
            or scope.route_id != selected_route.route_id
            or len(scope.scope_id) != _REQUEST_ID_BYTES
            or not any(scope.scope_id)
            or scope.local_parent_lease.route_id != selected_route.route_id
            or scope.remote_parent_lease.route_id != selected_route.route_id
            or scope.local_parent_lease.selected_key
            != selected_route.key.fingerprint.encode("ascii")
            or scope.remote_parent_lease.selected_key
            != selected_route.key.fingerprint.encode("ascii")
            or scope.ssh_lease.host != expected_plan.host
        ):
            raise ValueError("checked scope bindings do not match the selected route")
        checked_at = PrivilegeEntryRuntime._finite_monotonic(scope.checked_at_monotonic)
        if checked_at > now:
            raise ValueError("checked scope is dated in the future")
        elapsed_ns = math.ceil((now - checked_at) * 1_000_000_000)
        for lease in (scope.local_parent_lease, scope.remote_parent_lease):
            remaining = _parent_budget(lease)
            adjusted = remaining - elapsed_ns
            if adjusted < 0 or adjusted < _MINIMUM_LIFETIME_NS:
                raise ValueError("parent route lacks the minimum command lifetime")


def _valid_code(value: object, *, minimum: int, maximum: int) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and minimum <= value <= maximum
    )


def _parent_budget(lease: object) -> int:
    value: object = object.__getattribute__(lease, "remaining_lifetime_ns")
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= _MAX_PARENT_LIFETIME_NS
    ):
        raise ValueError("parent route lifetime is malformed")
    return value


__all__ = (
    "AuthenticatedStdioCapability",
    "ByteSink",
    "CheckedCommandScope",
    "CommandScopeClassifier",
    "EntryRefused",
    "ExecutionOutputBinding",
    "ExpectedExecutionBinding",
    "OutputCompletion",
    "PrivilegeEntryResult",
    "PrivilegeEntryRuntime",
    "PrivilegeEntryUnknownOutcome",
    "ReleasedEntryDriver",
    "ReleasedEntryDriverFactory",
    "ReleasedOutputObserver",
    "VerifiedRootOutputContext",
)
