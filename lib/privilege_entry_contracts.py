"""Shared correlation types for scoped execution; native checks retain authority.

This module performs no I/O and opens no transport.  Implementations of these
protocols must validate the kernel-bound native context before delivering output.
A Python object or field value cannot confer root authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from privilege_enrollment import SelectedRoute
    from privilege_protocol import Invocation
    from privilege_route_client import RouteLease
    from privilege_run_session import SeatApprovalSession
    from privilege_ssh import PrivilegeSshLease
    from privilege_target_exchange import (
        SignedTargetChallenge,
        SignedTargetExecutionResult,
    )
    from privilege_transport import PrivateRoutePlan


class ByteSink(Protocol):
    """A caller-owned binary output sink; short writes remain observable."""

    def write(self, data: bytes) -> int: ...


@dataclass(frozen=True, slots=True)
class CheckedCommandScope:
    """A fresh broker classification and borrowed leases, never an authority token."""

    selected_route: SelectedRoute
    plan: PrivateRoutePlan
    route_id: bytes
    scope_id: bytes
    local_parent_lease: RouteLease
    remote_parent_lease: RouteLease
    ssh_lease: PrivilegeSshLease
    checked_at_monotonic: float


class CommandScopeClassifier(Protocol):
    def require_remote_command_scope(
        self, *, selected_route: SelectedRoute
    ) -> CheckedCommandScope: ...


class VerifiedRootOutputContext(Protocol):
    """An opaque receipt whose authority must be checked again by native code."""


@dataclass(frozen=True, slots=True)
class ExecutionOutputBinding:
    """Correlation facts for the separately authenticated native output context."""

    request_id: bytes
    route_id: bytes
    invocation_digest: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes
    verified_root_context: VerifiedRootOutputContext


@dataclass(frozen=True, slots=True)
class ExpectedExecutionBinding:
    """Expected control-session facts captured before approval, not result-derived."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class OutputCompletion:
    output_complete: bool
    diagnostic: str | None


class ExecutionOutputPump(Protocol):
    def finished(self, *, result: SignedTargetExecutionResult) -> OutputCompletion: ...

    def close(self) -> None:
        """Close output resources only; never cancel execution or its parent."""
        ...


class AuthenticatedStdioCapability(Protocol):
    """A released output implementation; version-one command stdin stays closed."""

    def preflight(self, *, plan: PrivateRoutePlan) -> None: ...

    def bind_prepared(
        self,
        *,
        scope: CheckedCommandScope,
        challenge: SignedTargetChallenge,
        invocation_digest: bytes,
    ) -> ExecutionOutputBinding: ...

    def start(
        self,
        *,
        binding: ExecutionOutputBinding,
        stdout: ByteSink,
        stderr: ByteSink,
        deadline_monotonic: float,
    ) -> ExecutionOutputPump: ...


class ReleasedEntryDriver(Protocol):
    def run(
        self, *, request_id: bytes, invocation: Invocation
    ) -> SignedTargetExecutionResult: ...


class ReleasedOutputObserver(Protocol):
    def close(self) -> None:
        """Idempotently close request-owned output, preserving execution outcomes."""
        ...

    def expected_binding(self, *, request_id: bytes) -> ExpectedExecutionBinding: ...

    def completion(
        self, *, request_id: bytes, result: SignedTargetExecutionResult
    ) -> OutputCompletion: ...


class ReleasedEntryDriverFactory(Protocol):
    """Create and close request-owned resources without closing borrowed parents."""

    def __call__(
        self,
        *,
        scope: CheckedCommandScope,
        capability: AuthenticatedStdioCapability,
        stdout: ByteSink,
        stderr: ByteSink,
        seat: SeatApprovalSession,
    ) -> tuple[ReleasedEntryDriver, ReleasedOutputObserver]: ...
