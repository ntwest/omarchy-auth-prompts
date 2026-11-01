#!/usr/bin/python3 -I
"""Pure checks that observed native records support a direct-queued result.

This module has no authority to observe native state or validate a signed
target result.  Its caller must obtain descriptor-bound observations and bind
the independently verified target result separately.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from enum import Enum
    from typing import NoReturn

_IDENTIFIER_BYTES = 16
_BOOT_SHA256_BYTES = 32
_LEAF_UID = 1000


class NativeEvidenceError(ValueError):
    """Observed records cannot safely support the claimed native result."""


class _NativeOwner(Protocol):
    @property
    def route_id(self) -> bytes: ...

    @property
    def scope_id(self) -> bytes: ...

    @property
    def scope_cgroup(self) -> int: ...

    @property
    def requester_key(self) -> bytes: ...

    @property
    def caller_uid(self) -> int: ...

    @property
    def original_caller_uid(self) -> int: ...

    @property
    def original_caller_pid(self) -> int: ...

    @property
    def original_caller_start_identity(self) -> int: ...


class _NativeCommittedChild(Protocol):
    @property
    def pid(self) -> int: ...

    @property
    def start_identity(self) -> int: ...


class _ObservedOutcome(Protocol):
    @property
    def raw_bytes(self) -> bytes: ...

    @property
    def raw_sha256(self) -> str: ...

    @property
    def captured_monotonic_ns(self) -> int: ...

    @property
    def request_id(self) -> bytes: ...

    @property
    def state(self) -> Enum: ...

    @property
    def code(self) -> int: ...

    @property
    def boot_id(self) -> bytes: ...

    @property
    def owner(self) -> _NativeOwner | None: ...

    @property
    def committed_child(self) -> _NativeCommittedChild | None: ...


class _ObservedAuthentication(Protocol):
    @property
    def raw_bytes(self) -> bytes: ...

    @property
    def raw_sha256(self) -> str: ...

    @property
    def captured_monotonic_ns(self) -> int: ...

    @property
    def request_id(self) -> bytes: ...

    @property
    def route_id(self) -> bytes: ...

    @property
    def scope_id(self) -> bytes: ...

    @property
    def caller_uid(self) -> int: ...

    @property
    def caller_pid(self) -> int: ...

    @property
    def caller_start_identity(self) -> int: ...

    @property
    def caller_cgroup(self) -> int: ...

    @property
    def broker_pid(self) -> int: ...

    @property
    def broker_start_identity(self) -> int: ...

    @property
    def boot_id(self) -> bytes: ...

    @property
    def profile_epoch(self) -> int: ...

    @property
    def policy_generation(self) -> int: ...

    @property
    def state(self) -> Enum: ...


@dataclass(frozen=True, slots=True)
class ExpectedNativeEvidence:
    """Independent facts that every native observation must reproduce."""

    request_id: bytes
    route_id: bytes
    scope_id: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    caller_cgroup: int
    broker_pid: int
    broker_start_identity: int
    requester_broker_pinned_key: bytes
    current_boot_uuid: bytes
    current_boot_sha256: bytes
    profile_epoch: int
    policy_generation: int
    expected_exit_code: int

    def __post_init__(self) -> None:
        _validate_expected_evidence(self)


def _refuse(message: str) -> NoReturn:
    raise NativeEvidenceError(message)


def _require_identifier(
    value: bytes, *, field: str, size: int = _IDENTIFIER_BYTES
) -> None:
    if len(value) != size or not any(value):
        _refuse(f"{field} must be a nonzero {size}-byte identifier")


def _require_positive(value: int, *, field: str) -> None:
    if value <= 0:
        _refuse(f"{field} must be positive")


def _validate_expected_evidence(expected: ExpectedNativeEvidence) -> None:
    _require_identifier(expected.request_id, field="request ID")
    _require_identifier(expected.route_id, field="route ID")
    _require_identifier(expected.scope_id, field="scope ID")
    _require_identifier(expected.current_boot_uuid, field="current boot UUID")
    _require_identifier(
        expected.current_boot_sha256,
        field="current boot SHA-256",
        size=_BOOT_SHA256_BYTES,
    )
    if expected.caller_uid != _LEAF_UID:
        _refuse(f"caller UID must be {_LEAF_UID}")
    for field, value in (
        ("caller PID", expected.caller_pid),
        ("caller start identity", expected.caller_start_identity),
        ("caller cgroup", expected.caller_cgroup),
        ("broker PID", expected.broker_pid),
        ("broker start identity", expected.broker_start_identity),
        ("profile epoch", expected.profile_epoch),
        ("policy generation", expected.policy_generation),
    ):
        _require_positive(value, field=field)
    if not expected.requester_broker_pinned_key:
        _refuse("requester broker pinned key must be nonempty")
    if expected.expected_exit_code not in (0, 2):
        _refuse("expected exit code must be 0 or 2")


def _verify_raw_integrity(raw_bytes: bytes, raw_sha256: str, *, label: str) -> None:
    if sha256(raw_bytes).hexdigest() != raw_sha256:
        _refuse(f"{label} raw SHA-256 does not match its consumed bytes")


def _is_exact_state(state: Enum, *, name: str, value: int | str) -> bool:
    return state.name == name and state.value == value


def _verify_authentication(
    authentication: _ObservedAuthentication,
    expected: ExpectedNativeEvidence,
    *,
    state_name: str,
    label: str,
) -> None:
    _verify_raw_integrity(
        authentication.raw_bytes, authentication.raw_sha256, label=label
    )
    if not _is_exact_state(
        authentication.state, name=state_name, value=state_name.lower()
    ):
        _refuse(f"{label} state is not {state_name.lower()}")
    for field, observed, required in (
        ("request ID", authentication.request_id, expected.request_id),
        ("route ID", authentication.route_id, expected.route_id),
        ("scope ID", authentication.scope_id, expected.scope_id),
        ("caller UID", authentication.caller_uid, expected.caller_uid),
        ("caller PID", authentication.caller_pid, expected.caller_pid),
        (
            "caller start identity",
            authentication.caller_start_identity,
            expected.caller_start_identity,
        ),
        ("caller cgroup", authentication.caller_cgroup, expected.caller_cgroup),
        ("broker PID", authentication.broker_pid, expected.broker_pid),
        (
            "broker start identity",
            authentication.broker_start_identity,
            expected.broker_start_identity,
        ),
        ("boot SHA-256", authentication.boot_id, expected.current_boot_sha256),
        ("profile epoch", authentication.profile_epoch, expected.profile_epoch),
        (
            "policy generation",
            authentication.policy_generation,
            expected.policy_generation,
        ),
    ):
        if observed != required:
            _refuse(f"{label} {field} does not match expected evidence")
    _require_positive(
        authentication.captured_monotonic_ns, field=f"{label} capture time"
    )


def _verify_outcome_binding(
    outcome: _ObservedOutcome,
    expected: ExpectedNativeEvidence,
    *,
    label: str,
) -> None:
    _verify_raw_integrity(outcome.raw_bytes, outcome.raw_sha256, label=label)
    if outcome.request_id != expected.request_id:
        _refuse(f"{label} request ID does not match expected evidence")
    if outcome.boot_id != expected.current_boot_uuid:
        _refuse(f"{label} boot UUID does not match expected evidence")
    _require_positive(outcome.captured_monotonic_ns, field=f"{label} capture time")
    owner = outcome.owner
    if owner is None:
        _refuse(f"{label} has no request owner")
    for field, observed, required in (
        ("route ID", owner.route_id, expected.route_id),
        ("scope ID", owner.scope_id, expected.scope_id),
        ("scope cgroup", owner.scope_cgroup, expected.caller_cgroup),
        (
            "requester broker pinned key",
            owner.requester_key,
            expected.requester_broker_pinned_key,
        ),
        ("caller UID", owner.caller_uid, expected.caller_uid),
        ("original caller UID", owner.original_caller_uid, expected.caller_uid),
        ("original caller PID", owner.original_caller_pid, expected.caller_pid),
        (
            "original caller start identity",
            owner.original_caller_start_identity,
            expected.caller_start_identity,
        ),
    ):
        if observed != required:
            _refuse(f"{label} owner {field} does not match expected evidence")


def _verify_outcome(
    outcome: _ObservedOutcome, expected: ExpectedNativeEvidence
) -> None:
    _verify_outcome_binding(outcome, expected, label="outcome")
    if not _is_exact_state(outcome.state, name="EXITED", value=4):
        _refuse("outcome is not terminal exited evidence")
    if outcome.code != expected.expected_exit_code:
        _refuse("outcome exit code does not match expected evidence")


def _verify_precommit_outcome(
    outcome: _ObservedOutcome,
    expected: ExpectedNativeEvidence,
    *,
    state_name: str,
    state_value: int,
    label: str,
) -> None:
    _verify_outcome_binding(outcome, expected, label=label)
    if not _is_exact_state(outcome.state, name=state_name, value=state_value):
        _refuse(f"{label} state is not {state_name.lower()}")
    if outcome.code != 0:
        _refuse(f"{label} code is not zero")
    if outcome.committed_child is not None:
        _refuse(f"{label} unexpectedly has a committed child")


def _verify_postcommit_outcome(
    outcome: _ObservedOutcome,
    expected: ExpectedNativeEvidence,
    *,
    state_name: str,
    state_value: int,
    label: str,
    has_committed_child: bool,
) -> None:
    _verify_outcome_binding(outcome, expected, label=label)
    if not _is_exact_state(outcome.state, name=state_name, value=state_value):
        _refuse(f"{label} state is not {state_name.lower()}")
    if outcome.code != 0:
        _refuse(f"{label} code is not zero")
    child = outcome.committed_child
    if not has_committed_child:
        if child is not None:
            _refuse(f"{label} unexpectedly has a committed child")
        return
    if child is None:
        _refuse(f"{label} has no committed child")
    _require_positive(child.pid, field=f"{label} committed child PID")
    _require_positive(
        child.start_identity, field=f"{label} committed child start identity"
    )


def verify_native_evidence(
    outcome: _ObservedOutcome,
    prepared_authentication: _ObservedAuthentication,
    authenticating_authentication: _ObservedAuthentication,
    settled_authentication: _ObservedAuthentication,
    expected: ExpectedNativeEvidence,
) -> None:
    """Refuse unless the observations exactly bind one finished direct-queued request."""
    _validate_expected_evidence(expected)
    _verify_outcome(outcome, expected)
    _verify_authentication(
        prepared_authentication,
        expected,
        state_name="PREPARED",
        label="prepared authentication",
    )
    _verify_authentication(
        authenticating_authentication,
        expected,
        state_name="AUTHENTICATING",
        label="authenticating authentication",
    )
    _verify_authentication(
        settled_authentication,
        expected,
        state_name="SETTLED",
        label="settled authentication",
    )
    if (
        prepared_authentication.captured_monotonic_ns
        > authenticating_authentication.captured_monotonic_ns
        or authenticating_authentication.captured_monotonic_ns
        > settled_authentication.captured_monotonic_ns
    ):
        _refuse("authentication observations are not chronologically ordered")
    if outcome.captured_monotonic_ns < prepared_authentication.captured_monotonic_ns:
        _refuse("terminal outcome was observed before prepared authentication")


def verify_precommit_loss_evidence(
    prepared_outcome: _ObservedOutcome,
    cancelled_outcome: _ObservedOutcome,
    prepared_authentication: _ObservedAuthentication,
    authenticating_authentication: _ObservedAuthentication,
    settled_authentication: _ObservedAuthentication,
    expected: ExpectedNativeEvidence,
) -> None:
    """Refuse unless root observations prove a pre-commit native cancellation."""
    _validate_expected_evidence(expected)
    if expected.expected_exit_code != 0:
        _refuse("pre-commit loss expected code must be zero")
    _verify_precommit_outcome(
        prepared_outcome,
        expected,
        state_name="PREPARED",
        state_value=1,
        label="prepared outcome",
    )
    _verify_precommit_outcome(
        cancelled_outcome,
        expected,
        state_name="CANCELLED",
        state_value=2,
        label="cancelled outcome",
    )
    _verify_authentication(
        prepared_authentication,
        expected,
        state_name="PREPARED",
        label="prepared authentication",
    )
    _verify_authentication(
        authenticating_authentication,
        expected,
        state_name="AUTHENTICATING",
        label="authenticating authentication",
    )
    _verify_authentication(
        settled_authentication,
        expected,
        state_name="SETTLED",
        label="settled authentication",
    )
    if (
        prepared_outcome.captured_monotonic_ns
        > prepared_authentication.captured_monotonic_ns
    ):
        _refuse("prepared outcome was observed after prepared authentication")
    if (
        prepared_authentication.captured_monotonic_ns
        > authenticating_authentication.captured_monotonic_ns
        or authenticating_authentication.captured_monotonic_ns
        > settled_authentication.captured_monotonic_ns
    ):
        _refuse("authentication observations are not chronologically ordered")
    if (
        cancelled_outcome.captured_monotonic_ns
        < authenticating_authentication.captured_monotonic_ns
    ):
        _refuse("cancelled outcome was observed before authenticating authentication")


def verify_postcommit_loss_evidence(
    prepared_outcome: _ObservedOutcome,
    committed_outcome: _ObservedOutcome,
    terminal_outcome: _ObservedOutcome,
    prepared_authentication: _ObservedAuthentication,
    authenticating_authentication: _ObservedAuthentication,
    settled_authentication: _ObservedAuthentication,
    expected: ExpectedNativeEvidence,
    *,
    fault_monotonic_ns: int,
) -> None:
    """Refuse unless post-commit frontend loss preserves one live root job."""
    _validate_expected_evidence(expected)
    if expected.expected_exit_code != 0:
        _refuse("post-commit loss expected code must be zero")
    _require_positive(fault_monotonic_ns, field="frontend fault time")
    _verify_postcommit_outcome(
        prepared_outcome,
        expected,
        state_name="PREPARED",
        state_value=1,
        label="prepared outcome",
        has_committed_child=False,
    )
    _verify_postcommit_outcome(
        committed_outcome,
        expected,
        state_name="COMMITTED",
        state_value=3,
        label="committed outcome",
        has_committed_child=True,
    )
    _verify_postcommit_outcome(
        terminal_outcome,
        expected,
        state_name="EXITED",
        state_value=4,
        label="terminal outcome",
        has_committed_child=False,
    )
    _verify_authentication(
        prepared_authentication,
        expected,
        state_name="PREPARED",
        label="prepared authentication",
    )
    _verify_authentication(
        authenticating_authentication,
        expected,
        state_name="AUTHENTICATING",
        label="authenticating authentication",
    )
    _verify_authentication(
        settled_authentication,
        expected,
        state_name="SETTLED",
        label="settled authentication",
    )
    if (
        prepared_outcome.captured_monotonic_ns
        > prepared_authentication.captured_monotonic_ns
        or prepared_authentication.captured_monotonic_ns
        > authenticating_authentication.captured_monotonic_ns
        or authenticating_authentication.captured_monotonic_ns
        > committed_outcome.captured_monotonic_ns
        or committed_outcome.captured_monotonic_ns >= fault_monotonic_ns
        or fault_monotonic_ns >= terminal_outcome.captured_monotonic_ns
        or terminal_outcome.captured_monotonic_ns
        > settled_authentication.captured_monotonic_ns
    ):
        _refuse("post-commit loss observations are not chronologically ordered")
