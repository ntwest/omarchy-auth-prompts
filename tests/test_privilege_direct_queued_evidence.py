"""Tests for pure validation of independently observed native evidence.

The records below model observation values only.  Their raw bytes deliberately
carry no native authority; the production observer is responsible for binding
real bytes to root-owned descriptors before this validator receives them.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, replace
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, runtime_checkable

import pytest

if TYPE_CHECKING:
    from types import ModuleType


_REPOSITORY = Path(__file__).resolve().parents[1]
_VALIDATOR_PATH = _REPOSITORY / "privilege/lab/direct-queued-evidence.py"
_REQUEST_ID = bytes(range(1, 17))
_ROUTE_ID = bytes(range(17, 33))
_SCOPE_ID = bytes(range(33, 49))
_BOOT_UUID = bytes(range(49, 65))
_BOOT_SHA256 = bytes(range(65, 97))
_REQUESTER_BROKER_PIN = b"requester-broker-pinned-key"


class _OutcomeState(Enum):
    PREPARED = 1
    CANCELLED = 2
    COMMITTED = 3
    EXITED = 4
    SIGNALED = 5
    UNKNOWN = 7


class _AuthenticationState(Enum):
    PREPARED = "prepared"
    AUTHENTICATING = "authenticating"
    SETTLED = "settled"


@dataclass(frozen=True)
class _Owner:
    route_id: bytes
    scope_id: bytes
    scope_cgroup: int
    requester_key: bytes
    caller_uid: int
    original_caller_uid: int
    original_caller_pid: int
    original_caller_start_identity: int


@dataclass(frozen=True)
class _CommittedChild:
    pid: int
    start_identity: int


@dataclass(frozen=True)
class _Outcome:
    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    state: _OutcomeState
    code: int
    boot_id: bytes
    recorded_monotonic_ns: int
    expiry_monotonic_ns: int
    recorded_wall_ns: int
    expiry_wall_ns: int
    owner: _Owner | None
    committed_child: _CommittedChild | None = None


@dataclass(frozen=True)
class _Authentication:
    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    route_id: bytes
    scope_id: bytes
    caller_uid: int
    caller_pid: int
    caller_start_identity: int
    caller_cgroup: int
    broker_pid: int
    broker_start_identity: int
    boot_id: bytes
    profile_epoch: int
    policy_generation: int
    state: _AuthenticationState


class _ExpectedNativeEvidence(Protocol):
    """The public expected-evidence constructor exposed by the validator."""

    def __init__(
        self,
        *,
        request_id: bytes,
        route_id: bytes,
        scope_id: bytes,
        caller_uid: int,
        caller_pid: int,
        caller_start_identity: int,
        caller_cgroup: int,
        broker_pid: int,
        broker_start_identity: int,
        requester_broker_pinned_key: bytes,
        current_boot_uuid: bytes,
        current_boot_sha256: bytes,
        profile_epoch: int,
        policy_generation: int,
        expected_exit_code: int,
    ) -> None: ...


@runtime_checkable
class _Validator(Protocol):
    ExpectedNativeEvidence: type[_ExpectedNativeEvidence]

    class NativeEvidenceError(ValueError): ...

    def verify_native_evidence(
        self,
        outcome: _Outcome,
        prepared_authentication: _Authentication,
        authenticating_authentication: _Authentication,
        settled_authentication: _Authentication,
        expected: _ExpectedNativeEvidence,
    ) -> None: ...

    def verify_precommit_loss_evidence(
        self,
        prepared_outcome: _Outcome,
        cancelled_outcome: _Outcome,
        prepared_authentication: _Authentication,
        authenticating_authentication: _Authentication,
        settled_authentication: _Authentication,
        expected: _ExpectedNativeEvidence,
    ) -> None: ...

    def verify_postcommit_loss_evidence(
        self,
        prepared_outcome: _Outcome,
        committed_outcome: _Outcome,
        terminal_outcome: _Outcome,
        prepared_authentication: _Authentication,
        authenticating_authentication: _Authentication,
        settled_authentication: _Authentication,
        expected: _ExpectedNativeEvidence,
        *,
        fault_monotonic_ns: int,
    ) -> None: ...


def _is_validator(module: ModuleType) -> TypeGuard[_Validator]:
    return all(
        hasattr(module, name)
        for name in (
            "ExpectedNativeEvidence",
            "NativeEvidenceError",
            "verify_native_evidence",
            "verify_precommit_loss_evidence",
            "verify_postcommit_loss_evidence",
        )
    )


@pytest.fixture
def validator() -> _Validator:
    spec = importlib.util.spec_from_file_location(
        "direct_queued_evidence", _VALIDATOR_PATH
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    if not _is_validator(module):
        pytest.fail("native evidence validator does not expose its public contract")
    return module


def _observed(raw_bytes: bytes, captured_monotonic_ns: int) -> tuple[bytes, str, int]:
    """Build test-only observations, not a substitute for native authority."""
    return raw_bytes, sha256(raw_bytes).hexdigest(), captured_monotonic_ns


def _owner() -> _Owner:
    return _Owner(
        route_id=_ROUTE_ID,
        scope_id=_SCOPE_ID,
        scope_cgroup=77,
        requester_key=_REQUESTER_BROKER_PIN,
        caller_uid=1000,
        original_caller_uid=1000,
        original_caller_pid=4321,
        original_caller_start_identity=123_456,
    )


def _outcome(*, code: int = 0, captured_monotonic_ns: int = 140) -> _Outcome:
    raw_bytes, raw_sha256, captured = _observed(
        b"outcome observation is not native authority", captured_monotonic_ns
    )
    return _Outcome(
        raw_bytes=raw_bytes,
        raw_sha256=raw_sha256,
        captured_monotonic_ns=captured,
        request_id=_REQUEST_ID,
        state=_OutcomeState.EXITED,
        code=code,
        boot_id=_BOOT_UUID,
        recorded_monotonic_ns=101,
        expiry_monotonic_ns=201,
        recorded_wall_ns=301,
        expiry_wall_ns=401,
        owner=_owner(),
    )


def _prepared_outcome(*, code: int = 0, captured_monotonic_ns: int = 90) -> _Outcome:
    raw_bytes, raw_sha256, captured = _observed(
        b"prepared outcome observation is not native authority", captured_monotonic_ns
    )
    return replace(
        _outcome(code=code, captured_monotonic_ns=captured),
        raw_bytes=raw_bytes,
        raw_sha256=raw_sha256,
        state=_OutcomeState.PREPARED,
    )


def _cancelled_outcome(*, code: int = 0, captured_monotonic_ns: int = 130) -> _Outcome:
    raw_bytes, raw_sha256, captured = _observed(
        b"cancelled outcome observation is not native authority", captured_monotonic_ns
    )
    return replace(
        _outcome(code=code, captured_monotonic_ns=captured),
        raw_bytes=raw_bytes,
        raw_sha256=raw_sha256,
        state=_OutcomeState.CANCELLED,
    )


def _committed_outcome(
    *,
    code: int = 0,
    captured_monotonic_ns: int = 130,
    committed_child: _CommittedChild | None = None,
) -> _Outcome:
    raw_bytes, raw_sha256, captured = _observed(
        b"committed outcome observation is not native authority", captured_monotonic_ns
    )
    return replace(
        _outcome(code=code, captured_monotonic_ns=captured),
        raw_bytes=raw_bytes,
        raw_sha256=raw_sha256,
        state=_OutcomeState.COMMITTED,
        committed_child=(
            _CommittedChild(pid=9876, start_identity=654_321)
            if committed_child is None
            else committed_child
        ),
    )


def _authentication(
    state: _AuthenticationState, captured_monotonic_ns: int
) -> _Authentication:
    raw_bytes, raw_sha256, captured = _observed(
        f"{state.value} observation is not native authority".encode(),
        captured_monotonic_ns,
    )
    return _Authentication(
        raw_bytes=raw_bytes,
        raw_sha256=raw_sha256,
        captured_monotonic_ns=captured,
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        scope_id=_SCOPE_ID,
        caller_uid=1000,
        caller_pid=4321,
        caller_start_identity=123_456,
        caller_cgroup=77,
        broker_pid=999,
        broker_start_identity=222_222,
        boot_id=_BOOT_SHA256,
        profile_epoch=4,
        policy_generation=5,
        state=state,
    )


def _expected(validator: _Validator, *, code: int = 0) -> _ExpectedNativeEvidence:
    return validator.ExpectedNativeEvidence(
        request_id=_REQUEST_ID,
        route_id=_ROUTE_ID,
        scope_id=_SCOPE_ID,
        caller_uid=1000,
        caller_pid=4321,
        caller_start_identity=123_456,
        caller_cgroup=77,
        broker_pid=999,
        broker_start_identity=222_222,
        requester_broker_pinned_key=_REQUESTER_BROKER_PIN,
        current_boot_uuid=_BOOT_UUID,
        current_boot_sha256=_BOOT_SHA256,
        profile_epoch=4,
        policy_generation=5,
        expected_exit_code=code,
    )


def _verify_valid(validator: _Validator, *, code: int = 0) -> None:
    validator.verify_native_evidence(
        _outcome(code=code),
        _authentication(_AuthenticationState.PREPARED, 100),
        _authentication(_AuthenticationState.AUTHENTICATING, 110),
        _authentication(_AuthenticationState.SETTLED, 120),
        _expected(validator, code=code),
    )


def _verify_precommit_loss(
    validator: _Validator,
    *,
    prepared_outcome: _Outcome | None = None,
    cancelled_outcome: _Outcome | None = None,
    prepared_authentication: _Authentication | None = None,
    authenticating_authentication: _Authentication | None = None,
    settled_authentication: _Authentication | None = None,
    expected_code: int = 0,
) -> None:
    validator.verify_precommit_loss_evidence(
        _prepared_outcome() if prepared_outcome is None else prepared_outcome,
        _cancelled_outcome() if cancelled_outcome is None else cancelled_outcome,
        (
            _authentication(_AuthenticationState.PREPARED, 100)
            if prepared_authentication is None
            else prepared_authentication
        ),
        (
            _authentication(_AuthenticationState.AUTHENTICATING, 110)
            if authenticating_authentication is None
            else authenticating_authentication
        ),
        (
            _authentication(_AuthenticationState.SETTLED, 120)
            if settled_authentication is None
            else settled_authentication
        ),
        _expected(validator, code=expected_code),
    )


def _verify_postcommit_loss(
    validator: _Validator,
    *,
    prepared_outcome: _Outcome | None = None,
    committed_outcome: _Outcome | None = None,
    terminal_outcome: _Outcome | None = None,
    prepared_authentication: _Authentication | None = None,
    authenticating_authentication: _Authentication | None = None,
    settled_authentication: _Authentication | None = None,
    fault_monotonic_ns: int = 135,
) -> None:
    validator.verify_postcommit_loss_evidence(
        _prepared_outcome() if prepared_outcome is None else prepared_outcome,
        _committed_outcome() if committed_outcome is None else committed_outcome,
        _outcome() if terminal_outcome is None else terminal_outcome,
        (
            _authentication(_AuthenticationState.PREPARED, 100)
            if prepared_authentication is None
            else prepared_authentication
        ),
        (
            _authentication(_AuthenticationState.AUTHENTICATING, 110)
            if authenticating_authentication is None
            else authenticating_authentication
        ),
        (
            _authentication(_AuthenticationState.SETTLED, 150)
            if settled_authentication is None
            else settled_authentication
        ),
        _expected(validator),
        fault_monotonic_ns=fault_monotonic_ns,
    )


@pytest.mark.parametrize("code", [0, 2])
def test_verify_native_evidence_accepts_terminal_zero_or_two(
    validator: _Validator, code: int
) -> None:
    """A correct terminal native observation supports either permitted exit code."""
    _verify_valid(validator, code=code)


def test_verify_precommit_loss_evidence_accepts_exact_cancelled_lifecycle(
    validator: _Validator,
) -> None:
    """A root-observed cancellation can prove NotStarted without execution evidence."""
    _verify_precommit_loss(validator)


def test_verify_postcommit_loss_evidence_accepts_exact_committed_lifecycle(
    validator: _Validator,
) -> None:
    """A live committed root child may finish after the frontend has died."""
    _verify_postcommit_loss(validator)


@pytest.mark.parametrize(
    ("record", "state"),
    [
        ("prepared", _OutcomeState.CANCELLED),
        ("committed", _OutcomeState.UNKNOWN),
        ("committed", _OutcomeState.EXITED),
        ("terminal", _OutcomeState.COMMITTED),
        ("terminal", _OutcomeState.UNKNOWN),
        ("terminal", _OutcomeState.SIGNALED),
    ],
)
def test_verify_postcommit_loss_evidence_rejects_regression_or_nonterminal_state(
    validator: _Validator, record: str, state: _OutcomeState
) -> None:
    """The retained OAPR lifecycle cannot regress, conflict, or stay unknown."""
    prepared_outcome = (
        replace(_prepared_outcome(), state=state) if record == "prepared" else None
    )
    committed_outcome = (
        replace(_committed_outcome(), state=state) if record == "committed" else None
    )
    terminal_outcome = (
        replace(_outcome(), state=state) if record == "terminal" else None
    )

    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            committed_outcome=committed_outcome,
            terminal_outcome=terminal_outcome,
        )


@pytest.mark.parametrize(
    ("record", "outcome"),
    [
        ("prepared", replace(_prepared_outcome(), code=1)),
        ("committed", replace(_committed_outcome(), code=1)),
        ("terminal", _outcome(code=2)),
    ],
)
def test_verify_postcommit_loss_evidence_rejects_wrong_state_code(
    validator: _Validator, record: str, outcome: _Outcome
) -> None:
    """This proof fixes every OAPR code, including a successful terminal exit."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(
            validator,
            prepared_outcome=outcome if record == "prepared" else None,
            committed_outcome=outcome if record == "committed" else None,
            terminal_outcome=outcome if record == "terminal" else None,
        )


@pytest.mark.parametrize(
    ("committed_child", "terminal_child"),
    [
        (None, None),
        (_CommittedChild(pid=0, start_identity=654_321), None),
        (_CommittedChild(pid=9876, start_identity=0), None),
        (
            _CommittedChild(pid=9876, start_identity=654_321),
            _CommittedChild(pid=7, start_identity=8),
        ),
    ],
)
def test_verify_postcommit_loss_evidence_rejects_missing_or_conflicting_child(
    validator: _Validator,
    committed_child: _CommittedChild | None,
    terminal_child: _CommittedChild | None,
) -> None:
    """Only the committed record may carry a positive root-child identity."""
    committed = _committed_outcome()
    if committed_child is None:
        committed = replace(committed, committed_child=None)
    else:
        committed = replace(committed, committed_child=committed_child)
    terminal = _outcome()
    if terminal_child is not None:
        terminal = replace(terminal, committed_child=terminal_child)

    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(
            validator, committed_outcome=committed, terminal_outcome=terminal
        )


@pytest.mark.parametrize(
    "record",
    [
        "prepared",
        "committed",
        "terminal",
        "prepared_authentication",
        "authenticating_authentication",
        "settled_authentication",
    ],
)
def test_verify_postcommit_loss_evidence_rejects_tampered_raw_hash(
    validator: _Validator, record: str
) -> None:
    """Every lifecycle record must retain its exact raw-byte digest."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(
            validator,
            prepared_outcome=(
                replace(_prepared_outcome(), raw_sha256="0" * 64)
                if record == "prepared"
                else None
            ),
            committed_outcome=(
                replace(_committed_outcome(), raw_sha256="0" * 64)
                if record == "committed"
                else None
            ),
            terminal_outcome=(
                replace(_outcome(), raw_sha256="0" * 64)
                if record == "terminal"
                else None
            ),
            prepared_authentication=(
                replace(
                    _authentication(_AuthenticationState.PREPARED, 100),
                    raw_sha256="0" * 64,
                )
                if record == "prepared_authentication"
                else None
            ),
            authenticating_authentication=(
                replace(
                    _authentication(_AuthenticationState.AUTHENTICATING, 110),
                    raw_sha256="0" * 64,
                )
                if record == "authenticating_authentication"
                else None
            ),
            settled_authentication=(
                replace(
                    _authentication(_AuthenticationState.SETTLED, 150),
                    raw_sha256="0" * 64,
                )
                if record == "settled_authentication"
                else None
            ),
        )


@pytest.mark.parametrize(
    (
        "prepared_capture",
        "committed_capture",
        "terminal_capture",
        "prepared_auth_capture",
        "authenticating_capture",
        "settled_capture",
    ),
    [
        (101, 130, 140, 100, 110, 150),
        (90, 109, 140, 100, 110, 150),
        (90, 130, 129, 100, 110, 150),
        (90, 130, 140, 100, 120, 110),
    ],
)
def test_verify_postcommit_loss_evidence_rejects_impossible_capture_order(
    validator: _Validator,
    prepared_capture: int,
    committed_capture: int,
    terminal_capture: int,
    prepared_auth_capture: int,
    authenticating_capture: int,
    settled_capture: int,
) -> None:
    """The retained lifecycle must progress from preparation through settlement."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(
            validator,
            prepared_outcome=_prepared_outcome(captured_monotonic_ns=prepared_capture),
            committed_outcome=_committed_outcome(
                captured_monotonic_ns=committed_capture
            ),
            terminal_outcome=_outcome(captured_monotonic_ns=terminal_capture),
            prepared_authentication=_authentication(
                _AuthenticationState.PREPARED, prepared_auth_capture
            ),
            authenticating_authentication=_authentication(
                _AuthenticationState.AUTHENTICATING, authenticating_capture
            ),
            settled_authentication=_authentication(
                _AuthenticationState.SETTLED, settled_capture
            ),
        )


@pytest.mark.parametrize("fault_monotonic_ns", [0, 130, 140, 141])
def test_verify_postcommit_loss_evidence_requires_fault_between_commit_and_exit(
    validator: _Validator, fault_monotonic_ns: int
) -> None:
    """The frontend fault must be after the retained live child and before exit."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_postcommit_loss(validator, fault_monotonic_ns=fault_monotonic_ns)


@pytest.mark.parametrize(
    ("record", "state"),
    [
        ("prepared", _OutcomeState.CANCELLED),
        ("cancelled", _OutcomeState.UNKNOWN),
        ("cancelled", _OutcomeState.COMMITTED),
        ("cancelled", _OutcomeState.EXITED),
    ],
)
def test_verify_precommit_loss_evidence_rejects_wrong_outcome_states(
    validator: _Validator, record: str, state: _OutcomeState
) -> None:
    """The pre-commit path requires a PREPARED record followed by CANCELLED."""
    prepared_outcome = (
        replace(_prepared_outcome(), state=state) if record == "prepared" else None
    )
    cancelled_outcome = (
        None if record == "prepared" else replace(_cancelled_outcome(), state=state)
    )
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            cancelled_outcome=cancelled_outcome,
        )


@pytest.mark.parametrize(
    ("prepared_outcome", "cancelled_outcome", "expected_code"),
    [
        (_prepared_outcome(code=1), None, 0),
        (None, _cancelled_outcome(code=1), 0),
        (None, None, 2),
    ],
)
def test_verify_precommit_loss_evidence_rejects_nonzero_codes(
    validator: _Validator,
    prepared_outcome: _Outcome | None,
    cancelled_outcome: _Outcome | None,
    expected_code: int,
) -> None:
    """Cancellation has code zero and does not reuse the normal exit-two contract."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            cancelled_outcome=cancelled_outcome,
            expected_code=expected_code,
        )


@pytest.mark.parametrize("record", ["prepared", "cancelled"])
def test_verify_precommit_loss_evidence_rejects_a_committed_child(
    validator: _Validator, record: str
) -> None:
    """Neither pre-commit OAPR may carry an execution child identity."""
    prepared_outcome = (
        replace(_prepared_outcome(), committed_child=object())
        if record == "prepared"
        else None
    )
    cancelled_outcome = (
        None
        if record == "prepared"
        else replace(_cancelled_outcome(), committed_child=object())
    )
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            cancelled_outcome=cancelled_outcome,
        )


@pytest.mark.parametrize("record", ["prepared", "cancelled", "authenticating"])
def test_verify_precommit_loss_evidence_rejects_tampered_raw_record_hash(
    validator: _Validator, record: str
) -> None:
    """Every retained record must bind its exact consumed raw bytes to its SHA-256."""
    prepared_outcome = (
        replace(_prepared_outcome(), raw_sha256="0" * 64)
        if record == "prepared"
        else None
    )
    cancelled_outcome = (
        replace(_cancelled_outcome(), raw_sha256="0" * 64)
        if record == "cancelled"
        else None
    )
    authenticating_authentication = (
        replace(
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            raw_sha256="0" * 64,
        )
        if record == "authenticating"
        else None
    )
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            cancelled_outcome=cancelled_outcome,
            authenticating_authentication=authenticating_authentication,
        )


@pytest.mark.parametrize(
    ("record", "field", "value"),
    [
        ("prepared", "route_id", bytes(range(81, 97))),
        ("cancelled", "requester_key", b"different-pinned-key"),
        ("prepared", "original_caller_start_identity", 123_457),
    ],
)
def test_verify_precommit_loss_evidence_rejects_tampered_owner_binding(
    validator: _Validator, record: str, field: str, value: bytes | int
) -> None:
    """Both OAPR snapshots must retain the root-pinned request owner."""
    prepared = _prepared_outcome()
    cancelled = _cancelled_outcome()
    assert prepared.owner is not None
    assert cancelled.owner is not None
    prepared_outcome = (
        replace(prepared, owner=replace(prepared.owner, **{field: value}))
        if record == "prepared"
        else None
    )
    cancelled_outcome = (
        None
        if record == "prepared"
        else replace(cancelled, owner=replace(cancelled.owner, **{field: value}))
    )
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=prepared_outcome,
            cancelled_outcome=cancelled_outcome,
        )


@pytest.mark.parametrize(
    ("record", "field", "value"),
    [
        ("prepared", "boot_id", bytes(range(97, 129))),
        ("authenticating", "policy_generation", 6),
        ("settled", "profile_epoch", 6),
    ],
)
def test_verify_precommit_loss_evidence_rejects_tampered_authentication_binding(
    validator: _Validator, record: str, field: str, value: bytes | int
) -> None:
    """Each retained authentication state repeats the root's boot and policy facts."""
    prepared_authentication = (
        replace(_authentication(_AuthenticationState.PREPARED, 100), **{field: value})
        if record == "prepared"
        else None
    )
    authenticating_authentication = (
        replace(
            _authentication(_AuthenticationState.AUTHENTICATING, 110), **{field: value}
        )
        if record == "authenticating"
        else None
    )
    settled_authentication = (
        replace(_authentication(_AuthenticationState.SETTLED, 120), **{field: value})
        if record == "settled"
        else None
    )
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_authentication=prepared_authentication,
            authenticating_authentication=authenticating_authentication,
            settled_authentication=settled_authentication,
        )


@pytest.mark.parametrize(
    (
        "prepared_capture",
        "cancelled_capture",
        "prepared_auth_capture",
        "authenticating_capture",
        "settled_capture",
    ),
    [
        (101, 130, 100, 110, 120),
        (90, 109, 100, 110, 120),
        (90, 130, 100, 120, 110),
    ],
)
def test_verify_precommit_loss_evidence_rejects_impossible_capture_order(
    validator: _Validator,
    prepared_capture: int,
    cancelled_capture: int,
    prepared_auth_capture: int,
    authenticating_capture: int,
    settled_capture: int,
) -> None:
    """The retained observations must follow the one-request pre-commit timeline."""
    with pytest.raises(validator.NativeEvidenceError):
        _verify_precommit_loss(
            validator,
            prepared_outcome=_prepared_outcome(captured_monotonic_ns=prepared_capture),
            cancelled_outcome=_cancelled_outcome(
                captured_monotonic_ns=cancelled_capture
            ),
            prepared_authentication=_authentication(
                _AuthenticationState.PREPARED, prepared_auth_capture
            ),
            authenticating_authentication=_authentication(
                _AuthenticationState.AUTHENTICATING, authenticating_capture
            ),
            settled_authentication=_authentication(
                _AuthenticationState.SETTLED, settled_capture
            ),
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("route_id", bytes(range(81, 97))),
        ("scope_id", bytes(range(97, 113))),
        ("scope_cgroup", 78),
        ("requester_key", b"different-pinned-key"),
        ("caller_uid", 1001),
        ("original_caller_uid", 1001),
        ("original_caller_pid", 4322),
        ("original_caller_start_identity", 123_457),
    ],
)
def test_verify_native_evidence_rejects_each_tampered_owner_relation(
    validator: _Validator, field: str, value: bytes | int
) -> None:
    """Changing any root-owned outcome owner binding invalidates the evidence."""
    outcome = _outcome()
    assert outcome.owner is not None
    tampered_outcome = replace(outcome, owner=replace(outcome.owner, **{field: value}))

    with pytest.raises(validator.NativeEvidenceError):
        validator.verify_native_evidence(
            tampered_outcome,
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            _expected(validator),
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("request_id", bytes(range(81, 97))),
        ("route_id", bytes(range(81, 97))),
        ("scope_id", bytes(range(97, 113))),
        ("caller_uid", 1001),
        ("caller_pid", 4322),
        ("caller_start_identity", 123_457),
        ("caller_cgroup", 78),
        ("broker_pid", 1000),
        ("broker_start_identity", 222_223),
        ("boot_id", bytes(range(97, 129))),
        ("profile_epoch", 6),
        ("policy_generation", 6),
    ],
)
def test_verify_native_evidence_rejects_each_tampered_authentication_relation(
    validator: _Validator, field: str, value: bytes | int
) -> None:
    """Every settlement snapshot must retain the same independently expected binding."""
    with pytest.raises(validator.NativeEvidenceError):
        validator.verify_native_evidence(
            _outcome(),
            replace(
                _authentication(_AuthenticationState.PREPARED, 100), **{field: value}
            ),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            _expected(validator),
        )


@pytest.mark.parametrize(
    ("outcome", "prepared", "authenticating", "settled"),
    [
        (
            replace(_outcome(), state=_OutcomeState.SIGNALED),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            replace(_outcome(), state=_OutcomeState.PREPARED),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            replace(_outcome(), state=_OutcomeState.CANCELLED),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            replace(_outcome(), state=_OutcomeState.COMMITTED),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            replace(_outcome(), state=_OutcomeState.UNKNOWN),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            _outcome(),
            replace(
                _authentication(_AuthenticationState.PREPARED, 100),
                state=_AuthenticationState.AUTHENTICATING,
            ),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            _outcome(),
            _authentication(_AuthenticationState.PREPARED, 100),
            replace(
                _authentication(_AuthenticationState.AUTHENTICATING, 110),
                state=_AuthenticationState.SETTLED,
            ),
            _authentication(_AuthenticationState.SETTLED, 120),
        ),
        (
            _outcome(),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            replace(
                _authentication(_AuthenticationState.SETTLED, 120),
                state=_AuthenticationState.AUTHENTICATING,
            ),
        ),
    ],
)
def test_verify_native_evidence_rejects_nonterminal_or_wrong_transition_states(
    validator: _Validator,
    outcome: _Outcome,
    prepared: _Authentication,
    authenticating: _Authentication,
    settled: _Authentication,
) -> None:
    """A signaled, unresolved, or reordered lifecycle is never execution proof."""
    with pytest.raises(validator.NativeEvidenceError):
        validator.verify_native_evidence(
            outcome, prepared, authenticating, settled, _expected(validator)
        )


@pytest.mark.parametrize(
    ("outcome", "prepared", "authenticating", "settled", "expected_code"),
    [
        (
            _outcome(code=1),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
        (
            replace(_outcome(), raw_sha256="0" * 64),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
        (
            _outcome(),
            replace(
                _authentication(_AuthenticationState.PREPARED, 100),
                raw_sha256="0" * 64,
            ),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
        (
            _outcome(),
            _authentication(_AuthenticationState.PREPARED, 100),
            replace(
                _authentication(_AuthenticationState.AUTHENTICATING, 110),
                raw_sha256="0" * 64,
            ),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
        (
            _outcome(),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            replace(
                _authentication(_AuthenticationState.SETTLED, 120),
                raw_sha256="0" * 64,
            ),
            0,
        ),
        (
            _outcome(captured_monotonic_ns=99),
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
        (
            _outcome(),
            _authentication(_AuthenticationState.PREPARED, 110),
            _authentication(_AuthenticationState.AUTHENTICATING, 100),
            _authentication(_AuthenticationState.SETTLED, 120),
            0,
        ),
    ],
)
def test_verify_native_evidence_rejects_bad_code_hash_or_observation_time(
    validator: _Validator,
    outcome: _Outcome,
    prepared: _Authentication,
    authenticating: _Authentication,
    settled: _Authentication,
    expected_code: int,
) -> None:
    """A hash mismatch, wrong allowed code, or impossible capture order cannot be reused."""
    with pytest.raises(validator.NativeEvidenceError):
        validator.verify_native_evidence(
            outcome,
            prepared,
            authenticating,
            settled,
            _expected(validator, code=expected_code),
        )


@pytest.mark.parametrize(
    "outcome",
    [
        replace(_outcome(), owner=None),
        replace(_outcome(), boot_id=bytes(range(81, 97))),
    ],
)
def test_verify_native_evidence_rejects_missing_owner_or_wrong_outcome_boot(
    validator: _Validator, outcome: _Outcome
) -> None:
    """Terminal records still require an owner and the independently known boot."""
    with pytest.raises(validator.NativeEvidenceError):
        validator.verify_native_evidence(
            outcome,
            _authentication(_AuthenticationState.PREPARED, 100),
            _authentication(_AuthenticationState.AUTHENTICATING, 110),
            _authentication(_AuthenticationState.SETTLED, 120),
            _expected(validator),
        )


def test_verify_native_evidence_rejects_invalid_expected_exit_code(
    validator: _Validator,
) -> None:
    """The validation API itself accepts only the direct-queued exit contract."""
    with pytest.raises(validator.NativeEvidenceError):
        _expected(validator, code=1)
