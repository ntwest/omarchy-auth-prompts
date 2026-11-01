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
    committed_child: None = None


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


def _is_validator(module: ModuleType) -> TypeGuard[_Validator]:
    return all(
        hasattr(module, name)
        for name in (
            "ExpectedNativeEvidence",
            "NativeEvidenceError",
            "verify_native_evidence",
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


@pytest.mark.parametrize("code", [0, 2])
def test_verify_native_evidence_accepts_terminal_zero_or_two(
    validator: _Validator, code: int
) -> None:
    """A correct terminal native observation supports either permitted exit code."""
    _verify_valid(validator, code=code)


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
