"""Unit tests for the read-only native outcome and settlement observers.

The fixture encoders below only make stable native-format test bytes. They are
not guest proof and intentionally keep their independently asserted fields
small rather than reproducing the production decoder.
"""

from __future__ import annotations

import importlib.util
import os
import struct
import sys
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard, runtime_checkable

import pytest

if TYPE_CHECKING:
    from enum import Enum
    from types import ModuleType


_REPO = Path(__file__).resolve().parents[1]
_OBSERVER_PATH = _REPO / "privilege/lab/direct-queued-observe.py"
_REQUEST_ID = bytes(range(1, 17))
_ROUTE_ID = bytes(range(17, 33))
_SCOPE_ID = bytes(range(33, 49))
_BOOT_ID = bytes(range(49, 65))
_SETTLEMENT_BOOT = bytes(range(65, 97))


class _Owner(Protocol):
    route_id: bytes
    requester_key: bytes


class _CommittedChild(Protocol):
    pid: int
    pid_namespace_device: int | None
    pid_namespace_inode: int | None


class _Outcome(Protocol):
    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    boot_id: bytes
    state: Enum
    code: int
    recorded_monotonic_ns: int
    expiry_monotonic_ns: int
    owner: _Owner | None
    committed_child: _CommittedChild | None


class _Authentication(Protocol):
    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int
    request_id: bytes
    route_id: bytes
    scope_id: bytes
    boot_id: bytes
    state: Enum
    profile_epoch: int
    policy_generation: int
    broker_pid: int
    broker_start_identity: int


@runtime_checkable
class _Observer(Protocol):
    class ObserverError(Exception): ...

    def decode_outcome(self, contents: bytes) -> _Outcome: ...

    def decode_authentication(self, contents: bytes) -> _Authentication: ...

    def observe_outcome(self, request_id: bytes) -> _Outcome: ...

    def observe_authentication(self, request_id: bytes) -> _Authentication: ...


def _is_observer(module: ModuleType) -> TypeGuard[_Observer]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "decode_outcome",
            "decode_authentication",
            "observe_outcome",
            "observe_authentication",
        )
    ) and isinstance(getattr(module, "ObserverError", None), type)


@pytest.fixture
def observer() -> _Observer:
    spec = importlib.util.spec_from_file_location(
        "direct_queued_observer", _OBSERVER_PATH
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    if not _is_observer(module):
        pytest.fail("direct queued observer does not expose its decoding contract")
    return module


def _fnv1a(data: bytes) -> int:
    value = 2_166_136_261
    for byte in data:
        value = (value ^ byte) * 16_777_619 & 0xFFFFFFFF
    return value


def _outcome_fixture(
    *,
    state: int = 3,
    code: int = 0,
    owner: bool = True,
    child: bool = True,
    namespace: bool = True,
) -> bytes:
    """Create one known OAPR v3 byte sequence, not a guest-proof artifact."""
    body = bytearray(b"OAPR\x03" + bytes((state,)) + _REQUEST_ID)
    body.extend(struct.pack(">i", code))
    body.extend(_BOOT_ID)
    body.extend(struct.pack(">QQQQ", 100, 200, 300, 400))
    body.append(1 if owner else 0)
    if owner:
        key = b"requester-key"
        body.extend(_ROUTE_ID)
        body.extend(_SCOPE_ID)
        body.extend(struct.pack(">Q", 77))
        body.extend(struct.pack(">I", len(key)))
        body.extend(key)
        body.extend(struct.pack(">IIIQ", 1000, 1000, 4321, 123_456))
    if child:
        body.extend(struct.pack(">IQ", 9876, 654_321))
        if namespace:
            body.extend(struct.pack(">QQ", 42, 43))
    return bytes(body) + struct.pack(">I", _fnv1a(bytes(body)))


def _with_checksum(body: bytes) -> bytes:
    """Attach the native checksum after a focused test-only body mutation."""
    return body + struct.pack(">I", _fnv1a(body))


def _authentication_fixture(*, state: str = "settled") -> bytes:
    """Create canonical v1 settlement text, not a guest-proof artifact."""
    return (
        "version=1\n"
        f"request_id={_REQUEST_ID.hex()}\n"
        f"route_id={_ROUTE_ID.hex()}\n"
        f"scope_id={_SCOPE_ID.hex()}\n"
        "caller_uid=1000\n"
        "caller_pid=4321\n"
        "caller_start_identity=123456\n"
        "caller_cgroup=77\n"
        "broker_pid=999\n"
        "broker_start_identity=222222\n"
        f"boot_sha256={_SETTLEMENT_BOOT.hex()}\n"
        "profile_epoch=4\n"
        "policy_generation=5\n"
        f"state={state}\n"
    ).encode("ascii")


def test_decode_outcome_returns_independently_checked_native_fields(
    observer: _Observer,
) -> None:
    """A valid OAPR v3 record retains exact owner, child, and time fields."""
    decoded = observer.decode_outcome(_outcome_fixture())

    assert decoded.request_id == _REQUEST_ID
    assert decoded.boot_id == _BOOT_ID
    assert decoded.state.name == "COMMITTED"
    assert decoded.code == 0
    assert decoded.recorded_monotonic_ns == 100
    assert decoded.expiry_monotonic_ns == 200
    assert decoded.owner is not None
    assert decoded.owner.route_id == _ROUTE_ID
    assert decoded.owner.requester_key == b"requester-key"
    assert decoded.committed_child is not None
    assert decoded.committed_child.pid == 9876
    assert decoded.committed_child.pid_namespace_device == 42
    assert decoded.committed_child.pid_namespace_inode == 43


@pytest.mark.parametrize(
    ("contents", "match"),
    [
        (b"OAPR\x02", "size|version"),
        (_outcome_fixture()[:-1], "size|checksum"),
        (_outcome_fixture()[:-4] + b"\x00\x00\x00\x00", "checksum"),
        (_outcome_fixture(state=7, child=True), "committed child"),
        (_outcome_fixture(state=4, child=True), "committed child"),
    ],
)
def test_decode_outcome_refuses_corrupt_or_invalid_native_records(
    observer: _Observer, contents: bytes, match: str
) -> None:
    """Malformed bytes must not become a weaker observation."""
    with pytest.raises(observer.ObserverError, match=match):
        observer.decode_outcome(contents)


def test_decode_outcome_refuses_an_invalid_owner(observer: _Observer) -> None:
    """Owner fields are validated even when the record checksum is recomputed."""
    body = bytearray(_outcome_fixture()[:-4])
    original_uid_offset = 136
    body[original_uid_offset : original_uid_offset + 4] = struct.pack(">I", 1001)

    with pytest.raises(observer.ObserverError, match="owner"):
        observer.decode_outcome(_with_checksum(bytes(body)))


@pytest.mark.parametrize(
    ("state", "code", "accepted"),
    [
        (1, 0, True),
        (2, 0, True),
        (3, 0, True),
        (4, 255, True),
        (4, -1, False),
        (5, 64, True),
        (5, 0, False),
        (7, 0, True),
    ],
)
def test_decode_outcome_enforces_terminal_code_rules(
    observer: _Observer, state: int, code: int, accepted: bool
) -> None:
    """Terminal source state codes are constrained before they reach a caller."""
    contents = _outcome_fixture(state=state, code=code, child=state == 3)
    if accepted:
        assert observer.decode_outcome(contents).code == code
    else:
        with pytest.raises(observer.ObserverError, match="code"):
            observer.decode_outcome(contents)


def test_decode_outcome_keeps_native_owner_optional(observer: _Observer) -> None:
    """The ownerless executor primitive remains an explicit ownerless observation."""
    decoded = observer.decode_outcome(
        _outcome_fixture(state=1, owner=False, child=False)
    )

    assert decoded.owner is None


def test_decode_authentication_requires_exact_canonical_settlement_text(
    observer: _Observer,
) -> None:
    """The version-one source grammar has a fixed key order and one final newline."""
    decoded = observer.decode_authentication(_authentication_fixture())

    assert decoded.request_id == _REQUEST_ID
    assert decoded.route_id == _ROUTE_ID
    assert decoded.scope_id == _SCOPE_ID
    assert decoded.boot_id == _SETTLEMENT_BOOT
    assert decoded.state.name == "SETTLED"
    assert decoded.profile_epoch == 4
    assert decoded.policy_generation == 5
    assert decoded.broker_pid == 999
    assert decoded.broker_start_identity == 222_222


@pytest.mark.parametrize(
    ("contents", "match"),
    [
        (_authentication_fixture()[:-1], "canonical|newline"),
        (
            _authentication_fixture().replace(b"state=settled", b"state=unknown"),
            "state",
        ),
        (
            _authentication_fixture().replace(b"profile_epoch=4", b"profile_epoch=04"),
            "decimal",
        ),
        (_authentication_fixture().replace(b"request_id=", b"route_id=", 1), "field"),
    ],
)
def test_decode_authentication_refuses_noncanonical_or_future_values(
    observer: _Observer, contents: bytes, match: str
) -> None:
    """Canonical ledger decoding never accepts compatibility spellings."""
    with pytest.raises(observer.ObserverError, match=match):
        observer.decode_authentication(contents)


def test_descriptor_bound_readers_reject_links_and_nonregular_files(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, tmp_path: Path
) -> None:
    """The private test seam still reaches production descriptor validation."""
    outcomes = tmp_path / "outcomes"
    settlement = tmp_path / "authentication-settlement-v1"
    outcomes.mkdir(mode=0o700)
    settlement.mkdir(mode=0o700)
    (outcomes / f"o-{_REQUEST_ID.hex()}").symlink_to("/etc/passwd")
    fifo = settlement / _REQUEST_ID.hex()
    os.mkfifo(fifo, 0o600)
    monkeypatch.setattr(observer, "_OUTCOMES_ROOT", outcomes)
    monkeypatch.setattr(observer, "_AUTHENTICATION_ROOT", settlement)
    monkeypatch.setattr(observer, "_expected_root_uid", lambda: os.geteuid())

    with pytest.raises(observer.ObserverError, match=r"open|regular"):
        observer.observe_outcome(_REQUEST_ID)
    with pytest.raises(observer.ObserverError, match=r"open|regular"):
        observer.observe_authentication(_REQUEST_ID)


def test_descriptor_bound_readers_preserve_raw_bytes_and_capture_time(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, tmp_path: Path
) -> None:
    """Reads bind parsed evidence to the exact consumed descriptor bytes."""
    outcomes = tmp_path / "outcomes"
    settlement = tmp_path / "authentication-settlement-v1"
    outcomes.mkdir(mode=0o700)
    settlement.mkdir(mode=0o700)
    raw_outcome = _outcome_fixture()
    raw_authentication = _authentication_fixture()
    outcome_path = outcomes / f"o-{_REQUEST_ID.hex()}"
    authentication_path = settlement / _REQUEST_ID.hex()
    outcome_path.write_bytes(raw_outcome)
    authentication_path.write_bytes(raw_authentication)
    outcome_path.chmod(0o600)
    authentication_path.chmod(0o600)
    monkeypatch.setattr(observer, "_OUTCOMES_ROOT", outcomes)
    monkeypatch.setattr(observer, "_AUTHENTICATION_ROOT", settlement)
    monkeypatch.setattr(observer, "_expected_root_uid", lambda: os.geteuid())

    outcome = observer.observe_outcome(_REQUEST_ID)
    authentication = observer.observe_authentication(_REQUEST_ID)

    assert outcome.raw_bytes == raw_outcome
    assert authentication.raw_bytes == raw_authentication
    assert outcome.raw_sha256 == sha256(raw_outcome).hexdigest()
    assert authentication.raw_sha256 == sha256(raw_authentication).hexdigest()
    assert outcome.captured_monotonic_ns > 0
    assert authentication.captured_monotonic_ns > 0


def test_observe_outcome_rejects_request_filename_mismatch(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, tmp_path: Path
) -> None:
    """A valid record under the wrong fixed request filename cannot be substituted."""
    outcomes = tmp_path / "outcomes"
    outcomes.mkdir(mode=0o700)
    different_request = bytes(range(97, 113))
    path = outcomes / f"o-{different_request.hex()}"
    path.write_bytes(_outcome_fixture())
    path.chmod(0o600)
    monkeypatch.setattr(observer, "_OUTCOMES_ROOT", outcomes)
    monkeypatch.setattr(observer, "_expected_root_uid", lambda: os.geteuid())

    with pytest.raises(observer.ObserverError, match="request ID"):
        observer.observe_outcome(different_request)
