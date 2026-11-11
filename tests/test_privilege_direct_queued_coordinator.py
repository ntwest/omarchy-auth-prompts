"""Unit contracts for the root-owned direct queued guest coordinator.

These tests exercise only argument and construction boundaries.  They never
start a Broker, guest, hardware provider, SSH connection, or root service.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
)
from privilege_origin_v2 import OriginProof
from privilege_protocol import Invocation, PublicKey
from privilege_requester_proof_wire import (
    encode_invocation_record,
    encode_origin_record,
)
from privilege_route_client import (
    BrokerErrorCode,
    BrokerRouteRefusal,
    OpenRoute,
    RouteLease,
)
from privilege_scope_launch import InteractiveExitKind, InteractiveExitRecord
from privilege_target_exchange import (
    SignedTargetExecutionResult,
    TargetCancelRequest,
    TargetExchangeOperation,
    TargetExecutionOutcome,
    TargetExecutionResult,
    TargetOutcomeKind,
    TargetPrepareRequest,
    encode_target_exchange_request,
    encode_target_execution_result_record,
)

_REPOSITORY = Path(__file__).resolve().parents[1]
_COORDINATOR_PATH = _REPOSITORY / "privilege/lab/direct-queued-coordinator.py"


def _frontend_status() -> bytes:
    """Return a structurally valid status file for safe-reader boundary tests only."""
    return (
        b"leaf_peer_pid=41\n"
        b"frontend_listener_socket_inode=42\n"
        b"request_id=0102030405060708090a0b0c0d0e0f10\n"
        b"terminal_code=0\n"
        b"terminal_status=3\n"
        b"native_terminal_status=3\n"
        b"stdout_pipe_inode=43\n"
        b"stderr_pipe_inode=44\n"
        b"stdout_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        b"stderr_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
        b"stdout_base64=\n"
        b"stderr_base64=\n"
        b"stdout_eof=1\n"
        b"stderr_eof=1\n"
        b"target_record_base64=eHh4eHh4eHh4eHg=\n"
        b"target_signature_base64=c2ln\n"
        b"target_signer_base64=cGlu\n"
    )


def _write_frontend_status(path: Path, contents: bytes) -> None:
    """Create one UID-1000 root-readable status file with the production mode."""
    path.write_bytes(contents)
    path.chmod(0o600)


def _security_key(seed: int) -> tuple[str, str]:
    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (
            struct.pack(">I", len(kind)),
            kind,
            struct.pack(">I", 32),
            bytes((seed,)) * 32,
            struct.pack(">I", 4),
            b"ssh:",
        )
    )
    public_key = f"{kind.decode('ascii')} {base64.b64encode(blob).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_key, fingerprint


def _canonical_prepare_request() -> TargetPrepareRequest:
    """Build one canonical PTX PREPARE request for the adapter's decode boundary."""
    invocation = Invocation(
        argv=(b"/usr/bin/true",),
        executable_path=b"/usr/bin/true",
        executable_identity=b"true",
        working_directory=b"/",
        environment_policy=b"PATH=/usr/bin:/bin",
        output_machine=b"main",
        output_uid=0,
    )
    route_id = bytes(range(1, 17))
    request_id = bytes(range(17, 33))
    proof = OriginProof(
        route_id=route_id,
        request_id=request_id,
        target_preflight_nonce=bytes(range(33, 65)),
        caller_uid=1_000,
        caller_pid=4_242,
        caller_start_identity=99,
        invocation_digest=hashlib.sha256(encode_invocation_record(invocation)).digest(),
        requester_broker=PublicKey(b"requester-broker"),
    )
    return TargetPrepareRequest(
        invocation=invocation,
        attestation=proof,
        origin_record=encode_origin_record(proof),
        origin_signature=b"origin-signature",
    )


@dataclass(slots=True)
class _ApprovalOperation:
    """A narrow approval boundary used to prove target commit ordering."""

    events: list[str]
    approval: object
    after_failure: Exception | None = None
    after_target: Exception | None = None

    def approve(self) -> object:
        self.events.append("approve")
        return self.approval

    def check(self) -> None:
        self.events.append("freshness-check")

    def close_after_failure(self) -> Exception | None:
        self.events.append("close-after-failure")
        return self.after_failure

    def finish_after_target(self) -> Exception | None:
        self.events.append("finish-after-target")
        return self.after_target


@dataclass(slots=True)
class _Target:
    """The target boundary records whether freshness remained live through commit."""

    events: list[str]
    result: object
    approvals: list[object] = field(default_factory=list)

    def approve(self, approval: object) -> object:
        self.events.append("target-approve")
        self.approvals.append(approval)
        return self.result


@dataclass(slots=True)
class _DirectProofBoundary:
    """The existing leaf module remains the sole preparation-to-seat seam."""

    events: list[str]
    operation: _ApprovalOperation

    def open_verified_seat_approval(
        self,
        *,
        controller: object,
        session: object,
        target: object,
        after_prepare: object,
    ) -> _ApprovalOperation:
        del controller, session, target, after_prepare
        self.events.append("prepare-then-open-seat")
        return self.operation


def _load_coordinator() -> ModuleType:
    if not _COORDINATOR_PATH.is_file():
        pytest.fail("direct queued guest coordinator has not been implemented")
    module = ModuleType("direct_queued_coordinator")
    sys.modules[module.__name__] = module
    SourceFileLoader(module.__name__, str(_COORDINATOR_PATH)).exec_module(module)
    return module


def test_coordinator_rejects_a_non_root_caller_before_opening_proof_assets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A host invocation must fail before it reads or mutates any supplied path."""
    coordinator = _load_coordinator()
    assets = tmp_path / "missing-assets"
    report = tmp_path / "report.json"
    monkeypatch.setattr(coordinator.os, "geteuid", lambda: 1_000)

    assert (
        coordinator.main(
            (
                "coordinator",
                "--case",
                "true",
                "--assets",
                str(assets),
                "--report",
                str(report),
            )
        )
        == 69
    )
    assert not report.exists()


def test_production_clients_use_the_fixed_local_channel_and_native_verifier() -> None:
    """The positive composition may construct only production direct clients."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "A" * 43,
    )

    target, controller = coordinator.production_direct_clients(configuration)

    assert type(target).__name__ == "TargetExchangeClient"
    assert type(controller).__name__ == "DirectQueuedControllerClient"
    assert type(target._channel.channel).__name__ == "LocalBrokerChannel"
    assert type(target._verifier).__name__ == "NativeTargetExchangeSignatureVerifier"
    assert type(controller._channel).__name__ == "_LocalPacketExchange"


def test_frontend_polls_the_native_terminal_before_receiving_leaf_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Native terminal publication progresses before F asks the leaf for its drained bytes."""
    coordinator = _load_coordinator()
    events: list[str] = []
    terminal = object()
    output = object()

    @dataclass
    class _Listener:
        def receive_output(
            self,
            *,
            expected_request_id: bytes,
            expected_route_id: bytes,
            expected_ticket_digest: bytes,
        ) -> object:
            assert expected_request_id == b"request"
            assert expected_route_id == b"route"
            assert expected_ticket_digest == b"ticket"
            events.append("output")
            return output

    def poll(*, target: object, request_id: bytes) -> object:
        assert target is target_client
        assert request_id == b"request"
        events.append("terminal")
        return terminal

    target_client = object()
    monkeypatch.setattr(coordinator, "_poll_terminal_target", poll)

    actual_terminal, actual_output = coordinator._terminal_before_leaf_output(
        listener=_Listener(),
        target=target_client,
        request_id=b"request",
        route_id=b"route",
        ticket_digest=b"ticket",
    )

    assert events == ["terminal", "output"]
    assert actual_terminal is terminal
    assert actual_output is output


def test_frontend_opens_the_exact_finite_route_lease_before_pils() -> None:
    """The native scope receives only a route lease bound to 0407 and the selected route."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "E" * 43,
    )
    opened: list[OpenRoute] = []
    closed: list[bytes] = []

    @dataclass
    class _Routes:
        def open(self, request: OpenRoute) -> RouteLease:
            opened.append(request)
            return RouteLease(
                route_id=request.route_id,
                remaining_lifetime_ns=request.requested_lifetime_ns,
                selected_key=request.selected_key,
            )

        def close(self, route_id: bytes) -> RouteLease:
            closed.append(route_id)
            return RouteLease(
                route_id, 0, configuration.selected_key_fingerprint.encode()
            )

    lease = coordinator._open_frontend_route_lease(
        configuration=configuration, routes=_Routes()
    )

    assert lease.route_id == configuration.route_id
    assert opened == [
        OpenRoute(
            route_id=configuration.route_id,
            requested_lifetime_ns=300_000_000_000,
            selected_key=configuration.selected_key_fingerprint.encode("ascii"),
        )
    ]
    coordinator._close_frontend_route_lease(routes=_Routes(), lease=lease)
    assert closed == [configuration.route_id]


@pytest.mark.parametrize(
    ("lease", "should_close"),
    [
        (
            RouteLease(bytes(range(17, 33)), 300_000_000_000, b"SHA256:" + b"E" * 43),
            False,
        ),
        (
            RouteLease(bytes(range(1, 17)), 300_000_000_001, b"SHA256:" + b"E" * 43),
            True,
        ),
        (RouteLease(bytes(range(1, 17)), 0, b"SHA256:" + b"E" * 43), True),
        (RouteLease(bytes(range(1, 17)), 300_000_000_000, b"wrong-key"), False),
    ],
)
def test_frontend_refuses_and_closes_an_invalid_returned_route_lease(
    lease: RouteLease,
    should_close: bool,
) -> None:
    """A mismatched route-open reply is cleaned up with the enrolled route identifier."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "E" * 43,
    )
    closed: list[bytes] = []

    @dataclass
    class _Routes:
        def open(self, _request: OpenRoute) -> RouteLease:
            return lease

        def close(self, route_id: bytes) -> RouteLease:
            closed.append(route_id)
            return RouteLease(
                route_id, 0, configuration.selected_key_fingerprint.encode()
            )

    with pytest.raises(coordinator.CoordinatorError, match="invalid lease"):
        coordinator._open_frontend_route_lease(
            configuration=configuration, routes=_Routes()
        )

    assert closed == ([configuration.route_id] if should_close else [])


@pytest.mark.parametrize(
    "closed_lease",
    [
        RouteLease(bytes(range(17, 33)), 0, b"SHA256:" + b"E" * 43),
        RouteLease(bytes(range(1, 17)), 1, b"SHA256:" + b"E" * 43),
        RouteLease(bytes(range(1, 17)), 0, b"wrong-key"),
    ],
)
def test_frontend_rejects_bad_closed_lease_without_stopping_other_cleanup(
    closed_lease: RouteLease,
) -> None:
    """A malformed close reply cannot hide the target failure or stop owned cleanup."""
    coordinator = _load_coordinator()
    route_id = bytes(range(1, 17))
    selected_key = b"SHA256:" + b"E" * 43
    lease = RouteLease(route_id, 1, selected_key)
    events: list[str] = []

    @dataclass
    class _Routes:
        def open(self, _request: OpenRoute) -> RouteLease:
            raise AssertionError("only the close boundary is under test")

        def close(self, route_id: bytes) -> RouteLease:
            events.append(f"lease:{route_id.hex()}")
            return closed_lease

    def close_lease() -> None:
        coordinator._close_frontend_route_lease(routes=_Routes(), lease=lease)

    def close_stdio() -> None:
        events.append("stdio")

    def close_listener() -> None:
        events.append("listener")

    def fail_after_signed_target_uncertainty() -> None:
        try:
            raise RuntimeError("signed target uncertainty")
        except RuntimeError:
            coordinator._run_frontend_cleanup(
                (close_lease, close_stdio, close_listener)
            )
            raise

    with pytest.raises(RuntimeError, match="signed target uncertainty") as raised:
        fail_after_signed_target_uncertainty()

    assert events == [f"lease:{route_id.hex()}", "stdio", "listener"]
    assert any("invalid closed lease" in note for note in raised.value.__notes__)


def test_frontend_route_refusal_does_not_invent_or_close_a_lease() -> None:
    """A native refusal returns directly; F does not retry or pretend a lease existed."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "E" * 43,
    )
    closed: list[bytes] = []

    @dataclass
    class _Routes:
        def open(self, _request: OpenRoute) -> RouteLease:
            raise BrokerRouteRefusal(BrokerErrorCode.denied)

        def close(self, route_id: bytes) -> RouteLease:
            closed.append(route_id)
            raise AssertionError("refused route must not be closed")

    with pytest.raises(BrokerRouteRefusal, match="denied"):
        coordinator._open_frontend_route_lease(
            configuration=configuration, routes=_Routes()
        )

    assert closed == []


def test_frontend_cleanup_runs_every_owned_action_without_masking_primary_failure() -> (
    None
):
    """A failed scope or lease close cannot stop later FD and listener cleanup actions."""
    coordinator = _load_coordinator()
    events: list[str] = []

    def fail_scope() -> None:
        events.append("scope")
        raise RuntimeError("scope close failed")

    def fail_lease() -> None:
        events.append("lease")
        raise RuntimeError("lease close failed")

    def close_stdio() -> None:
        events.append("stdio")

    def fail_after_signed_target_uncertainty() -> None:
        try:
            raise RuntimeError("signed target uncertainty")
        except RuntimeError:
            coordinator._run_frontend_cleanup((fail_scope, fail_lease, close_stdio))
            raise

    with pytest.raises(RuntimeError, match="signed target uncertainty") as raised:
        fail_after_signed_target_uncertainty()

    assert events == ["scope", "lease", "stdio"]
    assert any("cleanup also failed" in note for note in raised.value.__notes__)


def test_dynamic_lab_loaders_register_actual_modules_before_dataclasses_execute() -> (
    None
):
    """The lab modules load from their real paths without a guest or observer I/O call."""
    coordinator = _load_coordinator()

    proof = coordinator._load_direct_proof(
        _REPOSITORY / "privilege/lab/direct-queued-proof.py"
    )
    direct_observer = coordinator._load_observer(
        _REPOSITORY / "privilege/lab/direct-queued-observe.py", queued=False
    )
    queued_observer = coordinator._load_observer(
        _REPOSITORY / "privilege/lab/queued-proof-observe.py", queued=True
    )
    native_evidence = coordinator._load_native_evidence(
        _REPOSITORY / "privilege/lab/direct-queued-evidence.py"
    )
    output_fixture = coordinator._load_output_fixture(
        _REPOSITORY / "privilege/lab/direct-queued-output-fixture.py"
    )

    assert proof.__name__ in sys.modules
    assert direct_observer.__name__ in sys.modules
    assert queued_observer.__name__ in sys.modules
    assert native_evidence.__name__ in sys.modules
    assert output_fixture.__name__ in sys.modules
    assert callable(proof.run_original_leaf)
    assert callable(direct_observer.observe_outcome)
    assert callable(queued_observer.observe_installed_broker)
    assert callable(native_evidence.verify_native_evidence)
    assert callable(output_fixture.capture_current)


def test_output_fixture_report_binds_root_snapshots_to_the_verified_request_profile() -> (
    None
):
    """Fixture facts are report evidence only after request and policy values are explicit."""
    coordinator = _load_coordinator()

    @dataclass
    class _FixtureRuntime:
        def snapshot_report(self, observation: object) -> dict[str, object]:
            return {"raw_sha256": f"snapshot-{observation}"}

    report = coordinator._output_fixture_report(
        fixture=_FixtureRuntime(),
        initial="initial",
        final="final",
        request_id=bytes(range(1, 17)),
        route_id=bytes(range(17, 33)),
        plan_sha256="a" * 64,
        profile_boot_sha256="b" * 64,
        profile_epoch=7,
        policy_generation=8,
    )

    assert report == {
        "binding": {
            "plan_sha256": "a" * 64,
            "policy_generation": 8,
            "profile_boot_sha256": "b" * 64,
            "profile_epoch": 7,
            "request_id": "0102030405060708090a0b0c0d0e0f10",
            "route_id": "1112131415161718191a1b1c1d1e1f20",
        },
        "final_before_terminal": {"raw_sha256": "snapshot-final"},
        "pre_profile": {"raw_sha256": "snapshot-initial"},
    }


def test_dynamic_loader_preserves_an_existing_module_name_collision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A generated-name collision refuses before it can replace the existing module."""
    coordinator = _load_coordinator()
    label = "collision"
    serial = 71
    module_name = f"_omarchy_privilege_lab_{label}_{serial + 1}"
    sentinel = ModuleType(module_name)
    monkeypatch.setattr(coordinator, "_dynamic_module_serial", serial)
    monkeypatch.setitem(sys.modules, module_name, sentinel)

    with pytest.raises(coordinator.CoordinatorError, match="already occupied"):
        coordinator._load_dynamic_module(_COORDINATOR_PATH, label=label)

    assert sys.modules.get(module_name) is sentinel


def test_dynamic_loader_removes_a_half_loaded_module_after_exec_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A module that raises while importing cannot remain registered for a later call."""
    coordinator = _load_coordinator()
    label = "broken"
    serial = 83
    module_name = f"_omarchy_privilege_lab_{label}_{serial + 1}"
    source = tmp_path / "broken.py"
    source.write_text("raise RuntimeError('loader failure')\n", encoding="ascii")
    monkeypatch.setattr(coordinator, "_dynamic_module_serial", serial)

    with pytest.raises(RuntimeError, match="loader failure"):
        coordinator._load_dynamic_module(source, label=label)

    assert module_name not in sys.modules


def test_local_target_channel_runs_the_root_barrier_only_for_canonical_prepare() -> (
    None
):
    """The lab barrier derives its binding from a decoded PTX PREPARE, never a byte prefix."""
    coordinator = _load_coordinator()
    prepare = _canonical_prepare_request()
    barriers: list[tuple[bytes, bytes]] = []

    @dataclass
    class _Channel:
        callbacks: list[bool] = field(default_factory=list)

        def exchange(self, request: bytes, *, before_receive: object = None) -> bytes:
            del request
            self.callbacks.append(before_receive is not None)
            if callable(before_receive):
                before_receive()
            return b"reply"

    channel = _Channel()

    def observe_prepare(request_id: bytes, route_id: bytes) -> None:
        barriers.append((request_id, route_id))

    adapter = coordinator._LocalTargetExchangeChannel(
        channel,
        before_prepare_receive=observe_prepare,
    )

    assert adapter.exchange(encode_target_exchange_request(prepare)) == b"reply"
    assert (
        adapter.exchange(
            encode_target_exchange_request(
                TargetCancelRequest(prepare.attestation.request_id)
            )
        )
        == b"reply"
    )

    assert barriers == [(prepare.attestation.request_id, prepare.attestation.route_id)]
    assert channel.callbacks == [True, False]


def test_frontend_public_configuration_round_trips_without_private_assets() -> None:
    """The root-to-frontend file carries explicit public enrollment fields only."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "B" * 43,
    )

    encoded = coordinator._public_configuration_document(configuration)

    assert coordinator._decode_public_configuration(encoded) == configuration
    assert b"seat_private_key" not in encoded
    assert b"private" not in encoded


def test_broker_owner_snapshot_retains_the_exact_observed_kernel_facts() -> None:
    """The report must retain real broker lock/listener/path facts before pidfds close."""
    coordinator = _load_coordinator()

    @dataclass(frozen=True)
    class _Process:
        pid: int = 301
        start_time: int = 302
        executable_device: int = 303
        executable_inode: int = 304
        executable_sha256: str = "a" * 64
        real_uid: int = 0
        effective_uid: int = 0
        pidfd: int = 305

    @dataclass(frozen=True)
    class _Path:
        path: Path
        device: int
        inode: int

    @dataclass(frozen=True)
    class _Lock:
        holder_pid: int = 301
        lock_fd: int = 306
        device: int = 307
        inode: int = 308
        lock_record: str = "lock: observed"

    @dataclass(frozen=True)
    class _Listener:
        holder_pid: int = 301
        fd: int = 309
        socket_inode: int = 310

    @dataclass(frozen=True)
    class _Broker:
        identity: _Process = _Process()
        outcomes_root: _Path = _Path(
            Path("/var/lib/omarchy-privilege/outcomes"), 311, 312
        )
        outcomes_lock_path: _Path = _Path(
            Path("/var/lib/omarchy-privilege/outcomes/outcomes.lock"), 311, 313
        )
        listener_path: _Path = _Path(
            Path("/run/omarchy-privilege-broker/broker.sock"), 314, 315
        )
        outcome_lock: _Lock = _Lock()
        listener: _Listener = _Listener()

    snapshot = coordinator._BrokerOwnerSnapshot(
        evidence=_Broker(), captured_monotonic_ns=316
    )

    assert coordinator._broker_owner_snapshot_report(snapshot) == {
        "captured_monotonic_ns": 316,
        "identity": {
            "pid": 301,
            "start_time": 302,
            "executable_device": 303,
            "executable_inode": 304,
            "executable_sha256": "a" * 64,
            "real_uid": 0,
            "effective_uid": 0,
            "pidfd": 305,
        },
        "outcomes_root": {
            "path": "/var/lib/omarchy-privilege/outcomes",
            "device": 311,
            "inode": 312,
        },
        "outcomes_lock_path": {
            "path": "/var/lib/omarchy-privilege/outcomes/outcomes.lock",
            "device": 311,
            "inode": 313,
        },
        "listener_path": {
            "path": "/run/omarchy-privilege-broker/broker.sock",
            "device": 314,
            "inode": 315,
        },
        "outcome_lock": {
            "holder_pid": 301,
            "lock_fd": 306,
            "device": 307,
            "inode": 308,
            "lock_record": "lock: observed",
        },
        "listener": {"holder_pid": 301, "fd": 309, "socket_inode": 310},
    }


def test_broker_owner_recapture_rejects_immutable_kernel_fact_drift() -> None:
    """A fresh observer pidfd is allowed, but no Broker ownership fact may drift."""
    coordinator = _load_coordinator()

    @dataclass(frozen=True)
    class _Process:
        pid: int = 301
        start_time: int = 302
        executable_device: int = 303
        executable_inode: int = 304
        executable_sha256: str = "a" * 64
        real_uid: int = 0
        effective_uid: int = 0
        pidfd: int = 305

    @dataclass(frozen=True)
    class _Path:
        path: Path
        device: int
        inode: int

    @dataclass(frozen=True)
    class _Lock:
        holder_pid: int = 301
        lock_fd: int = 306
        device: int = 307
        inode: int = 308
        lock_record: str = "lock: observed"

    @dataclass(frozen=True)
    class _Listener:
        holder_pid: int = 301
        fd: int = 309
        socket_inode: int = 310

    @dataclass(frozen=True)
    class _Broker:
        identity: _Process = _Process()
        outcomes_root: _Path = _Path(
            Path("/var/lib/omarchy-privilege/outcomes"), 311, 312
        )
        outcomes_lock_path: _Path = _Path(
            Path("/var/lib/omarchy-privilege/outcomes/outcomes.lock"), 311, 313
        )
        listener_path: _Path = _Path(
            Path("/run/omarchy-privilege-broker/broker.sock"), 314, 315
        )
        outcome_lock: _Lock = _Lock()
        listener: _Listener = _Listener()

    initial = _Broker()
    coordinator._require_unchanged_broker_owner(
        initial,
        replace(initial, identity=replace(initial.identity, pidfd=999)),
    )
    for drifted in (
        replace(
            initial, identity=replace(initial.identity, executable_sha256="b" * 64)
        ),
        replace(initial, identity=replace(initial.identity, effective_uid=1)),
        replace(initial, outcomes_root=replace(initial.outcomes_root, inode=999)),
        replace(
            initial, outcomes_lock_path=replace(initial.outcomes_lock_path, inode=999)
        ),
        replace(initial, listener_path=replace(initial.listener_path, inode=999)),
        replace(initial, outcome_lock=replace(initial.outcome_lock, inode=999)),
        replace(initial, listener=replace(initial.listener, socket_inode=999)),
    ):
        with pytest.raises(coordinator.CoordinatorError, match="ownership changed"):
            coordinator._require_unchanged_broker_owner(initial, drifted)


def test_root_service_close_releases_only_the_retained_final_broker_snapshot(
    tmp_path: Path,
) -> None:
    """The final recapture pidfd closes once; root main retains responsibility for initial."""
    coordinator = _load_coordinator()
    closed: list[object] = []

    @dataclass(frozen=True)
    class _Broker:
        identity: object

    @dataclass
    class _Observer:
        def close_process_identity(self, _identity: object) -> None:
            raise AssertionError("no leaf or launcher identity is retained")

        def close_broker_owner_evidence(self, evidence: object) -> None:
            closed.append(evidence)

    initial = _Broker(identity=object())
    final = _Broker(identity=object())
    service = object.__new__(coordinator._RootSeatService)
    service._connection_lock = threading.Lock()
    service._closing = threading.Event()
    service._connected = None
    service._listener = None
    service._path = tmp_path / "root-seat.sock"
    service._frontend_pidfd = None
    service._leaf_identity = None
    service._launcher_identity = None
    service._broker_observer = _Observer()
    service._broker_evidence = initial
    service._final_broker_snapshot = coordinator._BrokerOwnerSnapshot(
        evidence=final,
        captured_monotonic_ns=1,
    )

    service.close()
    service.close()

    assert closed == [final]
    assert service._final_broker_snapshot is None


def test_frontend_output_mismatch_retains_observed_bounded_bytes_in_failure_note(
    tmp_path: Path,
) -> None:
    """An intentional output mismatch remains a failure while retaining its observed bytes."""
    coordinator = _load_coordinator()
    stdout = b"unexpected stdout\n"
    contents = (
        _frontend_status()
        .replace(
            b"stdout_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            f"stdout_sha256={hashlib.sha256(stdout).hexdigest()}".encode(),
        )
        .replace(b"stdout_base64=\n", b"stdout_base64=dW5leHBlY3RlZCBzdGRvdXQK\n")
    )
    status = tmp_path / "frontend-status"
    _write_frontend_status(status, contents)

    with pytest.raises(
        coordinator.CoordinatorError, match="output does not match"
    ) as raised:
        coordinator._frontend_evidence(status, case="true")

    assert any(
        "actual_stdout_base64=dW5leHBlY3RlZCBzdGRvdXQK" in note
        and "actual_terminal_code=0" in note
        for note in raised.value.__notes__
    )


def test_frontend_evidence_accepts_the_captured_output_case_bytes_only(
    tmp_path: Path,
) -> None:
    """The output-case reader accepts the captured ls bytes but rejects altered evidence."""
    coordinator = _load_coordinator()
    stdout = b"/root/omarchy-privilege-output-proof/present\n"
    stderr = (
        b"ls: cannot access '/root/omarchy-privilege-output-proof/absent': "
        b"No such file or directory\n"
    )
    contents = (
        _frontend_status()
        .replace(b"terminal_code=0\n", b"terminal_code=2\n")
        .replace(
            b"stdout_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            f"stdout_sha256={hashlib.sha256(stdout).hexdigest()}".encode(),
        )
        .replace(
            b"stderr_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            f"stderr_sha256={hashlib.sha256(stderr).hexdigest()}".encode(),
        )
        .replace(
            b"stdout_base64=\n",
            b"stdout_base64=L3Jvb3Qvb21hcmNoeS1wcml2aWxlZ2Utb3V0cHV0LXByb29mL3ByZXNlbnQK\n",
        )
        .replace(
            b"stderr_base64=\n",
            b"stderr_base64=bHM6IGNhbm5vdCBhY2Nlc3MgJy9yb290L29tYXJjaH"
            b"ktcHJpdmlsZWdlLW91dHB1dC1wcm9vZi9hYnNlbnQnOiBObyBzdWNoIGZpbGUgb3Ig"
            b"ZGlyZWN0b3J5Cg==\n",
        )
    )
    status = tmp_path / "frontend-status"
    _write_frontend_status(status, contents)

    observed = coordinator._frontend_evidence(status, case="output")

    assert observed.terminal_code == 2
    assert observed.stdout == stdout
    assert observed.stderr == stderr
    for altered in (
        contents.replace(b"terminal_code=2\n", b"terminal_code=0\n"),
        contents.replace(b"stderr_base64=", b"stderr_base64=AA"),
        contents.replace(b"stdout_base64=", b"stdout_base64=AA"),
    ):
        _write_frontend_status(status, altered)
        with pytest.raises(coordinator.CoordinatorError):
            coordinator._frontend_evidence(status, case="output")


def test_scope_stdio_uses_the_native_pipes_direction_contract() -> None:
    """PIPES gets stdin read plus stdout/stderr write endpoints, never FIFO O_RDWR."""
    coordinator = _load_coordinator()
    stdio = coordinator._ScopeStdio.create()
    try:
        stdin_fd, stdout_fd, stderr_fd = stdio.scope_descriptors
        assert os.O_ACCMODE & fcntl.fcntl(stdin_fd, fcntl.F_GETFL) == os.O_RDONLY
        assert os.O_ACCMODE & fcntl.fcntl(stdout_fd, fcntl.F_GETFL) == os.O_WRONLY
        assert os.O_ACCMODE & fcntl.fcntl(stderr_fd, fcntl.F_GETFL) == os.O_WRONLY
        assert len({stdin_fd, stdout_fd, stderr_fd}) == 3
    finally:
        stdio.close()


def test_frontend_launch_request_passes_the_required_runtime_to_the_real_leaf_parser() -> (
    None
):
    """Dropping --proof-runtime after bootstrap makes the real leaf parser refuse startup."""
    coordinator = _load_coordinator()
    arguments = coordinator._FrontendArguments(
        case="true",
        config=Path("/run/omarchy/config"),
        proof_runtime=Path("/run/omarchy/direct-queued-proof.py"),
        runtime_lib=Path("/run/omarchy/lib"),
        seat_socket=Path("/run/omarchy/seat.sock"),
        status=Path("/run/omarchy/status"),
    )
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "A" * 43,
    )
    nonce = bytes(range(32))

    request = coordinator._frontend_launch_request(
        arguments=arguments,
        configuration=configuration,
        listener_path=Path("/run/user/1000/leaf/notification.sock"),
        nonce=nonce,
    )
    post_bootstrap_leaf_argv = tuple(
        value.decode("ascii") for value in request.argv[7:]
    )

    parsed = coordinator._arguments(post_bootstrap_leaf_argv)

    assert isinstance(parsed, coordinator._LeafArguments)
    assert parsed.case == "true"
    assert parsed.notification == Path("/run/user/1000/leaf/notification.sock")
    assert parsed.nonce == nonce.hex()
    assert parsed.proof_runtime == Path("/run/omarchy/direct-queued-proof.py")
    assert parsed.route == "0102030405060708090a0b0c0d0e0f10"


def test_owner_precommit_loss_launches_a_guardian_that_parses_the_real_leaf_arguments() -> (
    None
):
    """Owner-loss keeps a real leaf child beneath one UID-1000 guardian launcher."""
    coordinator = _load_coordinator()
    arguments = coordinator._FrontendArguments(
        case="owner-precommit-loss",
        config=Path("/run/omarchy-privilege-lab-direct/config"),
        proof_runtime=Path("/run/omarchy-privilege-lab-direct/direct-queued-proof.py"),
        runtime_lib=Path("/run/omarchy-privilege-lab-direct/lib"),
        seat_socket=Path("/run/omarchy-privilege-lab-direct/root-seat.sock"),
        status=Path("/run/omarchy-privilege-lab-direct/frontend-status"),
    )
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "B" * 43,
    )

    request = coordinator._frontend_launch_request(
        arguments=arguments,
        configuration=configuration,
        listener_path=Path("/run/user/1000/leaf/notification.sock"),
        nonce=bytes(range(32)),
    )
    post_bootstrap_argv = tuple(value.decode("ascii") for value in request.argv[7:])

    assert post_bootstrap_argv[0] == "guardian"
    parsed = coordinator._arguments(post_bootstrap_argv)
    assert isinstance(parsed, coordinator._GuardianArguments)
    assert parsed.case == "owner-precommit-loss"
    assert parsed.notification == Path("/run/user/1000/leaf/notification.sock")
    assert parsed.route == configuration.route_id.hex()


def test_scope_console_diagnostics_bound_a_real_nonblocking_pipe_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A leaf console sample retains only its cap and never waits for a live writer."""
    coordinator = _load_coordinator()
    monkeypatch.setattr(coordinator, "_MAX_SCOPE_CONSOLE_DIAGNOSTIC_BYTES", 4)
    stdio = coordinator._ScopeStdio.create()
    try:
        assert os.write(stdio.stdout_write, b"stdout") == len(b"stdout")
        started = time.monotonic()
        stdout, stderr = stdio.sample_failure_console()
        assert time.monotonic() - started < 0.1
        assert stdout.contents == b"stdo"
        assert stdout.truncated
        assert not stdout.eof
        assert stderr.contents == b""
        assert not stderr.truncated
        assert not stderr.eof
    finally:
        stdio.close()


def test_scope_console_diagnostics_distinguish_eof_from_a_live_empty_pipe() -> None:
    """An EOF console writer is reported distinctly from a live leaf that wrote nothing."""
    coordinator = _load_coordinator()
    stdio = coordinator._ScopeStdio.create()
    try:
        assert os.write(stdio.stderr_write, b"leaf error\n") == len(b"leaf error\n")
        os.close(stdio.stderr_write)
        stdio.stderr_write = -1
        stdout, stderr = stdio.sample_failure_console()
        assert stdout.contents == b""
        assert not stdout.eof
        assert stderr.contents == b"leaf error\n"
        assert stderr.eof
    finally:
        stdio.close()


def test_frontend_failure_diagnostics_query_before_owned_cleanup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The exception path journals a pending native exit before it closes the scope."""
    coordinator = _load_coordinator()
    stdio = coordinator._ScopeStdio.create()
    events: list[str] = []

    @dataclass
    class _Scope:
        def release(self) -> None:
            raise AssertionError("the diagnostic must not release another scope")

        def query_exit(self) -> InteractiveExitRecord:
            events.append("query")
            return InteractiveExitRecord(
                route_id=bytes(range(1, 17)),
                scope_id=bytes(range(17, 33)),
                launcher_pid=1234,
                launcher_start_identity=5678,
                kind=InteractiveExitKind.RUNNING,
                code=None,
            )

        def close(self) -> None:
            events.append("scope-close")

    scope = _Scope()

    def fail_frontend_before_cleanup() -> None:
        try:
            raise RuntimeError("original frontend failure")
        except RuntimeError:
            coordinator._diagnose_frontend_failure(scope=scope, stdio=stdio)
            coordinator._run_frontend_cleanup((scope.close, stdio.close))
            raise

    with pytest.raises(RuntimeError, match="original frontend failure"):
        fail_frontend_before_cleanup()

    assert events == ["query", "scope-close"]
    diagnostic = capsys.readouterr().err
    assert "OMARCHY_PRIVILEGE_DIRECT_QUEUED_FRONTEND_DIAGNOSTIC" in diagnostic
    assert "scope_exit=pending" in diagnostic
    assert "scope_exit_pid=1234" in diagnostic


def test_frontend_failure_diagnostics_preserve_primary_when_exit_query_fails() -> None:
    """A failed diagnostic query is attached to the original frontend error, never raised."""
    coordinator = _load_coordinator()
    stdio = coordinator._ScopeStdio.create()

    @dataclass
    class _Scope:
        def release(self) -> None:
            raise AssertionError("the diagnostic must not release another scope")

        def query_exit(self) -> InteractiveExitRecord:
            raise RuntimeError("native exit query unavailable")

        def close(self) -> None:
            return None

    def fail_frontend() -> None:
        try:
            raise RuntimeError("original frontend failure")
        except RuntimeError:
            coordinator._diagnose_frontend_failure(scope=_Scope(), stdio=stdio)
            raise

    try:
        with pytest.raises(RuntimeError, match="original frontend failure") as raised:
            fail_frontend()
        assert any("exit diagnostics failed" in note for note in raised.value.__notes__)
    finally:
        stdio.close()


def test_root_phase_packet_binds_early_pipe_metadata_without_descriptors() -> None:
    """Changing a PIRA pipe number, device, or inode rejects the root barrier packet."""
    coordinator = _load_coordinator()
    packet = coordinator._root_phase_packet(
        phase="pira",
        request_id=bytes(range(1, 17)),
        route_id=bytes(range(17, 33)),
        ticket_digest=bytes(range(32)),
        leaf_pid=412,
        leaf_client_socket_inode=99,
        frontend_listener_socket_inode=100,
        launcher_pid=413,
        launcher_start_identity=414,
        scope_id=bytes(range(33, 49)),
        stdout_read_fd=41,
        stdout_pipe_device=73,
        stdout_pipe_inode=101,
        stderr_read_fd=42,
        stderr_pipe_device=73,
        stderr_pipe_inode=102,
    )

    observed = coordinator._decode_root_phase_packet(packet)

    assert observed.phase == "pira"
    assert observed.leaf_pid == 412
    assert observed.leaf_client_socket_inode == 99
    assert observed.frontend_listener_socket_inode == 100
    assert observed.scope_id == bytes(range(33, 49))
    assert (
        observed.stdout_read_fd,
        observed.stdout_pipe_device,
        observed.stdout_pipe_inode,
    ) == (41, 73, 101)
    assert (
        observed.stderr_read_fd,
        observed.stderr_pipe_device,
        observed.stderr_pipe_inode,
    ) == (42, 73, 102)
    assert b"SCM_RIGHTS" not in packet


def test_root_prepared_barrier_waits_for_both_durable_native_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root acknowledgment waits for actual PREPARED reads while F is blocked."""
    coordinator = _load_coordinator()
    request_id = bytes(range(1, 17))
    route_id = bytes(range(17, 33))

    @dataclass(frozen=True)
    class _Record:
        state: _State

    @dataclass(frozen=True)
    class _State:
        name: str

    @dataclass
    class _Observer:
        outcome_calls: int = 0
        authentication_calls: int = 0

        def observe_outcome(self, observed_request_id: bytes) -> _Record:
            assert observed_request_id == request_id
            self.outcome_calls += 1
            if self.outcome_calls == 1:
                raise FileNotFoundError
            return _Record(_State("PREPARED"))

        def observe_authentication(self, observed_request_id: bytes) -> _Record:
            assert observed_request_id == request_id
            self.authentication_calls += 1
            return _Record(_State("PREPARED"))

    observer = _Observer()
    service = object.__new__(coordinator._RootSeatService)
    service._pira = coordinator._RootPiraObservation(
        phase="pira",
        request_id=request_id,
        route_id=route_id,
        ticket_digest=bytes(range(32)),
        leaf_pid=41,
        leaf_client_socket_inode=42,
        frontend_listener_socket_inode=43,
        launcher_pid=44,
        launcher_start_identity=45,
        scope_id=bytes(range(33, 49)),
        stdout_read_fd=46,
        stdout_pipe_device=47,
        stdout_pipe_inode=48,
        stderr_read_fd=49,
        stderr_pipe_device=47,
        stderr_pipe_inode=50,
    )
    service._prepared_outcome = None
    service._direct_observer = observer

    def recapture_broker_owner(_self: object) -> None:
        return None

    monkeypatch.setattr(
        coordinator._RootSeatService, "recapture_broker_owner", recapture_broker_owner
    )
    root, frontend = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        service._serve_prepared_observation(
            root, coordinator._rpc_packet(b"DQOP\x01", (request_id, route_id))
        )
        assert coordinator._rpc_fields(
            frontend.recv(128), magic=b"DQOK\x01", count=1
        ) == (b"prepared",)
    finally:
        root.close()
        frontend.close()

    assert observer.outcome_calls == 2
    assert observer.authentication_calls == 1


def test_output_case_keeps_the_two_path_ls_contract_and_exit_two() -> None:
    """Changing either output path or treating ls's deliberate failure as success breaks proof."""
    coordinator = _load_coordinator()

    stdout, stderr, code = coordinator._expected_leaf_output("output")

    assert stdout == b"/root/omarchy-privilege-output-proof/present\n"
    assert stderr == (
        b"ls: cannot access '/root/omarchy-privilege-output-proof/absent': "
        b"No such file or directory\n"
    )
    assert code == 2


def test_frontend_status_reader_refuses_a_symlink_or_oversized_file(
    tmp_path: Path,
) -> None:
    """Root consumes only a small regular single-link status file through O_NOFOLLOW."""
    coordinator = _load_coordinator()
    target = tmp_path / "target"
    _write_frontend_status(target, _frontend_status())
    link = tmp_path / "status"
    link.symlink_to(target)

    with pytest.raises(coordinator.CoordinatorError, match="unavailable"):
        coordinator._frontend_evidence_bytes(link)

    oversized = tmp_path / "oversized"
    _write_frontend_status(
        oversized, b"x" * (coordinator._MAX_FRONTEND_EVIDENCE_BYTES + 1)
    )
    with pytest.raises(coordinator.CoordinatorError, match="unsafe"):
        coordinator._frontend_evidence_bytes(oversized)


def test_frontend_status_reader_rejects_a_mutation_after_its_fd_is_opened(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A path rewrite during the FD read cannot produce a root-accepted status."""
    coordinator = _load_coordinator()
    status = tmp_path / "status"
    _write_frontend_status(status, _frontend_status())
    original_read = coordinator.os.read
    changed = False

    def read(descriptor: int, size: int) -> bytes:
        nonlocal changed
        contents = original_read(descriptor, size)
        if not changed:
            changed = True
            _write_frontend_status(status, _frontend_status() + b"changed=1\n")
        return contents

    monkeypatch.setattr(coordinator.os, "read", read)

    with pytest.raises(
        coordinator.CoordinatorError, match="changed while root consumed"
    ):
        coordinator._frontend_evidence_bytes(status)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("leaf_peer_pid", 0),
        ("leaf_peer_pid", 99),
        ("frontend_listener_socket_inode", 0),
        ("frontend_listener_socket_inode", 99),
        ("stdout_pipe_inode", 0),
        ("stdout_pipe_inode", 99),
        ("stderr_pipe_inode", 0),
        ("stderr_pipe_inode", 99),
    ],
)
def test_root_rejects_final_frontend_leaf_or_pipe_identity_drift(
    field: str, value: int
) -> None:
    """F cannot replace root-pinned original-leaf or two-stream identities in its status."""
    coordinator = _load_coordinator()

    @dataclass(frozen=True)
    class _Leaf:
        pid: int = 41

    service = object.__new__(coordinator._RootSeatService)
    service._pira = coordinator._RootPiraObservation(
        phase="pira",
        request_id=bytes(range(1, 17)),
        route_id=bytes(range(17, 33)),
        ticket_digest=bytes(range(32)),
        leaf_pid=41,
        leaf_client_socket_inode=42,
        frontend_listener_socket_inode=43,
        launcher_pid=44,
        launcher_start_identity=45,
        scope_id=bytes(range(33, 49)),
        stdout_read_fd=46,
        stdout_pipe_device=47,
        stdout_pipe_inode=48,
        stderr_read_fd=49,
        stderr_pipe_device=47,
        stderr_pipe_inode=50,
    )
    service._leaf_identity = _Leaf()
    evidence = coordinator._FrontendEvidence(
        leaf_peer_pid=41,
        frontend_listener_socket_inode=43,
        request_id=bytes(range(1, 17)),
        terminal_code=0,
        terminal_status=3,
        native_terminal_status=3,
        stdout_pipe_inode=48,
        stderr_pipe_inode=50,
        stdout=b"",
        stderr=b"",
        stdout_sha256=hashlib.sha256(b"").hexdigest(),
        stderr_sha256=hashlib.sha256(b"").hexdigest(),
        stdout_eof=True,
        stderr_eof=True,
        target_record=b"x" * 11,
        target_signature=b"signature",
        target_signer=b"target-pin",
    )
    evidence = replace(evidence, **{field: value})

    with pytest.raises(coordinator.CoordinatorError, match="root-pinned leaf"):
        service.verify_frontend_binding(evidence)


def test_root_signer_passes_the_installed_0407_private_handle_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The helper loads a private key path, so a bare owner label must never reach it."""
    coordinator = _load_coordinator()
    observed: list[tuple[str, ...]] = []

    def run(
        arguments: tuple[str, ...], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        observed.append(arguments)
        return subprocess.CompletedProcess(arguments, 0, b"signature", b"")

    monkeypatch.setattr(coordinator.subprocess, "run", run)

    assert coordinator._approval_signature(record=b"PAP2") == b"signature"
    assert observed[0][4] == "/etc/omarchy-privilege/handles/0407"


def test_root_rechecks_the_signed_terminal_result_against_its_challenge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A terminal result with a changed nonce cannot be rescued by a valid signature."""
    coordinator = _load_coordinator()
    route_id = bytes(range(1, 17))
    request_id = bytes(range(17, 33))
    nonce = bytes(range(33, 65))
    digest = bytes(range(65, 97))
    state = TargetExecutionResult(
        operation=TargetExchangeOperation.ACTIVE_RESULT,
        outcome=TargetExecutionOutcome(
            request_id=request_id,
            route_id=route_id,
            target_preflight_nonce=nonce,
            challenge_digest=digest,
            kind=TargetOutcomeKind.EXITED,
            code=2,
        ),
    )
    record = encode_target_execution_result_record(state)
    evidence = coordinator._FrontendEvidence(
        leaf_peer_pid=17,
        frontend_listener_socket_inode=18,
        request_id=request_id,
        terminal_code=2,
        terminal_status=3,
        native_terminal_status=3,
        stdout_pipe_inode=19,
        stderr_pipe_inode=20,
        stdout=b"present\n",
        stderr=b"missing\n",
        stdout_sha256=hashlib.sha256(b"present\n").hexdigest(),
        stderr_sha256=hashlib.sha256(b"missing\n").hexdigest(),
        stdout_eof=True,
        stderr_eof=True,
        target_record=record,
        target_signature=b"signature",
        target_signer=b"target-pin",
    )
    configuration = coordinator.PublicRouteConfiguration(
        route_id=route_id,
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-pin"),
        target_broker_pin=PublicKey(b"target-pin"),
        selected_key_fingerprint="SHA256:" + "D" * 43,
    )

    class _Verifier:
        def verify_result(
            self, _result: SignedTargetExecutionResult, **_kwargs: object
        ) -> bool:
            return True

    monkeypatch.setattr(coordinator, "NativeTargetExchangeSignatureVerifier", _Verifier)
    binding = coordinator._TargetChallengeBinding(
        request_id=request_id,
        route_id=route_id,
        target_preflight_nonce=nonce,
        challenge_digest=digest,
    )

    coordinator._verify_frontend_terminal_result(
        evidence=evidence, configuration=configuration, challenge=binding
    )
    changed_nonce = coordinator._TargetChallengeBinding(
        request_id=request_id,
        route_id=route_id,
        target_preflight_nonce=bytes(reversed(nonce)),
        challenge_digest=digest,
    )
    with pytest.raises(
        coordinator.CoordinatorError, match="changed the root challenge"
    ):
        coordinator._verify_frontend_terminal_result(
            evidence=evidence, configuration=configuration, challenge=changed_nonce
        )


def test_pinned_polkit_cleanup_resumes_by_pidfd_before_identity_check_or_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A capture failure cannot leave the pinned daemon stopped when validation also fails."""
    coordinator = _load_coordinator()
    events: list[str] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int = 41
        pidfd: int = 71

    class _Observer:
        def require_process_unchanged(self, _process: _Process) -> None:
            events.append("validate")
            raise RuntimeError("identity drift")

        def close_process_identity(self, _process: _Process) -> None:
            events.append("close")

    def resume(pidfd: int, signal_number: int) -> None:
        assert (pidfd, signal_number) == (71, coordinator.signal.SIGCONT)
        events.append("resume")

    monkeypatch.setattr(coordinator.signal, "pidfd_send_signal", resume)
    primary = RuntimeError("raw authentication read failed")

    returned = coordinator._resume_pinned_polkit(_Observer(), _Process(), primary)

    assert returned is primary
    assert events == ["resume", "validate", "close"]
    assert any("identity drift" in note for note in primary.__notes__)


def test_stopped_pidfd_observation_requires_an_actual_stopped_owned_process() -> None:
    """The fault barrier observes T/t after SIGSTOP instead of trusting signal enqueueing."""
    coordinator = _load_coordinator()
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    pidfd = os.pidfd_open(child.pid)
    events: list[str] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int

    class _Observer:
        def require_process_unchanged(self, process: _Process) -> None:
            assert process.pid == child.pid
            events.append("identity")

    try:
        process = _Process(
            pid=child.pid,
            pidfd=pidfd,
            start_time=coordinator._RootSeatService._process_start(child.pid),
        )
        coordinator.signal.pidfd_send_signal(pidfd, coordinator.signal.SIGSTOP)

        observed = coordinator._observe_stopped_pinned_process(
            _Observer(), process, label="test child"
        )

        assert observed.pid == child.pid
        assert observed.start_identity == process.start_time
        assert observed.state in ("T", "t")
        assert observed.captured_monotonic_ns > 0
        assert events
    finally:
        coordinator.signal.pidfd_send_signal(pidfd, coordinator.signal.SIGCONT)
        child.terminate()
        child.wait(timeout=5)
        os.close(pidfd)


def test_authentication_capture_kills_only_the_pinned_frontend_while_polkit_is_stopped(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """AUTHENTICATING triggers the negative fault before the pinned daemon resumes."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    polkit = subprocess.Popen(("/usr/bin/sleep", "10"))
    leaf = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    polkit_pidfd = os.pidfd_open(polkit.pid)
    leaf_pidfd = os.pidfd_open(leaf.pid)
    events: list[int] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int = 1
        executable_inode: int = 2
        executable_sha256: str = "a" * 64
        real_uid: int = 1_000
        effective_uid: int = 1_000

    @dataclass(frozen=True)
    class _Authentication:
        state: object

    class _Observer:
        def observe_process_identity(self, pid: int) -> _Process:
            assert pid == polkit.pid
            return pinned_polkit

        def require_process_unchanged(self, process: _Process) -> None:
            assert process.pid in (polkit.pid, leaf.pid)

        def close_process_identity(self, _process: _Process) -> None:
            return None

    class _DirectObserver:
        def observe_authentication(self, _request_id: bytes) -> _Authentication:
            return _Authentication(
                state=type("State", (), {"name": "AUTHENTICATING"})()
            )

    pinned_polkit = _Process(
        pid=polkit.pid,
        pidfd=polkit_pidfd,
        start_time=coordinator._RootSeatService._process_start(polkit.pid),
    )
    pinned_leaf = _Process(
        pid=leaf.pid,
        pidfd=leaf_pidfd,
        start_time=coordinator._RootSeatService._process_start(leaf.pid),
    )
    service = coordinator._RootSeatService(
        assets=object(),
        configuration=object(),
        runtime=tmp_path,
        broker_observer=_Observer(),
        broker_evidence=object(),
        direct_observer=_DirectObserver(),
        frontend_precommit_loss=True,
    )
    service._frontend_pid = frontend.pid
    service._frontend_start = coordinator._RootSeatService._process_start(frontend.pid)
    service._frontend_pidfd = frontend_pidfd
    service._leaf_identity = pinned_leaf
    original_signal = coordinator.signal.pidfd_send_signal

    def record_signal(pidfd: int, signal_number: int) -> None:
        events.append(signal_number)
        original_signal(pidfd, signal_number)

    def polkit_main_pid(_name: str) -> int:
        return polkit.pid

    monkeypatch.setattr(coordinator, "_systemd_main_pid", polkit_main_pid)
    monkeypatch.setattr(coordinator.signal, "pidfd_send_signal", record_signal)
    try:
        service._arm_authentication_capture(bytes(range(1, 17)))
        thread = service._authentication_thread
        assert thread is not None
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert frontend.wait(timeout=5) == -coordinator.signal.SIGKILL
        assert leaf.poll() is None
        assert service._frontend_precommit_fault is not None
        assert service._frontend_precommit_fault.polkit_before_approval.state in (
            "T",
            "t",
        )
        assert events == [
            coordinator.signal.SIGSTOP,
            coordinator.signal.SIGKILL,
            coordinator.signal.SIGCONT,
        ]
    finally:
        for child, pidfd in (
            (frontend, frontend_pidfd),
            (polkit, polkit_pidfd),
            (leaf, leaf_pidfd),
        ):
            if child.poll() is None:
                coordinator.signal.pidfd_send_signal(pidfd, coordinator.signal.SIGCONT)
                child.terminate()
                child.wait(timeout=5)
        service._frontend_pidfd = None
        os.close(frontend_pidfd)
        os.close(polkit_pidfd)
        os.close(leaf_pidfd)


def test_dead_frontend_route_cleanup_requires_the_exact_closed_lease_reply() -> None:
    """Root rejects a child status that changes route, selected key, or zero TTL."""
    coordinator = _load_coordinator()
    route_id = bytes(range(1, 17))
    selected_key = b"SHA256:fixed-selected-key"
    status = (
        b"route_id=0102030405060708090a0b0c0d0e0f10\n"
        b"selected_key_base64=U0hBMjU2OmZpeGVkLXNlbGVjdGVkLWtleQ==\n"
        b"remaining_lifetime_ns=0\n"
    )

    observed = coordinator._parse_dead_frontend_route_cleanup(
        status,
        expected_route_id=route_id,
        expected_selected_key=selected_key,
    )

    assert observed.route_id == route_id
    assert observed.selected_key == selected_key
    assert observed.remaining_lifetime_ns == 0
    with pytest.raises(coordinator.CoordinatorError, match="closed lease"):
        coordinator._parse_dead_frontend_route_cleanup(
            status.replace(b"remaining_lifetime_ns=0", b"remaining_lifetime_ns=1"),
            expected_route_id=route_id,
            expected_selected_key=selected_key,
        )


def test_owner_precommit_frontend_evidence_requires_a_canonical_denied_notstarted_record(
    tmp_path: Path,
) -> None:
    """Root rejects a changed F refusal before it can be joined to native cancellation."""
    coordinator = _load_coordinator()
    path = tmp_path / "frontend-status"
    path.write_bytes(
        b"request_id=0102030405060708090a0b0c0d0e0f10\n"
        b"route_id=1112131415161718191a1b1c1d1e1f20\n"
        b"refusal_error=DENIED\n"
        b"target_record_base64=dGFyZ2V0LXJlY29yZC0x\n"
        b"target_signature_base64=c2lnbmF0dXJl\n"
        b"target_signer_base64=c2lnbmVy\n"
    )
    path.chmod(0o600)

    observed = coordinator._owner_precommit_frontend_evidence(path)

    assert observed.request_id == bytes(range(1, 17))
    assert observed.route_id == bytes(range(17, 33))
    assert observed.refusal_error == "DENIED"
    path.write_bytes(
        path.read_bytes().replace(b"refusal_error=DENIED", b"refusal_error=CANCELLED")
    )
    with pytest.raises(coordinator.CoordinatorError, match="unsafe"):
        coordinator._owner_precommit_frontend_evidence(path)


def test_owner_precommit_fault_kills_only_the_pinned_leaf_while_frontend_and_guardian_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Owner loss must not replace the live frontend or S2 guardian with a stand-in."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    guardian = subprocess.Popen(
        (
            "/usr/bin/python3",
            "-c",
            (
                "import signal,subprocess,sys;"
                "child=subprocess.Popen(('/usr/bin/sleep','10'));"
                "print(child.pid,flush=True);signal.pause()"
            ),
        ),
        stdout=subprocess.PIPE,
        text=True,
    )
    if guardian.stdout is None:
        pytest.fail("guardian child PID pipe is unavailable")
    leaf_pid = int(guardian.stdout.readline())
    polkit = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    guardian_pidfd = os.pidfd_open(guardian.pid)
    leaf_pidfd = os.pidfd_open(leaf_pid)
    polkit_pidfd = os.pidfd_open(polkit.pid)
    events: list[tuple[int, int]] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int = 1
        executable_inode: int = 2
        executable_sha256: str = "a" * 64
        real_uid: int = 1_000
        effective_uid: int = 1_000

    @dataclass(frozen=True)
    class _Authentication:
        state: object

    class _Observer:
        def observe_process_identity(self, pid: int) -> _Process:
            assert pid == polkit.pid
            return pinned_polkit

        def require_process_unchanged(self, process: _Process) -> None:
            assert process.pid in (frontend.pid, guardian.pid, leaf_pid, polkit.pid)

        def close_process_identity(self, _process: _Process) -> None:
            return None

    class _DirectObserver:
        def observe_authentication(self, _request_id: bytes) -> _Authentication:
            return _Authentication(
                state=type("State", (), {"name": "AUTHENTICATING"})()
            )

    pinned_frontend = _Process(
        pid=frontend.pid,
        pidfd=frontend_pidfd,
        start_time=coordinator._RootSeatService._process_start(frontend.pid),
    )
    pinned_guardian = _Process(
        pid=guardian.pid,
        pidfd=guardian_pidfd,
        start_time=coordinator._RootSeatService._process_start(guardian.pid),
    )
    pinned_leaf = _Process(
        pid=leaf_pid,
        pidfd=leaf_pidfd,
        start_time=coordinator._RootSeatService._process_start(leaf_pid),
    )
    pinned_polkit = _Process(
        pid=polkit.pid,
        pidfd=polkit_pidfd,
        start_time=coordinator._RootSeatService._process_start(polkit.pid),
    )
    service = coordinator._RootSeatService(
        assets=object(),
        configuration=object(),
        runtime=tmp_path,
        broker_observer=_Observer(),
        broker_evidence=object(),
        direct_observer=_DirectObserver(),
        owner_precommit_loss=True,
    )
    service._frontend_pid = pinned_frontend.pid
    service._frontend_start = pinned_frontend.start_time
    service._frontend_pidfd = pinned_frontend.pidfd
    service._leaf_identity = pinned_leaf
    service._launcher_identity = pinned_guardian
    original_signal = coordinator.signal.pidfd_send_signal

    def record_signal(pidfd: int, signal_number: int) -> None:
        events.append((pidfd, signal_number))
        original_signal(pidfd, signal_number)

    def polkit_main_pid(name: str) -> int:
        assert name == "polkit.service"
        return polkit.pid

    monkeypatch.setattr(coordinator, "_systemd_main_pid", polkit_main_pid)
    monkeypatch.setattr(coordinator.signal, "pidfd_send_signal", record_signal)
    try:
        service._arm_authentication_capture(bytes(range(1, 17)))
        thread = service._authentication_thread
        assert thread is not None
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert service._authentication_error is None
        deadline = time.monotonic() + 5
        while not coordinator._pidfd_has_exited(leaf_pidfd):
            if time.monotonic() >= deadline:
                pytest.fail("pinned leaf did not exit after root SIGKILL")
            time.sleep(0.01)
        assert coordinator._pidfd_has_exited(leaf_pidfd)
        assert frontend.poll() is None
        assert guardian.poll() is None
        assert service._owner_precommit_fault is not None
        assert service._owner_precommit_fault.original_leaf_pid == leaf_pid
        assert service._owner_precommit_fault.scope_guardian_pid == guardian.pid
        assert service._owner_precommit_fault.original_leaf_parent_pid == guardian.pid
        assert events == [
            (polkit_pidfd, coordinator.signal.SIGSTOP),
            (leaf_pidfd, coordinator.signal.SIGKILL),
            (polkit_pidfd, coordinator.signal.SIGCONT),
        ]
    finally:
        for child, pidfd in (
            (frontend, frontend_pidfd),
            (guardian, guardian_pidfd),
            (polkit, polkit_pidfd),
        ):
            if child.poll() is None:
                coordinator.signal.pidfd_send_signal(pidfd, coordinator.signal.SIGCONT)
                child.terminate()
                child.wait(timeout=5)
        service._frontend_pidfd = None
        os.close(frontend_pidfd)
        os.close(guardian_pidfd)
        os.close(leaf_pidfd)
        os.close(polkit_pidfd)


def test_owner_precommit_fault_rejects_a_pinned_leaf_that_is_guardian_sibling(
    tmp_path: Path,
) -> None:
    """A same-S2 sibling cannot stand in for the guardian's original leaf child."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    guardian = subprocess.Popen(("/usr/bin/sleep", "10"))
    leaf = subprocess.Popen(("/usr/bin/sleep", "10"))
    polkit = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    guardian_pidfd = os.pidfd_open(guardian.pid)
    leaf_pidfd = os.pidfd_open(leaf.pid)
    polkit_pidfd = os.pidfd_open(polkit.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int = 1
        executable_inode: int = 2
        executable_sha256: str = "a" * 64
        real_uid: int = 1_000
        effective_uid: int = 1_000

    class _Observer:
        def require_process_unchanged(self, process: _Process) -> None:
            assert process.pid in (frontend.pid, guardian.pid, leaf.pid, polkit.pid)

    frontend_identity = _Process(
        pid=frontend.pid,
        pidfd=frontend_pidfd,
        start_time=coordinator._RootSeatService._process_start(frontend.pid),
    )
    guardian_identity = _Process(
        pid=guardian.pid,
        pidfd=guardian_pidfd,
        start_time=coordinator._RootSeatService._process_start(guardian.pid),
    )
    leaf_identity = _Process(
        pid=leaf.pid,
        pidfd=leaf_pidfd,
        start_time=coordinator._RootSeatService._process_start(leaf.pid),
    )
    polkit_identity = _Process(
        pid=polkit.pid,
        pidfd=polkit_pidfd,
        start_time=coordinator._RootSeatService._process_start(polkit.pid),
    )
    service = coordinator._RootSeatService(
        assets=object(),
        configuration=object(),
        runtime=tmp_path,
        broker_observer=_Observer(),
        broker_evidence=object(),
        direct_observer=object(),
        owner_precommit_loss=True,
    )
    service._frontend_pid = frontend_identity.pid
    service._frontend_start = frontend_identity.start_time
    service._frontend_pidfd = frontend_identity.pidfd
    service._leaf_identity = leaf_identity
    service._launcher_identity = guardian_identity
    stopped = coordinator._StoppedProcessObservation(
        pid=polkit_identity.pid,
        start_identity=polkit_identity.start_time,
        state="T",
        captured_monotonic_ns=1,
    )
    try:
        with pytest.raises(
            coordinator.CoordinatorError,
            match="not the guardian child",
        ):
            service._kill_pinned_original_leaf_before_commit(
                polkit=polkit_identity,
                stopped_before_approval=stopped,
            )
        assert leaf.poll() is None
    finally:
        for child, pidfd in (
            (frontend, frontend_pidfd),
            (guardian, guardian_pidfd),
            (leaf, leaf_pidfd),
            (polkit, polkit_pidfd),
        ):
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
            os.close(pidfd)
        service._frontend_pidfd = None


def test_original_scope_cleanup_uses_one_retained_pidfd_for_duplicate_identity() -> (
    None
):
    """Post-settlement cleanup targets one exact child even when leaf and launcher coincide."""
    coordinator = _load_coordinator()
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    pidfd = os.pidfd_open(child.pid)
    calls: list[int] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int

    class _Observer:
        def require_process_unchanged(self, process: _Process) -> None:
            calls.append(process.pid)

    try:
        identity = _Process(
            pid=child.pid,
            pidfd=pidfd,
            start_time=coordinator._RootSeatService._process_start(child.pid),
        )

        cleaned = coordinator._cleanup_pinned_original_processes(
            _Observer(), (identity, identity)
        )

        assert child.wait(timeout=5) == -coordinator.signal.SIGTERM
        assert calls == [child.pid]
        assert [entry.action for entry in cleaned] == ["sigterm-exited"]
        assert cleaned[0].pid == child.pid
        assert cleaned[0].start_identity == identity.start_time
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(pidfd)


def test_owner_precommit_cleanup_stops_the_retained_guardian_after_settlement(
    tmp_path: Path,
) -> None:
    """Only verified owner loss authorizes root to stop the live S2 guardian."""
    coordinator = _load_coordinator()
    guardian = subprocess.Popen(("/usr/bin/sleep", "10"))
    guardian_pidfd = os.pidfd_open(guardian.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int

    class _Observer:
        def require_process_unchanged(self, process: _Process) -> None:
            assert process.pid == guardian.pid

        def close_process_identity(self, _process: _Process) -> None:
            return None

    try:
        identity = _Process(
            pid=guardian.pid,
            pidfd=guardian_pidfd,
            start_time=coordinator._RootSeatService._process_start(guardian.pid),
        )
        stopped = coordinator._StoppedProcessObservation(
            pid=17,
            start_identity=18,
            state="T",
            captured_monotonic_ns=19,
        )
        service = coordinator._RootSeatService(
            assets=object(),
            configuration=object(),
            runtime=tmp_path,
            broker_observer=_Observer(),
            broker_evidence=object(),
            direct_observer=object(),
            owner_precommit_loss=True,
        )
        service._leaf_identity = identity
        service._launcher_identity = identity
        service._owner_precommit_fault = coordinator._OwnerPrecommitFault(
            polkit_before_approval=stopped,
            polkit_at_leaf_kill=stopped,
            frontend_pid=20,
            frontend_start_identity=21,
            scope_guardian_pid=identity.pid,
            scope_guardian_start_identity=identity.start_time,
            original_leaf_pid=22,
            original_leaf_start_identity=23,
            original_leaf_parent_pid=identity.pid,
            killed_monotonic_ns=24,
        )
        service._precommit_loss_settlement_verified = True

        cleanup = service.cleanup_precommit_original_scope()

        assert guardian.wait(timeout=5) == -coordinator.signal.SIGTERM
        assert [entry.pid for entry in cleanup] == [guardian.pid]
        assert [entry.action for entry in cleanup] == ["sigterm-exited"]
    finally:
        if guardian.poll() is None:
            guardian.terminate()
            guardian.wait(timeout=5)
        os.close(guardian_pidfd)


def test_original_scope_cleanup_refuses_before_precommit_settlement_verifies(
    tmp_path: Path,
) -> None:
    """A frontend fault alone cannot authorize stopping retained original-scope children."""
    coordinator = _load_coordinator()
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    pidfd = os.pidfd_open(child.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int

    class _Observer:
        def close_process_identity(self, _process: _Process) -> None:
            return None

    try:
        identity = _Process(
            pid=child.pid,
            pidfd=pidfd,
            start_time=coordinator._RootSeatService._process_start(child.pid),
        )
        stopped = coordinator._StoppedProcessObservation(
            pid=17,
            start_identity=18,
            state="T",
            captured_monotonic_ns=19,
        )
        service = coordinator._RootSeatService(
            assets=object(),
            configuration=object(),
            runtime=tmp_path,
            broker_observer=_Observer(),
            broker_evidence=object(),
            direct_observer=object(),
            frontend_precommit_loss=True,
        )
        service._leaf_identity = identity
        service._frontend_precommit_fault = coordinator._FrontendPrecommitFault(
            polkit_before_approval=stopped,
            polkit_at_frontend_kill=stopped,
            frontend_pid=20,
            frontend_start_identity=21,
            original_leaf_pid=identity.pid,
            original_leaf_start_identity=identity.start_time,
            killed_monotonic_ns=22,
        )

        with pytest.raises(coordinator.CoordinatorError, match="settlement"):
            service.cleanup_precommit_original_scope()

        assert child.poll() is None
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(pidfd)


def test_postcommit_scope_cleanup_requires_verified_terminal_settlement(
    tmp_path: Path,
) -> None:
    """A frontend fault alone never authorizes cleanup of the original S2."""
    coordinator = _load_coordinator()
    service = object.__new__(coordinator._RootSeatService)
    service._frontend_postcommit_fault = object()
    service._postcommit_loss_settlement_verified = False
    service._leaf_identity = None
    service._launcher_identity = None
    service._broker_observer = object()
    service._path = tmp_path / "root-seat.sock"

    with pytest.raises(coordinator.CoordinatorError, match="settlement"):
        service.cleanup_postcommit_original_scope()


def test_root_public_runtime_creation_survives_a_restrictive_umask(
    tmp_path: Path,
) -> None:
    """A root proof runtime owns directory creation once and restores its public traversal mode."""
    coordinator = _load_coordinator()
    configuration = coordinator.PublicRouteConfiguration(
        route_id=bytes(range(1, 17)),
        requester_identity=b"main",
        target_identity=b"main",
        requester_broker_pin=PublicKey(b"requester-broker-pin"),
        target_broker_pin=PublicKey(b"target-broker-pin"),
        selected_key_fingerprint="SHA256:" + "C" * 43,
    )
    runtime = tmp_path / "runtime"
    old_umask = os.umask(0o077)
    try:
        path = coordinator._write_public_configuration(
            directory=runtime, configuration=configuration
        )
    finally:
        os.umask(old_umask)

    assert path.is_file()
    assert runtime.stat().st_mode & 0o777 == 0o711
    assert path.stat().st_mode & 0o777 == 0o644
    assert path.read_bytes() == coordinator._public_configuration_document(
        configuration
    )


def test_root_service_close_releases_a_pending_real_unix_accept(tmp_path: Path) -> None:
    """Closing before frontend connect leaves no blocked non-daemon service thread."""
    coordinator = _load_coordinator()
    service = coordinator._RootSeatService(
        assets=object(),
        configuration=object(),
        runtime=tmp_path,
        broker_observer=object(),
        broker_evidence=object(),
        direct_observer=object(),
    )
    service.start()
    thread = threading.Thread(target=service.serve_once)
    thread.start()
    service.close()
    thread.join(timeout=1)
    assert not thread.is_alive()
    service.require_service_healthy()


def test_root_service_does_not_publish_a_socket_accepted_during_close(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """An accepted real socket cannot become teardown-owned after close has begun."""
    coordinator = _load_coordinator()
    service = coordinator._RootSeatService(
        assets=object(),
        configuration=object(),
        runtime=tmp_path,
        broker_observer=object(),
        broker_evidence=object(),
        direct_observer=object(),
    )
    service.start()
    service.pin_frontend(os.getpid())
    publish_entered = threading.Event()
    release_publish = threading.Event()
    original_publish = service._publish_accepted_connection

    def publish_after_close(connected: socket.socket) -> bool:
        publish_entered.set()
        assert release_publish.wait(timeout=1)
        return original_publish(connected)

    monkeypatch.setattr(service, "_publish_accepted_connection", publish_after_close)
    server = threading.Thread(target=service.serve_once)
    server.start()
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    try:
        client.connect(os.fspath(tmp_path / "root-seat.sock"))
        assert publish_entered.wait(timeout=1)
        closer = threading.Thread(target=service.close)
        closer.start()
        closer.join(timeout=1)
        assert not closer.is_alive()
        release_publish.set()
        server.join(timeout=1)
        assert not server.is_alive()
        service.require_service_healthy()
    finally:
        release_publish.set()
        client.close()
        service.close()
        server.join(timeout=1)


def test_capture_thread_start_failure_resumes_and_closes_the_pinned_polkit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A thread-start failure cannot strand the daemon stopped after pidfd STOP."""
    coordinator = _load_coordinator()
    events: list[str] = []

    @dataclass(frozen=True)
    class _Process:
        pid: int = 41
        pidfd: int = 71

    class _Observer:
        def require_process_unchanged(self, _process: _Process) -> None:
            events.append("validate")

        def close_process_identity(self, _process: _Process) -> None:
            events.append("close")

    class _Thread:
        def start(self) -> None:
            raise RuntimeError("thread start failed")

    def resume(_pidfd: int, _signal: int) -> None:
        events.append("resume")

    monkeypatch.setattr(coordinator.signal, "pidfd_send_signal", resume)
    with pytest.raises(RuntimeError, match="thread start failed"):
        coordinator._start_capture_thread(_Thread(), _Observer(), _Process())
    assert events == ["resume", "validate", "close"]


def test_frozen_candidate_broker_hash_requires_the_native_broker_role(
    tmp_path: Path,
) -> None:
    """A process-derived hash cannot replace the frozen candidate's native Broker pin."""
    coordinator = _load_coordinator()
    manifest = tmp_path / "manifest.json"
    document: dict[str, object] = {
        "version": 1,
        "state": "inactive-unavailable",
        "proof_provider": False,
        "required_local_inputs": [],
        "unavailable_roles": [],
        "artifacts": {
            "native_broker": {
                "path": "native/privilege-broker",
                "sha256": "a" * 64,
                "payload": "root",
                "owner": "root",
                "mode": 0o700,
            }
        },
    }
    manifest.write_text(json.dumps(document, separators=(",", ":")), encoding="ascii")

    assert coordinator._frozen_broker_sha256(manifest) == "a" * 64
    document["artifacts"] = {}
    manifest.write_text(json.dumps(document, separators=(",", ":")), encoding="ascii")
    with pytest.raises(coordinator.CoordinatorError, match="native Broker"):
        coordinator._frozen_broker_sha256(manifest)


def test_public_route_configuration_selects_only_main_main_laptop_0407() -> None:
    """The frontend receives public facts from the one frozen topology only."""
    coordinator = _load_coordinator()
    main = MachineEnrollment("main", "omarchy-main", PublicKey(b"main-broker-pin"))
    laptop = MachineEnrollment(
        "laptop", "omarchy-legion-laptop", PublicKey(b"laptop-broker-pin")
    )
    public_key, fingerprint = _security_key(7)
    key = KeyEnrollment(fingerprint, "0407", public_key)
    route = RouteEnrollment(
        route_id=bytes(range(1, 17)),
        requester="main",
        target="main",
        seat="laptop",
        allowed_fingerprints=(key.fingerprint,),
        address="127.0.0.1",
        port=22,
        host_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREHOSTKEY main",
        identity_files={key.fingerprint: Path("/home/ntw/.ssh/id_ed25519_sk_ntw_0407")},
    )
    enrollment = PrivilegeEnrollment(
        machines={"main": main, "laptop": laptop},
        keys={key.fingerprint: key},
        routes={("main", "main", "laptop"): route},
        local_machine="main",
    )

    configuration = coordinator.public_route_configuration(enrollment)

    assert configuration.route_id == route.route_id
    assert configuration.requester_broker_pin == main.broker_public_key
    assert configuration.target_broker_pin == main.broker_public_key
    assert configuration.selected_key_fingerprint == key.fingerprint


def test_confirmed_target_result_precedes_freshness_pump_shutdown() -> None:
    """The target gets one returned approval before the frontend stops freshness."""
    coordinator = _load_coordinator()
    events: list[str] = []
    approval = object()
    result = object()
    operation = _ApprovalOperation(events, approval)
    target = _Target(events, result)

    returned = coordinator.commit_target_after_approval(
        operation=operation, target=target
    )

    assert returned is result
    assert target.approvals == [approval]
    assert events == [
        "approve",
        "freshness-check",
        "target-approve",
        "finish-after-target",
    ]


def test_frontend_composes_existing_preparation_seam_before_target_commit() -> None:
    """The coordinator uses the leaf module's one-shot preparation seam unchanged."""
    coordinator = _load_coordinator()
    events: list[str] = []
    operation = _ApprovalOperation(events, object())
    target = _Target(events, object())
    boundary = _DirectProofBoundary(events, operation)

    result = coordinator.run_prepared_frontend_approval(
        proof_boundary=boundary,
        controller=object(),
        session=object(),
        target=target,
        after_prepare=object(),
    )

    assert result is target.result
    assert events == [
        "prepare-then-open-seat",
        "approve",
        "freshness-check",
        "target-approve",
        "finish-after-target",
    ]


@pytest.mark.parametrize(
    ("arguments", "valid_hash", "accepted"),
    [(("10",), True, True), (("9",), True, False), (("10",), False, False)],
)
def test_committed_child_requires_exact_sleep_ten_argv(
    arguments: tuple[str, ...], valid_hash: bool, accepted: bool
) -> None:
    """The post-commit witness accepts only the requested root sleep invocation."""
    coordinator = _load_coordinator()
    child = subprocess.Popen(("/usr/bin/sleep", *arguments))
    pidfd = os.pidfd_open(child.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int
        executable_inode: int
        executable_sha256: str = "a" * 64
        real_uid: int = 0
        effective_uid: int = 0

    expected = Path("/usr/bin/sleep").stat()
    sleep_hash = hashlib.sha256(Path("/usr/bin/sleep").read_bytes()).hexdigest()
    identity = _Process(
        pid=child.pid,
        pidfd=pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
        executable_device=expected.st_dev,
        executable_inode=expected.st_ino,
        executable_sha256=sleep_hash if valid_hash else "b" * 64,
    )
    try:
        if accepted:
            coordinator._require_exact_sleep_child(identity)
        else:
            with pytest.raises(
                coordinator.CoordinatorError, match="exact root sleep 10"
            ):
                coordinator._require_exact_sleep_child(identity)
    finally:
        child.terminate()
        child.wait(timeout=5)
        os.close(pidfd)


def test_postcommit_transition_accepts_only_expected_executables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Held and pkexec phases require exact executable identity and UID."""
    coordinator = _load_coordinator()
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    pidfd = os.pidfd_open(child.pid)
    details = Path("/usr/bin/sleep").stat()
    sleep_hash = hashlib.sha256(Path("/usr/bin/sleep").read_bytes()).hexdigest()

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int
        executable_inode: int
        executable_sha256: str
        real_uid: int
        effective_uid: int

    identity = _Process(
        pid=child.pid,
        pidfd=pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
        executable_device=details.st_dev,
        executable_inode=details.st_ino,
        executable_sha256=sleep_hash,
        real_uid=1_000,
        effective_uid=1_000,
    )
    broker = replace(identity, real_uid=0, effective_uid=0)
    try:
        monkeypatch.setattr(coordinator, "_INSTALLED_BROKER", Path("/usr/bin/sleep"))
        monkeypatch.setattr(coordinator, "_PKEXEC", Path("/usr/bin/sleep"))
        assert coordinator._is_expected_held_child(identity, broker)
        assert coordinator._is_expected_held_child(
            replace(identity, effective_uid=0), broker
        )
        assert coordinator._is_expected_held_child(broker, broker)
        assert not coordinator._is_expected_held_child(
            replace(identity, executable_sha256="b" * 64), broker
        )
        assert not coordinator._is_expected_held_child(
            replace(identity, executable_inode=details.st_ino + 1), broker
        )
        assert not coordinator._is_expected_held_child(
            replace(identity, real_uid=42), broker
        )
        assert coordinator._is_expected_pkexec_transition_child(
            replace(identity, effective_uid=0)
        )
        assert coordinator._is_expected_pkexec_transition_child(identity)
        assert coordinator._is_expected_pkexec_transition_child(broker)
        assert not coordinator._is_expected_pkexec_transition_child(
            replace(identity, executable_sha256="b" * 64)
        )
    finally:
        child.terminate()
        child.wait(timeout=5)
        os.close(pidfd)


def test_postcommit_leaf_invocation_uses_exact_inspected_sleep_ten(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The original S2 leaf requests the reviewed sleep command and argument only."""
    coordinator = _load_coordinator()
    inspected_commands: list[tuple[str, ...]] = []

    class _Invocation:
        values: dict[str, object]

        def __init__(self, **values: object) -> None:
            self.values = values

    def inspect(command: tuple[str, ...], **_values: object) -> SimpleNamespace:
        inspected_commands.append(command)
        return SimpleNamespace(returncode=0, stdout=b"identity", stderr=b"")

    def decode_executable_inspection(
        _contents: bytes, *, expected_path: bytes
    ) -> bytes:
        assert expected_path == b"/usr/bin/sleep"
        return b"identity"

    monkeypatch.setitem(
        sys.modules,
        "privilege_invocation",
        SimpleNamespace(decode_executable_inspection=decode_executable_inspection),
    )
    monkeypatch.setitem(
        sys.modules, "privilege_protocol", SimpleNamespace(Invocation=_Invocation)
    )
    monkeypatch.setattr(coordinator.subprocess, "run", inspect)

    invocation = coordinator._leaf_invocation("frontend-postcommit-loss")

    assert inspected_commands == [
        (os.fspath(coordinator._INVOCATION_INSPECTOR), "/usr/bin/sleep")
    ]
    assert invocation.values["argv"] == (b"/usr/bin/sleep", b"10")
    assert invocation.values["executable_path"] == b"/usr/bin/sleep"


@pytest.mark.parametrize("failure", ["missing", "wrong-uid", "dead"])
def test_postcommit_fault_refuses_unpinned_or_invalid_child_before_killing_frontend(
    tmp_path: Path, failure: str
) -> None:
    """Root cannot kill F until a live root-owned committed sleep child is pinned."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    child_pidfd = os.pidfd_open(child.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int
        executable_inode: int
        executable_sha256: str = "a" * 64
        real_uid: int = 0
        effective_uid: int = 0

    class _Observer:
        def observe_process_identity(self, _pid: int) -> _Process:
            return child_identity

        def require_process_unchanged(self, _identity: _Process) -> None:
            return None

        def close_process_identity(self, _identity: _Process) -> None:
            return None

    expected = Path("/usr/bin/sleep").stat()
    child_identity = _Process(
        pid=child.pid,
        pidfd=child_pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
        executable_device=expected.st_dev,
        executable_inode=expected.st_ino,
        real_uid=1_000 if failure == "wrong-uid" else 0,
        effective_uid=1_000 if failure == "wrong-uid" else 0,
    )
    service = object.__new__(coordinator._RootSeatService)
    service._frontend_pid = frontend.pid
    service._frontend_start = coordinator._RootSeatService._process_start(frontend.pid)
    service._frontend_pidfd = frontend_pidfd
    service._broker_observer = _Observer()
    service._broker_evidence = type("Broker", (), {"identity": child_identity})()
    if failure == "dead":
        child.terminate()
        child.wait(timeout=5)
    committed_child = None if failure == "missing" else child_identity
    observed_child = (
        None
        if committed_child is None
        else type(
            "CommittedChild",
            (),
            {"pid": committed_child.pid, "start_identity": committed_child.start_time},
        )()
    )
    outcome = type("Outcome", (), {"committed_child": observed_child})()
    try:
        with pytest.raises(coordinator.CoordinatorError):
            service._kill_pinned_frontend_after_commit(outcome)
        assert frontend.poll() is None
    finally:
        if frontend.poll() is None:
            frontend.terminate()
            frontend.wait(timeout=5)
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(frontend_pidfd)
        os.close(child_pidfd)


@pytest.mark.parametrize("phase", ["held", "pkexec", "already-final"])
def test_postcommit_fault_kills_frontend_only_after_live_committed_child(
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    """The accepted fault leaves the pinned sleep child live on both sides of F death."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    child_pidfd = os.pidfd_open(child.pid)
    preexec_pidfd = os.pidfd_open(child.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int
        executable_inode: int
        executable_sha256: str
        real_uid: int = 0
        effective_uid: int = 0

    expected = Path("/usr/bin/sleep").stat()
    sleep_hash = hashlib.sha256(Path("/usr/bin/sleep").read_bytes()).hexdigest()
    child_identity = _Process(
        pid=child.pid,
        pidfd=child_pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
        executable_device=expected.st_dev,
        executable_inode=expected.st_ino,
        executable_sha256=sleep_hash,
    )
    preexec_identity = replace(
        child_identity,
        pidfd=preexec_pidfd,
        real_uid=1_000,
        effective_uid=1_000,
    )
    pkexec_identity = replace(preexec_identity, effective_uid=0)
    broker_identity = child_identity

    monkeypatch.setattr(coordinator, "_INSTALLED_BROKER", Path("/usr/bin/sleep"))
    monkeypatch.setattr(coordinator, "_PKEXEC", Path("/usr/bin/sleep"))

    class _Observer:
        observations: int = 0

        def observe_process_identity(self, _pid: int) -> _Process:
            self.observations += 1
            if phase == "already-final":
                return child_identity
            if self.observations == 1:
                return preexec_identity
            if self.observations == 2:
                return pkexec_identity if phase == "pkexec" else preexec_identity
            return child_identity

        def require_process_unchanged(self, _identity: _Process) -> None:
            return None

        def close_process_identity(self, _identity: _Process) -> None:
            return None

    service = object.__new__(coordinator._RootSeatService)
    service._frontend_pid = frontend.pid
    service._frontend_start = coordinator._RootSeatService._process_start(frontend.pid)
    service._frontend_pidfd = frontend_pidfd
    service._broker_observer = _Observer()
    service._broker_evidence = type("Broker", (), {"identity": broker_identity})()
    observed_child = type(
        "CommittedChild",
        (),
        {"pid": child_identity.pid, "start_identity": child_identity.start_time},
    )()
    outcome = type("Outcome", (), {"committed_child": observed_child})()
    try:
        fault = service._kill_pinned_frontend_after_commit(outcome)
        frontend.wait(timeout=5)
        assert frontend.returncode == -signal.SIGKILL
        assert child.poll() is None
        assert (
            fault.child_live_before_fault_monotonic_ns
            < fault.killed_monotonic_ns
            < fault.child_live_after_fault_monotonic_ns
        )
        assert coordinator._frontend_postcommit_fault_report(fault) == {
            "frontend_pid": frontend.pid,
            "frontend_start_identity": service._frontend_start,
            "committed_child_pid": child.pid,
            "committed_child_start_identity": child_identity.start_time,
            "committed_child_real_uid": 0,
            "committed_child_effective_uid": 0,
            "committed_child_executable_device": expected.st_dev,
            "committed_child_executable_inode": expected.st_ino,
            "committed_child_executable_sha256": sleep_hash,
            "committed_child_argv": ["/usr/bin/sleep", "10"],
            "child_live_before_fault_monotonic_ns": fault.child_live_before_fault_monotonic_ns,
            "frontend_killed_monotonic_ns": fault.killed_monotonic_ns,
            "child_live_after_fault_monotonic_ns": fault.child_live_after_fault_monotonic_ns,
        }
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(frontend_pidfd)
        os.close(child_pidfd)
        os.close(preexec_pidfd)


@pytest.mark.parametrize("failure", ["never-exec", "changed-start", "invalid-initial"])
def test_postcommit_fault_refuses_unfinished_or_reused_committed_child(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """A held child must become the same root sleep process before F can die."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    child_pidfd = os.pidfd_open(child.pid)
    details = Path("/usr/bin/sleep").stat()

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int
        executable_device: int
        executable_inode: int
        executable_sha256: str = "a" * 64
        real_uid: int = 1_000
        effective_uid: int = 1_000

    held = _Process(
        pid=child.pid,
        pidfd=child_pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
        executable_device=details.st_dev,
        executable_inode=details.st_ino,
    )

    class _Observer:
        observations: int = 0

        def observe_process_identity(self, _pid: int) -> _Process:
            self.observations += 1
            if failure == "invalid-initial" and self.observations == 1:
                return replace(held, real_uid=42)
            if failure == "changed-start" and self.observations > 1:
                return replace(held, start_time=held.start_time + 1)
            if failure == "invalid-initial":
                return replace(held, real_uid=0, effective_uid=0)
            return held

        def close_process_identity(self, _identity: _Process) -> None:
            return None

    service = object.__new__(coordinator._RootSeatService)
    service._frontend_pid = frontend.pid
    service._frontend_start = coordinator._RootSeatService._process_start(frontend.pid)
    service._frontend_pidfd = frontend_pidfd
    service._broker_observer = _Observer()
    service._broker_evidence = type("Broker", (), {"identity": held})()
    observed_child = type(
        "CommittedChild", (), {"pid": child.pid, "start_identity": held.start_time}
    )()
    outcome = type("Outcome", (), {"committed_child": observed_child})()
    monkeypatch.setattr(coordinator, "_INSTALLED_BROKER", Path("/usr/bin/sleep"))
    monkeypatch.setattr(coordinator, "_POSTCOMMIT_TRANSITION_SECONDS", 0.03)
    try:
        with pytest.raises(coordinator.CoordinatorError):
            service._kill_pinned_frontend_after_commit(outcome)
        assert frontend.poll() is None
    finally:
        frontend.terminate()
        frontend.wait(timeout=5)
        child.terminate()
        child.wait(timeout=5)
        os.close(frontend_pidfd)
        os.close(child_pidfd)


def test_postcommit_child_remains_live_after_frontend_has_exited() -> None:
    """Root observes the command after the pinned F pidfd has become terminal."""
    coordinator = _load_coordinator()
    frontend = subprocess.Popen(("/usr/bin/sleep", "10"))
    child = subprocess.Popen(("/usr/bin/sleep", "10"))
    frontend_pidfd = os.pidfd_open(frontend.pid)
    child_pidfd = os.pidfd_open(child.pid)

    @dataclass(frozen=True)
    class _Process:
        pid: int
        pidfd: int
        start_time: int

    class _Observer:
        def require_process_unchanged(self, identity: _Process) -> None:
            assert identity.pid == child.pid
            assert child.poll() is None

    service = object.__new__(coordinator._RootSeatService)
    service._frontend_pidfd = frontend_pidfd
    service._postcommit_child = _Process(
        pid=child.pid,
        pidfd=child_pidfd,
        start_time=coordinator._RootSeatService._process_start(child.pid),
    )
    service._frontend_postcommit_fault = SimpleNamespace(killed_monotonic_ns=1)
    service._broker_observer = _Observer()
    try:
        with pytest.raises(
            coordinator.CoordinatorError, match="frontend is still live"
        ):
            service.observe_postcommit_child_after_frontend_exit(time.monotonic_ns())
        signal.pidfd_send_signal(frontend_pidfd, signal.SIGKILL)
        assert frontend.wait(timeout=5) == -signal.SIGKILL
        service._frontend_postcommit_fault.killed_monotonic_ns = (
            time.monotonic_ns() + 1_000_000_000
        )
        with pytest.raises(coordinator.CoordinatorError, match="predates fault"):
            service.observe_postcommit_child_after_frontend_exit(time.monotonic_ns())
        service._frontend_postcommit_fault.killed_monotonic_ns = 1
        with pytest.raises(
            coordinator.CoordinatorError, match="predates frontend exit"
        ):
            service.observe_postcommit_child_after_frontend_exit(
                time.monotonic_ns() + 1_000_000_000
            )
        observed_at = service.observe_postcommit_child_after_frontend_exit(
            time.monotonic_ns()
        )
        assert observed_at > 0
        assert child.poll() is None
        child.terminate()
        child.wait(timeout=5)
        with pytest.raises(coordinator.CoordinatorError, match="child is not live"):
            service.observe_postcommit_child_after_frontend_exit(time.monotonic_ns())
    finally:
        if frontend.poll() is None:
            frontend.terminate()
            frontend.wait(timeout=5)
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(frontend_pidfd)
        os.close(child_pidfd)
