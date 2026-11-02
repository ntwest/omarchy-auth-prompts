#!/usr/bin/python3 -I
"""Root-only orchestration entry for the isolated direct queued guest proof.

The coordinator is not a Broker, outcome owner, or proxy for target output.
It only composes installed client boundaries and records observed evidence.
"""

from __future__ import annotations

import argparse
import base64
import grp
import hashlib
import importlib.util
import json
import os
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Final,
    Literal,
    Protocol,
    TypeGuard,
    final,
    runtime_checkable,
)

from privilege_direct_queued_controller import (
    DirectQueuedControllerClient,
    DirectQueuedControllerRoute,
)
from privilege_local_channel import LocalBrokerChannel
from privilege_target_client import TargetExchangeClient, TargetExchangeRoute
from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import ModuleType

    from privilege_direct_queued_controller import PreparedDirectQueuedCommand
    from privilege_enrollment import PrivilegeEnrollment
    from privilege_protocol import PublicKey
    from privilege_route_client import OpenRoute, RouteLease
    from privilege_scope_launch import InteractiveExitRecord, InteractiveLaunchRequest
    from privilege_seat_v2 import ApprovalV2
    from privilege_seat_wire import SignedSeatBootProof, SignedSeatObservation
    from privilege_target_client import TargetApproval
    from privilege_target_exchange import SignedTargetExecutionResult

type ProofCase = Literal[
    "true",
    "output",
    "frontend-precommit-loss",
    "owner-precommit-loss",
    "frontend-postcommit-loss",
]

_GUEST_MARKER: Final = Path("/etc/omarchy-privilege-lab-guest")
_GUEST_PRODUCT: Final = Path("/sys/class/dmi/id/product_name")
_GUEST_SERIAL: Final = Path("/sys/class/dmi/id/product_serial")
_GUEST_PREPARED: Final = Path("/var/lib/omarchy-privilege-lab-prepared")
_FROZEN_CANDIDATE_MANIFEST: Final = Path(
    "/run/omarchy-privilege-lab-direct-seed/candidate/manifest.json"
)
_INSTALLED_BROKER: Final = Path("/usr/libexec/omarchy-privilege/privilege-broker")
_PKEXEC: Final = Path("/usr/bin/pkexec")
_POSTCOMMIT_TRANSITION_SECONDS: Final = 5.0
_RUNTIME: Final = Path("/run/omarchy-privilege-lab-direct")
_PROOF_SIGNER: Final = Path(
    "/usr/local/libexec/omarchy-privilege-lab-direct/crypto/proof-signer"
)
_PROOF_PROVIDER: Final = Path(
    "/usr/local/libexec/omarchy-privilege-lab-direct/crypto/"
    "regress/misc/sk-dummy/sk-dummy.so"
)
_SK_HELPER: Final = Path(
    "/usr/local/libexec/omarchy-privilege-lab-direct/crypto/ssh-sk-helper"
)
_BROKER_SIGNER: Final = Path("/usr/libexec/omarchy-privilege/privilege-broker-sign")
_INVOCATION_INSPECTOR: Final = Path(
    "/usr/libexec/omarchy-privilege/privilege-invocation-inspect"
)
_SEAT_SOCKET_NAME: Final = "root-seat.sock"
_PUBLIC_CONFIGURATION_NAME: Final = "frontend-public.json"
_MAX_RPC_BYTES: Final = 65_536
_MAX_FRONTEND_EVIDENCE_BYTES: Final = 65_536
_PREPARED_OBSERVATION_SECONDS: Final = 5.0
_STOPPED_PROCESS_OBSERVATION_SECONDS: Final = 5.0
_ROUTE_LEASE_LIFETIME_NS: Final = 300_000_000_000
_MAX_SCOPE_CONSOLE_DIAGNOSTIC_BYTES: Final = 8_192
_FRONTEND_UID: Final = 1_000
_FRONTEND_GID: Final = 1_000
_HOST_REFUSAL = 69
_OWNER_PRECOMMIT_LOSS_EXIT = 70
_ROOT_PHASE_MAGIC: Final = b"DQOB\x01"
_ROOT_PHASE_PIRA: Final = b"pira"
_DYNAMIC_MODULE_LOCK = threading.Lock()
_dynamic_module_serial = 0


class CoordinatorError(RuntimeError):
    """The isolated coordinator cannot establish a required verified boundary."""


@dataclass(frozen=True, slots=True)
class _RootPiraObservation:
    """A descriptor-free PIRA barrier report from the pinned UID-1000 frontend."""

    phase: Literal["pira"]
    request_id: bytes
    route_id: bytes
    ticket_digest: bytes
    leaf_pid: int
    leaf_client_socket_inode: int
    frontend_listener_socket_inode: int
    launcher_pid: int
    launcher_start_identity: int
    scope_id: bytes
    stdout_read_fd: int
    stdout_pipe_device: int
    stdout_pipe_inode: int
    stderr_read_fd: int
    stderr_pipe_device: int
    stderr_pipe_inode: int


@dataclass(frozen=True, slots=True)
class _TargetChallengeBinding:
    """The root-verified target challenge facts a terminal PTXR must retain."""

    request_id: bytes
    route_id: bytes
    target_preflight_nonce: bytes
    challenge_digest: bytes


@dataclass(frozen=True, slots=True)
class _VerifiedTargetChallenge:
    """The exact signed target challenge root verified before seat signing."""

    binding: _TargetChallengeBinding
    record: bytes
    signature: bytes
    signer: bytes


@dataclass(frozen=True, slots=True)
class _VerifiedOriginProof:
    """The public POR bytes root verified before it requested PAP2."""

    record: bytes
    signature: bytes
    requester_broker_pin: bytes


@dataclass(frozen=True, slots=True)
class _NativeVerificationContext:
    """Current root-owned facts supplied to the native evidence verifier."""

    boot_uuid: bytes
    boot_sha256: bytes
    profile_epoch: int
    policy_generation: int


@dataclass(frozen=True, slots=True)
class _StoppedProcessObservation:
    """One bounded root observation that a pidfd-pinned process is stopped."""

    pid: int
    start_identity: int
    state: Literal["T", "t"]
    captured_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _FrontendPrecommitFault:
    """Root-only facts around killing the exact frontend before native commit."""

    polkit_before_approval: _StoppedProcessObservation
    polkit_at_frontend_kill: _StoppedProcessObservation
    frontend_pid: int
    frontend_start_identity: int
    original_leaf_pid: int
    original_leaf_start_identity: int
    killed_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _OwnerPrecommitFault:
    """Root-only facts around killing the original leaf before native commit."""

    polkit_before_approval: _StoppedProcessObservation
    polkit_at_leaf_kill: _StoppedProcessObservation
    frontend_pid: int
    frontend_start_identity: int
    scope_guardian_pid: int
    scope_guardian_start_identity: int
    original_leaf_pid: int
    original_leaf_start_identity: int
    original_leaf_parent_pid: int
    killed_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _FrontendPostcommitFault:
    """Root-only facts around killing F after the native root child was committed."""

    frontend_pid: int
    frontend_start_identity: int
    child_pid: int
    child_start_identity: int
    child_real_uid: int
    child_effective_uid: int
    child_executable_device: int
    child_executable_inode: int
    child_executable_sha256: str
    child_argv: tuple[str, str]
    child_live_before_fault_monotonic_ns: int
    killed_monotonic_ns: int
    child_live_after_fault_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _PinnedProcessCleanup:
    """One root pidfd-only original-scope cleanup result."""

    pid: int
    start_identity: int
    action: Literal["already-exited", "sigterm-exited"]
    captured_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _DeadFrontendRouteCleanup:
    """The exact UID-1000 RouteClient close reply root consumed from its child."""

    route_id: bytes
    selected_key: bytes
    remaining_lifetime_ns: int
    captured_monotonic_ns: int


@dataclass(frozen=True, slots=True)
class _FrontendEvidence:
    """Bounded evidence F retained after the original leaf drained both streams."""

    leaf_peer_pid: int
    frontend_listener_socket_inode: int
    request_id: bytes
    terminal_code: int
    terminal_status: int
    native_terminal_status: int
    stdout_pipe_inode: int
    stderr_pipe_inode: int
    stdout: bytes
    stderr: bytes
    stdout_sha256: str
    stderr_sha256: str
    stdout_eof: bool
    stderr_eof: bool
    target_record: bytes
    target_signature: bytes
    target_signer: bytes


@dataclass(frozen=True, slots=True)
class _OwnerPrecommitFrontendEvidence:
    """A real F refusal and later signed NotStarted PTXR after owner loss."""

    request_id: bytes
    route_id: bytes
    refusal_error: str
    target_record: bytes
    target_signature: bytes
    target_signer: bytes


@dataclass(frozen=True, slots=True)
class _BrokerExpectation:
    """The systemd-selected Broker identity handed to the read-only observer."""

    pid: int
    start_time: int
    executable_sha256: str


class _ObservedProcess(Protocol):
    pid: int
    pidfd: int
    start_time: int
    executable_device: int
    executable_inode: int
    executable_sha256: str
    real_uid: int
    effective_uid: int


class _ObservedFixedPath(Protocol):
    path: Path
    device: int
    inode: int


class _ObservedOutcomeLock(Protocol):
    holder_pid: int
    lock_fd: int
    device: int
    inode: int
    lock_record: str


class _ObservedListener(Protocol):
    holder_pid: int
    fd: int
    socket_inode: int


class _ObservedBroker(Protocol):
    identity: _ObservedProcess
    outcomes_root: _ObservedFixedPath
    outcomes_lock_path: _ObservedFixedPath
    listener_path: _ObservedFixedPath
    outcome_lock: _ObservedOutcomeLock
    listener: _ObservedListener


@dataclass(frozen=True, slots=True)
class _BrokerOwnerSnapshot:
    """One root-retained Broker ownership observation with its capture time."""

    evidence: _ObservedBroker
    captured_monotonic_ns: int


class _ThreadStarter(Protocol):
    def start(self) -> None:
        """Start the already constructed capture thread."""
        ...


class _RawNativeRecord(Protocol):
    raw_bytes: bytes
    raw_sha256: str
    captured_monotonic_ns: int


class _NativeState(Protocol):
    name: str


class _ObservedNativeOutcome(_RawNativeRecord, Protocol):
    request_id: bytes
    state: _NativeState
    code: int
    boot_id: bytes
    owner: object | None
    committed_child: object | None


class _ObservedNativeAuthentication(_RawNativeRecord, Protocol):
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
    state: _NativeState


@runtime_checkable
class _QueuedProofObserver(Protocol):
    def observe_process_identity(self, pid: int) -> _ObservedProcess:
        """Pin one process through the read-only procfs observer."""
        ...

    def close_process_identity(self, identity: _ObservedProcess) -> None:
        """Release a caller-owned observer pidfd."""
        ...

    def observe_installed_broker(
        self, expectation: _BrokerExpectation
    ) -> _ObservedBroker:
        """Observe the installed Broker, lock and listener without changing them."""
        ...

    def close_broker_owner_evidence(self, evidence: _ObservedBroker) -> None:
        """Release the successful Broker observation pidfd."""
        ...

    def require_process_unchanged(self, identity: _ObservedProcess) -> None:
        """Recheck an already pinned process identity."""
        ...


@runtime_checkable
class _DirectQueuedObserver(Protocol):
    def observe_outcome(self, request_id: bytes) -> _ObservedNativeOutcome:
        """Read a descriptor-bound OAPR record only."""
        ...

    def observe_authentication(
        self, request_id: bytes
    ) -> _ObservedNativeAuthentication:
        """Read a descriptor-bound authentication record only."""
        ...


class _ExpectedNativeEvidenceFactory(Protocol):
    """Construct the sibling verifier's expected-record value without importing it globally."""

    def __call__(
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
    ) -> object:
        """Return the pure verifier's opaque expected-evidence value."""
        ...


class _NativeEvidenceRuntime(Protocol):
    """The narrow dynamic surface of the sibling pure native-evidence verifier."""

    ExpectedNativeEvidence: _ExpectedNativeEvidenceFactory

    def verify_native_evidence(
        self,
        outcome: object,
        prepared_authentication: object,
        authenticating_authentication: object,
        settled_authentication: object,
        expected: object,
    ) -> None:
        """Raise if the consumed native records cannot support this result."""
        ...

    def verify_precommit_loss_evidence(
        self,
        prepared_outcome: object,
        cancelled_outcome: object,
        prepared_authentication: object,
        authenticating_authentication: object,
        settled_authentication: object,
        expected: object,
    ) -> None:
        """Raise if root observations cannot support a pre-commit cancellation."""
        ...

    def verify_postcommit_loss_evidence(
        self,
        prepared_outcome: object,
        committed_outcome: object,
        terminal_outcome: object,
        prepared_authentication: object,
        authenticating_authentication: object,
        settled_authentication: object,
        expected: object,
        *,
        fault_monotonic_ns: int,
    ) -> None:
        """Raise unless root observations prove live committed work outlived F."""
        ...


@runtime_checkable
class _OutputFixtureRuntime(Protocol):
    """The narrow root-only witness surface for the fixed output fixture."""

    def read_snapshot(self) -> object:
        """Read the root-written pre-profile fixture witness."""
        ...

    def capture_current(self) -> object:
        """Observe the fixed fixture through root-owned no-follow descriptors."""
        ...

    def require_unchanged(self, initial: object, current: object) -> None:
        """Reject a final fixture state that changed since the pre-profile capture."""
        ...

    def snapshot_report(self, observation: object) -> dict[str, object]:
        """Render the exact canonical snapshot bytes and their public facts."""
        ...


def _is_queued_proof_observer(module: ModuleType) -> TypeGuard[_QueuedProofObserver]:
    return isinstance(module, _QueuedProofObserver)


def _is_direct_queued_observer(module: ModuleType) -> TypeGuard[_DirectQueuedObserver]:
    return isinstance(module, _DirectQueuedObserver)


def _is_native_evidence_runtime(
    module: ModuleType,
) -> TypeGuard[_NativeEvidenceRuntime]:
    """Check the exact callable verifier exports without accepting module state."""
    return all(
        callable(getattr(module, name, None))
        for name in (
            "ExpectedNativeEvidence",
            "verify_native_evidence",
            "verify_precommit_loss_evidence",
            "verify_postcommit_loss_evidence",
        )
    )


def _is_output_fixture_runtime(module: ModuleType) -> TypeGuard[_OutputFixtureRuntime]:
    """Accept only the four typed operations of the adjacent fixture witness."""
    return all(
        callable(getattr(module, name, None))
        for name in (
            "read_snapshot",
            "capture_current",
            "require_unchanged",
            "snapshot_report",
        )
    )


def _json_object(value: object) -> TypeGuard[dict[str, object]]:
    """Narrow JSON data without letting dynamic JSON values escape this boundary."""
    return isinstance(value, dict)


@dataclass(frozen=True, slots=True)
class _CoordinatorArguments:
    case: ProofCase
    assets: Path
    report: Path


@dataclass(frozen=True, slots=True)
class _FrontendArguments:
    case: ProofCase
    config: Path
    proof_runtime: Path
    runtime_lib: Path
    seat_socket: Path
    status: Path


@dataclass(frozen=True, slots=True)
class _LeafArguments:
    case: ProofCase
    notification: Path
    nonce: str
    proof_runtime: Path
    route: str


@dataclass(frozen=True, slots=True)
class _GuardianArguments:
    """The UID-1000 S2 parent that retains one genuine original-leaf child."""

    case: ProofCase
    notification: Path
    nonce: str
    proof_runtime: Path
    runtime_lib: Path
    route: str


@dataclass(frozen=True, slots=True)
class _DeadFrontendRouteCleanupArguments:
    """UID-1000-only native route cleanup after root observed frontend death."""

    config: Path
    route: str


class _ApprovalOperation(Protocol):
    """The approval operation lifetime that must surround target commit."""

    def approve(self) -> TargetApproval:
        """Return the exact target-bound approval record and signature."""
        ...

    def check(self) -> None:
        """Raise when the target freshness chain is no longer continuous."""
        ...

    def close_after_failure(self) -> Exception | None:
        """Stop freshness without replacing the preceding commit failure."""
        ...

    def finish_after_target(self) -> Exception | None:
        """Stop freshness only after a verified target result exists."""
        ...


class _ApprovalTarget(Protocol):
    """The one target operation that consumes a verified hardware approval."""

    def approve(self, approval: TargetApproval) -> SignedTargetExecutionResult:
        """Return the one signed target result without retrying the approval."""
        ...


class _FrontendRouteOperations(Protocol):
    """The finite route lease F owns around its one native PIPES scope."""

    def open(self, request: OpenRoute) -> RouteLease:
        """Open one route lease through the production local broker."""
        ...

    def close(self, route_id: bytes) -> RouteLease:
        """Close only the route lease F opened for this scope."""
        ...


class _FrontendScope(Protocol):
    """The released native scope F may diagnose before closing it on failure."""

    def release(self) -> None:
        """Release the held native leaf once."""
        ...

    def query_exit(self) -> InteractiveExitRecord:
        """Query the current native scope state once without retrying it."""
        ...

    def close(self) -> None:
        """Close F's native-scope client endpoints."""
        ...


class _FrozenAssets(Protocol):
    """The root-only fields the coordinator needs from the validated bundle."""

    proof_root: Path
    route_id: str
    target_broker_pin: str
    seat_broker_pin: str
    profile_boot_sha256: str
    profile_generation: int
    seat_private_key: bytes


class _LeafNotification(Protocol):
    """The frontend-facing listener contract owned by the existing leaf code."""

    @property
    def path(self) -> Path:
        """Return the leaf notification path embedded before scope release."""
        ...

    def accept_original_leaf(self) -> _LeafPeer:
        """Accept the original UID-1000 requester."""
        ...

    def receive_receipt(
        self, *, expected_request_id: bytes, expected_route_id: bytes
    ) -> bytes:
        """Receive the PIRA digest."""
        ...

    def receive_receipt_unbound(self) -> _LeafReceipt:
        """Receive the one original PIRA before PIPB begins."""
        ...

    def send_prepared(
        self, *, request_id: bytes, route_id: bytes, challenge_digest: bytes
    ) -> None:
        """Send the PIPB binding."""
        ...

    def receive_turn_attached(
        self, *, expected_request_id: bytes, expected_route_id: bytes
    ) -> None:
        """Receive the original leaf's TATQ acknowledgement."""
        ...

    def receive_output(
        self,
        *,
        expected_request_id: bytes,
        expected_route_id: bytes,
        expected_ticket_digest: bytes,
    ) -> _LeafOutput:
        """Receive its bounded structured terminal evidence."""
        ...

    def close(self) -> None:
        """Close this listener only."""
        ...


class _LeafPeer(Protocol):
    """Kernel identity metadata the frontend may report but cannot forge."""

    pid: int
    accepted_socket_inode: int
    client_socket_inode: int


class _LeafReceipt(Protocol):
    """The descriptor-free PIRA binding reported by the original leaf."""

    request_id: bytes
    route_id: bytes
    ticket_digest: bytes
    stdout_read_fd: int
    stdout_pipe_device: int
    stdout_pipe_inode: int
    stderr_read_fd: int
    stderr_pipe_device: int
    stderr_pipe_inode: int


class _ScopePrepared(Protocol):
    @property
    def launcher_pid(self) -> int:
        """Return the pinned native launcher PID."""
        ...

    @property
    def launcher_start_identity(self) -> int:
        """Return the pinned native launcher start identity."""
        ...

    @property
    def scope_id(self) -> bytes:
        """Return the native scope identifier."""
        ...


class _ScopeWithPrepared(Protocol):
    @property
    def prepared(self) -> _ScopePrepared:
        """Return the bound native scope preparation."""
        ...


class _LeafOutput(Protocol):
    """Structured byte evidence sent after the leaf itself drained output."""

    stdout: bytes
    stderr: bytes
    stdout_sha256: bytes
    stderr_sha256: bytes
    stdout_pipe_inode: int
    stderr_pipe_inode: int
    stdout_eof: bool
    stderr_eof: bool
    terminal_status: int
    terminal_code: int | None


class _LeafNotificationFactory(Protocol):
    """The existing listener factory."""

    def create(self, *, directory: Path, nonce: bytes) -> _LeafNotification:
        """Create one listener beneath a UID-1000 directory."""
        ...


@runtime_checkable
class _DirectProofBoundary(Protocol):
    """The existing driver module's sole verified preparation-to-seat entry point."""

    def open_verified_seat_approval(
        self,
        *,
        controller: DirectQueuedControllerClient,
        session: object,
        target: TargetExchangeClient,
        after_prepare: Callable[[PreparedDirectQueuedCommand], None] | None,
    ) -> _ApprovalOperation:
        """Consume one prepared command before the seat session can open."""
        ...


@runtime_checkable
class _DirectProofRuntime(_DirectProofBoundary, Protocol):
    """The reviewed dynamic module surface used by this coordinator only."""

    LeafNotificationListener: _LeafNotificationFactory

    def validate_frozen_proof_assets(
        self,
        *,
        proof_root: Path,
        plan_sha256: str,
        expected_public_enrollment_sha256: str,
        expected_route_id: str,
        expected_target_broker_pin: str,
        expected_seat_broker_pin: str,
        expected_profile_source_sha256: str,
        expected_profile_review_sha256: str,
        expected_profile_boot_sha256: str,
        expected_profile_generation: int,
        expected_owner_handles_sha256: Mapping[str, str],
        expected_uid: int,
        expected_gid: int,
    ) -> _FrozenAssets:
        """Validate root-only frozen assets before F can start."""
        ...

    def run_original_leaf(
        self,
        *,
        notification_path: Path,
        nonce: bytes,
        route_id: bytes,
        invocation: object,
    ) -> None:
        """Run the already implemented original requester leaf."""
        ...


@dataclass(frozen=True, slots=True)
class _LocalTargetExchangeChannel:
    """Adapt the production local broker's parameter label to the PTX protocol."""

    channel: LocalBrokerChannel
    before_prepare_receive: Callable[[bytes, bytes], None] | None = None

    def exchange(self, request: bytes) -> bytes:
        """Establish a root PREPARED barrier only for a canonical PTX PREPARE request."""
        from privilege_target_exchange import (
            TargetExchangePacketMetadata,
            TargetPrepareRequest,
            decode_target_exchange_request,
        )

        decoded = decode_target_exchange_request(
            request, TargetExchangePacketMetadata()
        )
        callback = self.before_prepare_receive
        before_receive: Callable[[], None] | None = None
        if isinstance(decoded, TargetPrepareRequest) and callback is not None:
            request_id = decoded.attestation.request_id
            route_id = decoded.attestation.route_id

            def observe_prepared() -> None:
                callback(request_id, route_id)

            before_receive = observe_prepared
        return self.channel.exchange(request, before_receive=before_receive)


class TargetCommitCleanupError(RuntimeError):
    """A signed target result exists, but its required freshness cleanup failed."""

    result: SignedTargetExecutionResult

    def __init__(
        self, *, result: SignedTargetExecutionResult, cleanup: Exception
    ) -> None:
        super().__init__("target committed but the seat freshness pump did not stop")
        self.result = result


@dataclass(frozen=True, slots=True)
class PublicRouteConfiguration:
    """The only enrollment facts that cross from root to UID-1000 frontend."""

    route_id: bytes
    requester_identity: bytes
    target_identity: bytes
    requester_broker_pin: PublicKey
    target_broker_pin: PublicKey
    selected_key_fingerprint: str

    def __post_init__(self) -> None:
        if (
            len(self.route_id) != 16
            or not any(self.route_id)
            or self.requester_identity != b"main"
            or self.target_identity != b"main"
            or not self.requester_broker_pin.value
            or not self.target_broker_pin.value
            or not self.selected_key_fingerprint.startswith("SHA256:")
        ):
            raise ValueError("direct queued public route configuration is invalid")


def production_direct_clients(
    configuration: PublicRouteConfiguration,
    *,
    before_prepare_receive: Callable[[bytes, bytes], None] | None = None,
) -> tuple[TargetExchangeClient, DirectQueuedControllerClient]:
    """Construct the fixed production exchange and one-shot controller clients."""
    target = TargetExchangeClient(
        route=TargetExchangeRoute(
            route_id=configuration.route_id,
            target_identity=configuration.target_identity,
            requester_identity=configuration.requester_identity,
            target_broker_pin=configuration.target_broker_pin,
        ),
        channel=_LocalTargetExchangeChannel(
            LocalBrokerChannel(), before_prepare_receive=before_prepare_receive
        ),
        verifier=NativeTargetExchangeSignatureVerifier(),
    )
    controller = DirectQueuedControllerClient(
        route=DirectQueuedControllerRoute(
            route_id=configuration.route_id,
            requester_broker_pin=configuration.requester_broker_pin,
            target_broker_pin=configuration.target_broker_pin,
            target=target,
        )
    )
    return target, controller


def public_route_configuration(
    enrollment: PrivilegeEnrollment,
) -> PublicRouteConfiguration:
    """Select the one guest-proof topology without exposing any private asset."""
    selected = enrollment.select_by_key_label(
        requester="main",
        target="main",
        seat="laptop",
        key_label="0407",
    )
    if (
        selected.requester.machine_id != "main"
        or selected.target.machine_id != "main"
        or selected.seat.machine_id != "laptop"
        or selected.key.label != "0407"
    ):
        raise ValueError("direct queued selected route changed topology")
    return PublicRouteConfiguration(
        route_id=selected.route_id,
        requester_identity=selected.requester.machine_id.encode("ascii"),
        target_identity=selected.target.machine_id.encode("ascii"),
        requester_broker_pin=selected.requester.broker_public_key,
        target_broker_pin=selected.target.broker_public_key,
        selected_key_fingerprint=selected.key.fingerprint,
    )


def _require_isolated_guest() -> None:
    """Refuse before any proof mutation unless this is the disposable guest."""
    try:
        marker = _GUEST_MARKER.read_text(encoding="ascii").strip()
        product = _GUEST_PRODUCT.read_text(encoding="ascii").strip()
        serial = _GUEST_SERIAL.read_text(encoding="ascii").strip()
    except OSError as error:
        raise CoordinatorError("isolated guest identity is unavailable") from error
    if (
        os.geteuid() != 0
        or marker != "omarchy-privilege-lab-v1"
        or product != "PrivilegeLab"
        or serial != "omarchy-privilege-lab-v1"
        or not _GUEST_PREPARED.is_file()
        or Path("/sys/bus/usb/devices/usb1").exists()
    ):
        raise CoordinatorError("coordinator refuses outside the isolated guest")
    interfaces = tuple(
        entry.name for entry in Path("/sys/class/net").iterdir() if entry.name != "lo"
    )
    if interfaces:
        raise CoordinatorError("coordinator refuses a guest with a network interface")


def _public_configuration_document(configuration: PublicRouteConfiguration) -> bytes:
    """Encode only explicit public enrollment values for the UID-1000 frontend."""
    values = (
        (
            "requester_broker_pin",
            base64.b64encode(configuration.requester_broker_pin.value).decode("ascii"),
        ),
        ("requester_identity", configuration.requester_identity.decode("ascii")),
        ("route_id", configuration.route_id.hex()),
        ("selected_key_fingerprint", configuration.selected_key_fingerprint),
        (
            "target_broker_pin",
            base64.b64encode(configuration.target_broker_pin.value).decode("ascii"),
        ),
        ("target_identity", configuration.target_identity.decode("ascii")),
    )
    return b"".join(f"{name}={value}\n".encode("ascii") for name, value in values)


def _decode_public_configuration(contents: bytes) -> PublicRouteConfiguration:
    """Decode the exact root-authored public frontend configuration."""
    from privilege_protocol import PublicKey

    try:
        lines = contents.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise CoordinatorError("frontend public configuration is invalid") from error
    expected = (
        "requester_broker_pin",
        "requester_identity",
        "route_id",
        "selected_key_fingerprint",
        "target_broker_pin",
        "target_identity",
    )
    if len(lines) != len(expected):
        raise CoordinatorError("frontend public configuration has unexpected fields")
    text_values: dict[str, str] = {}
    for name, line in zip(expected, lines, strict=True):
        prefix = f"{name}="
        if not line.startswith(prefix):
            raise CoordinatorError(
                "frontend public configuration has unexpected fields"
            )
        value = line.removeprefix(prefix)
        if not value or "\x00" in value:
            raise CoordinatorError("frontend public configuration has invalid values")
        text_values[name] = value
    try:
        route_id = bytes.fromhex(text_values["route_id"])
        requester_pin = PublicKey(
            base64.b64decode(text_values["requester_broker_pin"], validate=True)
        )
        target_pin = PublicKey(
            base64.b64decode(text_values["target_broker_pin"], validate=True)
        )
        requester = text_values["requester_identity"].encode("ascii")
        target = text_values["target_identity"].encode("ascii")
    except (UnicodeEncodeError, ValueError) as error:
        raise CoordinatorError("frontend public configuration is malformed") from error
    return PublicRouteConfiguration(
        route_id=route_id,
        requester_identity=requester,
        target_identity=target,
        requester_broker_pin=requester_pin,
        target_broker_pin=target_pin,
        selected_key_fingerprint=text_values["selected_key_fingerprint"],
    )


def _write_public_configuration(
    *, directory: Path, configuration: PublicRouteConfiguration
) -> Path:
    """Create the root-owned, UID-1000-readable configuration without key bytes."""
    directory.mkdir(mode=0o711)
    directory.chmod(0o711)
    path = directory / _PUBLIC_CONFIGURATION_NAME
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o644,
    )
    try:
        contents = _public_configuration_document(configuration)
        if os.write(descriptor, contents) != len(contents):
            raise CoordinatorError("frontend public configuration write was partial")
        os.fchmod(descriptor, 0o644)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return path


def commit_target_after_approval(
    *, operation: _ApprovalOperation, target: _ApprovalTarget
) -> SignedTargetExecutionResult:
    """Keep target freshness active through one non-retryable target approval."""
    approval = operation.approve()
    operation.check()
    try:
        result = target.approve(approval)
    except BaseException as error:
        cleanup = operation.close_after_failure()
        if cleanup is not None:
            error.add_note(f"seat freshness cleanup also failed: {cleanup}")
        raise
    cleanup = operation.finish_after_target()
    if cleanup is not None:
        raise TargetCommitCleanupError(result=result, cleanup=cleanup) from cleanup
    return result


def run_prepared_frontend_approval(
    *,
    proof_boundary: _DirectProofBoundary,
    controller: DirectQueuedControllerClient,
    session: object,
    target: TargetExchangeClient,
    after_prepare: Callable[[PreparedDirectQueuedCommand], None] | None,
) -> SignedTargetExecutionResult:
    """Compose the existing one-shot preparation seam with the target commit order."""
    operation = proof_boundary.open_verified_seat_approval(
        controller=controller,
        session=session,
        target=target,
        after_prepare=after_prepare,
    )
    return commit_target_after_approval(operation=operation, target=target)


def _packet_receive(endpoint: socket.socket) -> bytes:
    """Receive one descriptor-free bounded private RPC packet."""
    packet, ancillary, flags, _address = endpoint.recvmsg(_MAX_RPC_BYTES, 0)
    if not packet or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise CoordinatorError("private seat RPC packet is unsafe")
    return packet


def _packet_send(endpoint: socket.socket, packet: bytes) -> None:
    """Send one complete descriptor-free bounded private RPC packet."""
    if (
        not packet
        or len(packet) > _MAX_RPC_BYTES
        or endpoint.send(packet) != len(packet)
    ):
        raise CoordinatorError("private seat RPC packet was not sent")


def _rpc_fields(packet: bytes, *, magic: bytes, count: int) -> tuple[bytes, ...]:
    """Decode an exact bounded private field packet with no ambient authority."""
    if not packet.startswith(magic):
        raise CoordinatorError("private seat RPC operation is invalid")
    offset = len(magic)
    fields: list[bytes] = []
    for _ in range(count):
        if offset + 4 > len(packet):
            raise CoordinatorError("private seat RPC is truncated")
        size = int.from_bytes(packet[offset : offset + 4], "big")
        offset += 4
        if not 0 < size <= _MAX_RPC_BYTES or offset + size > len(packet):
            raise CoordinatorError("private seat RPC field is invalid")
        fields.append(packet[offset : offset + size])
        offset += size
    if offset != len(packet):
        raise CoordinatorError("private seat RPC has trailing data")
    return tuple(fields)


def _rpc_packet(magic: bytes, fields: tuple[bytes, ...]) -> bytes:
    """Encode a private field packet and keep every field below the wire bound."""
    if not magic or any(not field or len(field) > _MAX_RPC_BYTES for field in fields):
        raise CoordinatorError("private seat RPC fields are invalid")
    packet = magic + b"".join(len(field).to_bytes(4, "big") + field for field in fields)
    if len(packet) > _MAX_RPC_BYTES:
        raise CoordinatorError("private seat RPC exceeds its bound")
    return packet


def _root_phase_integer(value: object, *, size: int, label: str) -> bytes:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 < value < 1 << (8 * size)
    ):
        raise CoordinatorError(f"root phase {label} is invalid")
    return value.to_bytes(size, "big")


def _root_phase_identifier(value: object, *, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise CoordinatorError(f"root phase {label} is invalid")
    return value


def _root_phase_packet(
    *,
    phase: Literal["pira"],
    request_id: bytes,
    route_id: bytes,
    ticket_digest: bytes,
    leaf_pid: int,
    leaf_client_socket_inode: int,
    frontend_listener_socket_inode: int,
    launcher_pid: int,
    launcher_start_identity: int,
    scope_id: bytes,
    stdout_read_fd: int,
    stdout_pipe_device: int,
    stdout_pipe_inode: int,
    stderr_read_fd: int,
    stderr_pipe_device: int,
    stderr_pipe_inode: int,
) -> bytes:
    """Encode the one descriptor-free PIRA observation barrier request."""
    if phase != "pira":
        raise CoordinatorError("root phase is invalid")
    return _rpc_packet(
        _ROOT_PHASE_MAGIC,
        (
            _ROOT_PHASE_PIRA,
            _root_phase_identifier(request_id, size=16, label="request ID"),
            _root_phase_identifier(route_id, size=16, label="route ID"),
            _root_phase_identifier(ticket_digest, size=32, label="ticket digest"),
            _root_phase_integer(leaf_pid, size=4, label="leaf PID"),
            _root_phase_integer(
                leaf_client_socket_inode, size=8, label="leaf client socket inode"
            ),
            _root_phase_integer(
                frontend_listener_socket_inode,
                size=8,
                label="frontend listener socket inode",
            ),
            _root_phase_integer(launcher_pid, size=4, label="launcher PID"),
            _root_phase_integer(
                launcher_start_identity, size=8, label="launcher start"
            ),
            _root_phase_identifier(scope_id, size=16, label="scope ID"),
            _root_phase_integer(stdout_read_fd, size=4, label="stdout reader FD"),
            _root_phase_integer(stdout_pipe_device, size=8, label="stdout pipe device"),
            _root_phase_integer(stdout_pipe_inode, size=8, label="stdout pipe inode"),
            _root_phase_integer(stderr_read_fd, size=4, label="stderr reader FD"),
            _root_phase_integer(stderr_pipe_device, size=8, label="stderr pipe device"),
            _root_phase_integer(stderr_pipe_inode, size=8, label="stderr pipe inode"),
        ),
    )


def _decode_root_phase_packet(packet: bytes) -> _RootPiraObservation:
    """Decode an exact PIRA barrier report without accepting descriptor transport."""
    fields = _rpc_fields(packet, magic=_ROOT_PHASE_MAGIC, count=16)
    if fields[0] != _ROOT_PHASE_PIRA:
        raise CoordinatorError("root phase is invalid")
    request_id = _root_phase_identifier(fields[1], size=16, label="request ID")
    route_id = _root_phase_identifier(fields[2], size=16, label="route ID")
    ticket_digest = _root_phase_identifier(fields[3], size=32, label="ticket digest")
    if (
        len(fields[4]) != 4
        or len(fields[5]) != 8
        or len(fields[6]) != 8
        or len(fields[7]) != 4
        or len(fields[8]) != 8
        or len(fields[9]) != 16
        or len(fields[10]) != 4
        or len(fields[11]) != 8
        or len(fields[12]) != 8
        or len(fields[13]) != 4
        or len(fields[14]) != 8
        or len(fields[15]) != 8
    ):
        raise CoordinatorError("root phase fields are invalid")
    scope_id = _root_phase_identifier(fields[9], size=16, label="scope ID")
    leaf_pid = int.from_bytes(fields[4], "big")
    leaf_client_socket_inode = int.from_bytes(fields[5], "big")
    frontend_listener_socket_inode = int.from_bytes(fields[6], "big")
    launcher_pid = int.from_bytes(fields[7], "big")
    launcher_start = int.from_bytes(fields[8], "big")
    stdout_read = int.from_bytes(fields[10], "big")
    stdout_device = int.from_bytes(fields[11], "big")
    stdout_inode = int.from_bytes(fields[12], "big")
    stderr_read = int.from_bytes(fields[13], "big")
    stderr_device = int.from_bytes(fields[14], "big")
    stderr_inode = int.from_bytes(fields[15], "big")
    for value, label in (
        (leaf_pid, "leaf PID"),
        (leaf_client_socket_inode, "leaf client socket inode"),
        (frontend_listener_socket_inode, "frontend listener socket inode"),
        (launcher_pid, "launcher PID"),
        (launcher_start, "launcher start"),
        (stdout_read, "stdout reader FD"),
        (stdout_device, "stdout pipe device"),
        (stdout_inode, "stdout pipe inode"),
        (stderr_read, "stderr reader FD"),
        (stderr_device, "stderr pipe device"),
        (stderr_inode, "stderr pipe inode"),
    ):
        _root_phase_integer(value, size=8, label=label)
    if (stdout_device, stdout_inode) == (stderr_device, stderr_inode):
        raise CoordinatorError("root phase pipe identities alias")
    return _RootPiraObservation(
        phase="pira",
        request_id=request_id,
        route_id=route_id,
        ticket_digest=ticket_digest,
        leaf_pid=leaf_pid,
        leaf_client_socket_inode=leaf_client_socket_inode,
        frontend_listener_socket_inode=frontend_listener_socket_inode,
        launcher_pid=launcher_pid,
        launcher_start_identity=launcher_start,
        scope_id=scope_id,
        stdout_read_fd=stdout_read,
        stdout_pipe_device=stdout_device,
        stdout_pipe_inode=stdout_inode,
        stderr_read_fd=stderr_read,
        stderr_pipe_device=stderr_device,
        stderr_pipe_inode=stderr_inode,
    )


def _run_signer(
    *,
    executable: Path,
    arguments: tuple[str, ...],
    frame: bytes,
    environment: dict[str, str],
) -> bytes:
    """Run one fixed helper once and reject every incomplete signing response."""
    try:
        completed = subprocess.run(
            (os.fspath(executable), *arguments),
            input=frame,
            capture_output=True,
            check=False,
            env=environment,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CoordinatorError("seat signing helper is unavailable") from error
    if completed.returncode != 0 or not completed.stdout or completed.stderr:
        raise CoordinatorError("seat signing helper refused the canonical record")
    return completed.stdout


def _root_environment() -> dict[str, str]:
    """Return the fixed environment required by the staged proof signer."""
    return {
        "DISPLAY": ":proof",
        "PATH": "/usr/bin:/bin",
        "SSH_SK_HELPER": os.fspath(_SK_HELPER),
        "SSH_SK_PROVIDER": os.fspath(_PROOF_PROVIDER),
    }


def _broker_signature(*, assets: _FrozenAssets, purpose: str, record: bytes) -> bytes:
    """Sign SBP or SOB with the installed broker signer and root-only frozen key."""
    key_fd, key_name = tempfile.mkstemp(prefix="seat-key-", dir=assets.proof_root)
    key_path = Path(key_name)
    try:
        os.fchmod(key_fd, 0o600)
        if os.write(key_fd, assets.seat_private_key) != len(assets.seat_private_key):
            raise CoordinatorError("frozen seat key write was partial")
        os.fsync(key_fd)
    finally:
        os.close(key_fd)
    try:
        return _run_signer(
            executable=_BROKER_SIGNER,
            arguments=("--purpose", purpose, "--key", os.fspath(key_path)),
            frame=record,
            environment={"PATH": "/usr/bin:/bin"},
        )
    finally:
        try:
            key_path.unlink()
        except OSError as error:
            raise CoordinatorError("root frozen seat key cleanup failed") from error


def _approval_signature(*, record: bytes) -> bytes:
    """Sign a verified PAP2 record through the staged dummy-provider helper only."""
    admission_read, admission_write = os.pipe2(os.O_CLOEXEC)
    pin_read, pin_write = os.pipe2(os.O_CLOEXEC)
    try:
        if os.write(admission_write, b"A") != 1 or os.write(pin_write, b"1234") != 4:
            raise CoordinatorError("proof signer input pipe write was partial")
    finally:
        os.close(admission_write)
        os.close(pin_write)
    try:
        arguments = (
            "--purpose",
            "approval-v2",
            "--handle",
            "/etc/omarchy-privilege/handles/0407",
            "--provider",
            os.fspath(_PROOF_PROVIDER),
            "--admission-fd",
            str(admission_read),
            "--pin-fd",
            str(pin_read),
        )
        try:
            completed = subprocess.run(
                (os.fspath(_PROOF_SIGNER), *arguments),
                input=record,
                capture_output=True,
                check=False,
                env=_root_environment(),
                pass_fds=(admission_read, pin_read),
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CoordinatorError("staged approval signer is unavailable") from error
        if completed.returncode != 0 or not completed.stdout or completed.stderr:
            raise CoordinatorError("staged approval signer refused verified PAP2")
        return completed.stdout
    finally:
        os.close(admission_read)
        os.close(pin_read)


@final
class _RootSeatService:
    """Root's narrow software-seat RPC; it neither reads output nor owns outcomes."""

    def __init__(
        self,
        *,
        assets: _FrozenAssets,
        configuration: PublicRouteConfiguration,
        runtime: Path,
        broker_observer: _QueuedProofObserver,
        broker_evidence: _ObservedBroker,
        direct_observer: _DirectQueuedObserver,
        frontend_precommit_loss: bool = False,
        owner_precommit_loss: bool = False,
        frontend_postcommit_loss: bool = False,
    ) -> None:
        self._assets = assets
        self._configuration = configuration
        self._path = runtime / _SEAT_SOCKET_NAME
        self._listener: socket.socket | None = None
        self._frontend_pid: int | None = None
        self._frontend_start: int | None = None
        self._frontend_cgroup: int | None = None
        self._frontend_pidfd: int | None = None
        self._broker_observer = broker_observer
        self._broker_evidence = broker_evidence
        self._initial_broker_snapshot = _BrokerOwnerSnapshot(
            evidence=broker_evidence, captured_monotonic_ns=time.monotonic_ns()
        )
        self._final_broker_snapshot: _BrokerOwnerSnapshot | None = None
        self._direct_observer = direct_observer
        self._frontend_precommit_loss = frontend_precommit_loss
        self._owner_precommit_loss = owner_precommit_loss
        self._frontend_postcommit_loss = frontend_postcommit_loss
        self._pira: _RootPiraObservation | None = None
        self._prepared_outcome: _RawNativeRecord | None = None
        self._prepared_authentication: _RawNativeRecord | None = None
        self._authenticating: _RawNativeRecord | None = None
        self._authentication_error: BaseException | None = None
        self._authentication_thread: threading.Thread | None = None
        self._frontend_precommit_fault: _FrontendPrecommitFault | None = None
        self._owner_precommit_fault: _OwnerPrecommitFault | None = None
        self._frontend_postcommit_fault: _FrontendPostcommitFault | None = None
        self._postcommit_child: _ObservedProcess | None = None
        self._postcommit_committed_outcome: _ObservedNativeOutcome | None = None
        self._precommit_loss_settlement_verified = False
        self._postcommit_loss_settlement_verified = False
        self._leaf_identity: _ObservedProcess | None = None
        self._launcher_identity: _ObservedProcess | None = None
        self._leaf_cgroup: int | None = None
        self._launcher_cgroup: int | None = None
        self._broker_writers: tuple[int, int] | None = None
        self._target_challenge: _TargetChallengeBinding | None = None
        self._verified_target_challenge: _VerifiedTargetChallenge | None = None
        self._verified_origin_proof: _VerifiedOriginProof | None = None
        self._native_verification_context: _NativeVerificationContext | None = None
        self._connected: socket.socket | None = None
        self._connection_lock = threading.Lock()
        self._serve_error: BaseException | None = None
        self._closing = threading.Event()

    @property
    def path(self) -> Path:
        """Return the single frontend-connectable RPC socket path."""
        return self._path

    def start(self) -> None:
        """Bind one UID-1000-connectable SeqPacket service before launching frontend."""
        listener = socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
        try:
            listener.bind(os.fspath(self._path))
            os.chown(self._path, _FRONTEND_UID, _FRONTEND_GID)
            self._path.chmod(0o600)
            listener.listen(1)
        except BaseException:
            listener.close()
            raise
        listener.settimeout(0.1)
        self._closing.clear()
        self._listener = listener

    def pin_frontend(self, pid: int) -> None:
        """Pin the exact root-spawned frontend before accepting its queued connect."""
        if self._listener is None or self._frontend_pidfd is not None or pid <= 1:
            raise CoordinatorError("root seat frontend pin is unavailable")
        try:
            stat_record = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            start = int(stat_record[stat_record.rfind(")") + 2 :].split()[19])
            frontend_cgroup = _process_cgroup_inode(pid)
            pidfd = os.pidfd_open(pid)
        except (CoordinatorError, OSError, ValueError, IndexError) as error:
            raise CoordinatorError(
                "root seat frontend identity is unavailable"
            ) from error
        self._frontend_pid = pid
        self._frontend_start = start
        self._frontend_cgroup = frontend_cgroup
        self._frontend_pidfd = pidfd

    def serve_once(self) -> None:
        """Serve the one frontend connection until it closes, with no descriptor relay."""
        listener = self._listener
        if listener is None:
            if self._closing.is_set():
                return
            raise CoordinatorError("root seat service was not started")
        connected: socket.socket | None = None
        try:
            while True:
                try:
                    connected, _address = listener.accept()
                    break
                except TimeoutError:
                    if self._closing.is_set():
                        return
                except OSError:
                    if self._closing.is_set():
                        return
                    raise
            if not self._publish_accepted_connection(connected):
                return
            credentials = connected.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            pid, uid, _gid = struct.unpack("3i", credentials)
            if (
                uid != _FRONTEND_UID
                or pid != self._frontend_pid
                or self._frontend_start is None
                or self._frontend_start != self._process_start(pid)
            ):
                raise CoordinatorError(
                    "root seat service peer is not the pinned frontend"
                )
            while True:
                try:
                    packet = _packet_receive(connected)
                except CoordinatorError:
                    return
                if packet.startswith(b"SSQ\x01"):
                    self._serve_signing(connected, packet)
                elif packet.startswith(b"DQPA\x01"):
                    self._serve_approval(connected, packet)
                elif packet.startswith(_ROOT_PHASE_MAGIC):
                    self._serve_pira_observation(connected, packet)
                elif packet.startswith(b"DQOP\x01"):
                    self._serve_prepared_observation(connected, packet)
                else:
                    raise CoordinatorError("root seat service operation is unknown")
        except BaseException as error:
            if not self._closing.is_set():
                self._serve_error = error
        finally:
            if connected is not None:
                connected.close()
                with self._connection_lock:
                    if self._connected is connected:
                        self._connected = None

    def require_service_healthy(self) -> None:
        """Surface a root service failure recorded by its owned worker thread."""
        if self._serve_error is not None:
            raise CoordinatorError("root seat service failed") from self._serve_error

    def _publish_accepted_connection(self, connected: socket.socket) -> bool:
        """Atomically retain an accepted connection unless teardown already started."""
        with self._connection_lock:
            if self._closing.is_set():
                return False
            self._connected = connected
            return True

    def close(self) -> None:
        """Close root's listener and remove only its own socket name."""
        with self._connection_lock:
            self._closing.set()
            connected = self._connected
            self._connected = None
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        if connected is not None:
            # The frontend may have closed its owned connection before teardown.
            with suppress(OSError):
                connected.shutdown(socket.SHUT_RDWR)
            connected.close()
        self._path.unlink(missing_ok=True)
        if self._frontend_pidfd is not None:
            os.close(self._frontend_pidfd)
            self._frontend_pidfd = None
        for identity in (
            self._leaf_identity,
            self._launcher_identity,
            getattr(self, "_postcommit_child", None),
        ):
            if identity is not None:
                self._broker_observer.close_process_identity(identity)
        self._leaf_identity = self._launcher_identity = self._postcommit_child = None
        final_snapshot = self._final_broker_snapshot
        self._final_broker_snapshot = None
        if (
            final_snapshot is not None
            and final_snapshot.evidence is not self._broker_evidence
        ):
            self._broker_observer.close_broker_owner_evidence(final_snapshot.evidence)

    def native_evidence(self) -> dict[str, object]:
        """Render retained root observations without inventing a guest-proof conclusion."""
        if self._pira is None or self._broker_writers is None:
            raise CoordinatorError("root did not observe the PIRA barrier")
        thread = self._authentication_thread
        if thread is not None:
            thread.join(timeout=15.0)
            if thread.is_alive():
                raise CoordinatorError("root authentication observation did not finish")
        if self._authentication_error is not None:
            raise CoordinatorError(
                "root authentication observation failed"
            ) from self._authentication_error
        if self._authenticating is None:
            raise CoordinatorError("root did not capture AUTHENTICATING")
        pira = self._pira
        initial_broker = _broker_owner_snapshot_report(self._initial_broker_snapshot)
        final_broker = (
            _broker_owner_snapshot_report(self._final_broker_snapshot)
            if self._final_broker_snapshot is not None
            else None
        )
        target_challenge = self._verified_target_challenge
        origin_proof = self._verified_origin_proof
        native_context = self._native_verification_context
        return {
            "broker_owner": {"initial": initial_broker, "final": final_broker},
            "pira": {
                "request_id": pira.request_id.hex(),
                "route_id": pira.route_id.hex(),
                "ticket_digest": pira.ticket_digest.hex(),
                "leaf_pid": pira.leaf_pid,
                "leaf_client_socket_inode": pira.leaf_client_socket_inode,
                "frontend_listener_socket_inode": pira.frontend_listener_socket_inode,
                "frontend_pid": self._frontend_pid,
                "frontend_start_identity": self._frontend_start,
                "frontend_cgroup": self._frontend_cgroup,
                "leaf_identity": {
                    "pid": self._leaf_identity.pid if self._leaf_identity else None,
                    "start_identity": self._leaf_identity.start_time
                    if self._leaf_identity
                    else None,
                    "cgroup": self._leaf_cgroup,
                },
                "scope_launcher": {
                    "pid": pira.launcher_pid,
                    "start_identity": pira.launcher_start_identity,
                    "scope_id": pira.scope_id.hex(),
                    "observed_start_identity": self._launcher_identity.start_time
                    if self._launcher_identity
                    else None,
                    "cgroup": self._launcher_cgroup,
                },
                "stdout_reader": {
                    "fd": pira.stdout_read_fd,
                    "device": pira.stdout_pipe_device,
                    "inode": pira.stdout_pipe_inode,
                    "broker_writer_fd": self._broker_writers[0],
                },
                "stderr_reader": {
                    "fd": pira.stderr_read_fd,
                    "device": pira.stderr_pipe_device,
                    "inode": pira.stderr_pipe_inode,
                    "broker_writer_fd": self._broker_writers[1],
                },
            },
            "verified_target_challenge": {
                "record_base64": base64.b64encode(target_challenge.record).decode(
                    "ascii"
                ),
                "signature_base64": base64.b64encode(target_challenge.signature).decode(
                    "ascii"
                ),
                "signer_base64": base64.b64encode(target_challenge.signer).decode(
                    "ascii"
                ),
                "request_id": target_challenge.binding.request_id.hex(),
                "route_id": target_challenge.binding.route_id.hex(),
                "target_preflight_nonce": target_challenge.binding.target_preflight_nonce.hex(),
                "challenge_digest": target_challenge.binding.challenge_digest.hex(),
            }
            if target_challenge is not None
            else None,
            "verified_origin_proof": {
                "record_base64": base64.b64encode(origin_proof.record).decode("ascii"),
                "signature_base64": base64.b64encode(origin_proof.signature).decode(
                    "ascii"
                ),
                "requester_broker_pin_base64": base64.b64encode(
                    origin_proof.requester_broker_pin
                ).decode("ascii"),
            }
            if origin_proof is not None
            else None,
            "native_verification_context": {
                "current_boot_uuid": native_context.boot_uuid.hex(),
                "current_boot_sha256": native_context.boot_sha256.hex(),
                "profile_epoch": native_context.profile_epoch,
                "policy_generation": native_context.policy_generation,
            }
            if native_context is not None
            else None,
            "prepared_outcome": _raw_native_record(self._prepared_outcome)
            if self._prepared_outcome is not None
            else None,
            "prepared_authentication": _raw_native_record(self._prepared_authentication)
            if self._prepared_authentication is not None
            else None,
            "authenticating": _raw_native_record(self._authenticating),
            "frontend_precommit_fault": _frontend_precommit_fault_report(
                self._frontend_precommit_fault
            )
            if self._frontend_precommit_fault is not None
            else None,
            "owner_precommit_fault": _owner_precommit_fault_report(
                self._owner_precommit_fault
            )
            if self._owner_precommit_fault is not None
            else None,
            "frontend_postcommit_fault": _frontend_postcommit_fault_report(
                self._frontend_postcommit_fault
            )
            if self._frontend_postcommit_fault is not None
            else None,
            "postcommit_committed_outcome": _raw_native_record(
                self._postcommit_committed_outcome
            )
            if self._postcommit_committed_outcome is not None
            else None,
        }

    def native_verification_context(self) -> _NativeVerificationContext:
        """Return the one root-captured profile binding after native verification."""
        context = self._native_verification_context
        if context is None:
            raise CoordinatorError("root native verification context is unavailable")
        return context

    def verify_native_terminal_evidence(
        self,
        *,
        verifier: _NativeEvidenceRuntime,
        outcome: _ObservedNativeOutcome,
        settled_authentication: _ObservedNativeAuthentication,
        expected_exit_code: int,
    ) -> None:
        """Bind root-captured PREPARED/AUTHENTICATING records to the terminal ledger."""
        self.native_evidence()
        if (
            self._pira is None
            or self._prepared_authentication is None
            or self._authenticating is None
            or self._leaf_identity is None
            or self._leaf_cgroup is None
        ):
            raise CoordinatorError("root native evidence is incomplete")
        boot_uuid, boot_sha256 = _current_boot_evidence()
        profile_epoch = _current_profile_epoch()
        if profile_epoch != self._assets.profile_generation:
            raise CoordinatorError("root profile epoch changed from the frozen policy")
        self._native_verification_context = _NativeVerificationContext(
            boot_uuid=boot_uuid,
            boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
        )
        expected = verifier.ExpectedNativeEvidence(
            request_id=self._pira.request_id,
            route_id=self._pira.route_id,
            scope_id=self._pira.scope_id,
            caller_uid=_FRONTEND_UID,
            caller_pid=self._leaf_identity.pid,
            caller_start_identity=self._leaf_identity.start_time,
            caller_cgroup=self._leaf_cgroup,
            broker_pid=self._broker_evidence.identity.pid,
            broker_start_identity=self._broker_evidence.identity.start_time,
            requester_broker_pinned_key=self._configuration.requester_broker_pin.value,
            current_boot_uuid=boot_uuid,
            current_boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
            expected_exit_code=expected_exit_code,
        )
        try:
            verifier.verify_native_evidence(
                outcome,
                self._prepared_authentication,
                self._authenticating,
                settled_authentication,
                expected,
            )
        except ValueError as error:
            raise CoordinatorError(
                "native terminal records do not prove this result"
            ) from error

    def verify_native_precommit_loss_evidence(
        self,
        *,
        verifier: _NativeEvidenceRuntime,
        cancelled_outcome: _ObservedNativeOutcome,
        settled_authentication: _ObservedNativeAuthentication,
    ) -> None:
        """Bind root-retained records to one native cancellation before target commit."""
        self.native_evidence()
        if (
            self._pira is None
            or self._prepared_outcome is None
            or self._prepared_authentication is None
            or self._authenticating is None
            or self._leaf_identity is None
            or self._leaf_cgroup is None
            or (
                self._frontend_precommit_fault is None
                and self._owner_precommit_fault is None
            )
        ):
            raise CoordinatorError("root pre-commit loss evidence is incomplete")
        boot_uuid, boot_sha256 = _current_boot_evidence()
        profile_epoch = _current_profile_epoch()
        if profile_epoch != self._assets.profile_generation:
            raise CoordinatorError("root profile epoch changed from the frozen policy")
        self._native_verification_context = _NativeVerificationContext(
            boot_uuid=boot_uuid,
            boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
        )
        expected = verifier.ExpectedNativeEvidence(
            request_id=self._pira.request_id,
            route_id=self._pira.route_id,
            scope_id=self._pira.scope_id,
            caller_uid=_FRONTEND_UID,
            caller_pid=self._leaf_identity.pid,
            caller_start_identity=self._leaf_identity.start_time,
            caller_cgroup=self._leaf_cgroup,
            broker_pid=self._broker_evidence.identity.pid,
            broker_start_identity=self._broker_evidence.identity.start_time,
            requester_broker_pinned_key=self._configuration.requester_broker_pin.value,
            current_boot_uuid=boot_uuid,
            current_boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
            expected_exit_code=0,
        )
        try:
            verifier.verify_precommit_loss_evidence(
                self._prepared_outcome,
                cancelled_outcome,
                self._prepared_authentication,
                self._authenticating,
                settled_authentication,
                expected,
            )
        except ValueError as error:
            raise CoordinatorError(
                "native records do not prove pre-commit loss"
            ) from error
        self._precommit_loss_settlement_verified = True

    def precommit_loss_request_id(self) -> bytes:
        """Return the PIRA-bound request after the root fault worker has completed."""
        self.native_evidence()
        if self._pira is None or (
            self._frontend_precommit_fault is None
            and self._owner_precommit_fault is None
        ):
            raise CoordinatorError("root pre-commit loss request is unavailable")
        return self._pira.request_id

    def postcommit_loss_request_id(self) -> bytes:
        """Return the request only after the watcher recorded the frontend fault."""
        self.native_evidence()
        if self._pira is None or self._frontend_postcommit_fault is None:
            raise CoordinatorError("root post-commit loss request is unavailable")
        return self._pira.request_id

    def observe_postcommit_child_after_frontend_exit(
        self, frontend_exit_observed_at: int
    ) -> int:
        """Confirm the pinned root job remains live after F has actually exited."""
        child = self._postcommit_child
        frontend_pidfd = self._frontend_pidfd
        fault = self._frontend_postcommit_fault
        if child is None or frontend_pidfd is None or fault is None:
            raise CoordinatorError("root post-commit fault identity is unavailable")
        if frontend_exit_observed_at <= fault.killed_monotonic_ns:
            raise CoordinatorError("frontend exit observation predates fault")
        if self._pidfd_is_live(frontend_pidfd):
            raise CoordinatorError("post-commit frontend is still live")
        if not self._pidfd_is_live(child.pidfd):
            raise CoordinatorError("post-commit child is not live after frontend exit")
        self._broker_observer.require_process_unchanged(child)
        observed_at = time.monotonic_ns()
        if observed_at <= frontend_exit_observed_at:
            raise CoordinatorError(
                "post-commit child observation predates frontend exit"
            )
        return observed_at

    def verify_native_postcommit_loss_evidence(
        self,
        *,
        verifier: _NativeEvidenceRuntime,
        terminal_outcome: _ObservedNativeOutcome,
        settled_authentication: _ObservedNativeAuthentication,
    ) -> None:
        """Bind Root's committed child and post-fault terminal records to one request."""
        self.native_evidence()
        if (
            self._pira is None
            or self._prepared_outcome is None
            or self._prepared_authentication is None
            or self._authenticating is None
            or self._leaf_identity is None
            or self._leaf_cgroup is None
            or self._postcommit_committed_outcome is None
            or self._frontend_postcommit_fault is None
            or self._postcommit_child is None
        ):
            raise CoordinatorError("root post-commit loss evidence is incomplete")
        fault = self._frontend_postcommit_fault
        boot_uuid, boot_sha256 = _current_boot_evidence()
        profile_epoch = _current_profile_epoch()
        if profile_epoch != self._assets.profile_generation:
            raise CoordinatorError("root profile epoch changed from the frozen policy")
        self._native_verification_context = _NativeVerificationContext(
            boot_uuid=boot_uuid,
            boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
        )
        expected = verifier.ExpectedNativeEvidence(
            request_id=self._pira.request_id,
            route_id=self._pira.route_id,
            scope_id=self._pira.scope_id,
            caller_uid=_FRONTEND_UID,
            caller_pid=self._leaf_identity.pid,
            caller_start_identity=self._leaf_identity.start_time,
            caller_cgroup=self._leaf_cgroup,
            broker_pid=self._broker_evidence.identity.pid,
            broker_start_identity=self._broker_evidence.identity.start_time,
            requester_broker_pinned_key=self._configuration.requester_broker_pin.value,
            current_boot_uuid=boot_uuid,
            current_boot_sha256=boot_sha256,
            profile_epoch=profile_epoch,
            policy_generation=self._assets.profile_generation,
            expected_exit_code=0,
        )
        try:
            verifier.verify_postcommit_loss_evidence(
                self._prepared_outcome,
                self._postcommit_committed_outcome,
                terminal_outcome,
                self._prepared_authentication,
                self._authenticating,
                settled_authentication,
                expected,
                fault_monotonic_ns=fault.killed_monotonic_ns,
            )
        except ValueError as error:
            raise CoordinatorError(
                "native records do not prove post-commit loss"
            ) from error
        self._postcommit_loss_settlement_verified = True

    def cleanup_postcommit_original_scope(self) -> tuple[_PinnedProcessCleanup, ...]:
        """Stop the original S2 only after verified post-commit terminal settlement."""
        if (
            self._frontend_postcommit_fault is None
            or not self._postcommit_loss_settlement_verified
        ):
            raise CoordinatorError(
                "root post-commit settlement is unavailable for cleanup"
            )
        identities = tuple(
            identity
            for identity in (self._leaf_identity, self._launcher_identity)
            if identity is not None
        )
        if not identities:
            raise CoordinatorError("root original scope identities are unavailable")
        return _cleanup_pinned_original_processes(self._broker_observer, identities)

    def cleanup_precommit_original_scope(
        self,
    ) -> tuple[_PinnedProcessCleanup, ...]:
        """Stop only retained original leaf/launcher pidfds after verified settlement."""
        if (
            self._frontend_precommit_fault is None
            and self._owner_precommit_fault is None
        ) or not self._precommit_loss_settlement_verified:
            raise CoordinatorError(
                "root pre-commit settlement is unavailable for cleanup"
            )
        identities = tuple(
            identity
            for identity in (self._leaf_identity, self._launcher_identity)
            if identity is not None
        )
        if not identities:
            raise CoordinatorError("root original scope identities are unavailable")
        return _cleanup_pinned_original_processes(self._broker_observer, identities)

    def verify_frontend_binding(self, evidence: _FrontendEvidence) -> None:
        """Rebind F's final leaf and stream claims to root-pinned PIRA observations."""
        if self._pira is None or self._leaf_identity is None:
            raise CoordinatorError(
                "root final frontend binding has no PIRA observation"
            )
        if (
            evidence.leaf_peer_pid <= 1
            or evidence.frontend_listener_socket_inode <= 0
            or evidence.stdout_pipe_inode <= 0
            or evidence.stderr_pipe_inode <= 0
            or evidence.leaf_peer_pid != self._pira.leaf_pid
            or evidence.leaf_peer_pid != self._leaf_identity.pid
            or evidence.frontend_listener_socket_inode
            != self._pira.frontend_listener_socket_inode
            or evidence.stdout_pipe_inode != self._pira.stdout_pipe_inode
            or evidence.stderr_pipe_inode != self._pira.stderr_pipe_inode
        ):
            raise CoordinatorError(
                "frontend final evidence changed root-pinned leaf bindings"
            )

    def _arm_authentication_capture(self, request_id: bytes) -> None:
        """Pause the real polkit daemon before approval and capture its ledger transition."""
        if self._frontend_postcommit_loss:
            self._arm_postcommit_capture(request_id)
            return
        if self._authentication_thread is not None:
            raise CoordinatorError("root authentication capture already exists")
        polkit = self._broker_observer.observe_process_identity(
            _systemd_main_pid("polkit.service")
        )
        try:
            signal.pidfd_send_signal(polkit.pidfd, signal.SIGSTOP)
        except OSError as error:
            self._broker_observer.close_process_identity(polkit)
            raise CoordinatorError(
                "root cannot pause the pinned polkit daemon"
            ) from error
        try:
            stopped_before_approval = _observe_stopped_pinned_process(
                self._broker_observer, polkit, label="polkit daemon"
            )
        except BaseException as error:
            cleanup = _resume_pinned_polkit(self._broker_observer, polkit, error)
            if cleanup is None:
                raise CoordinatorError("root polkit stop observation failed") from error
            raise cleanup from None

        def capture() -> None:
            try:
                deadline = time.monotonic() + 15.0
                while True:
                    try:
                        observed = self._direct_observer.observe_authentication(
                            request_id
                        )
                    except FileNotFoundError:
                        observed = None
                    if observed is not None and observed.state.name == "AUTHENTICATING":
                        self._authenticating = observed
                        if self._frontend_precommit_loss:
                            self._frontend_precommit_fault = (
                                self._kill_pinned_frontend_before_commit(
                                    polkit=polkit,
                                    stopped_before_approval=stopped_before_approval,
                                )
                            )
                        elif self._owner_precommit_loss:
                            self._owner_precommit_fault = (
                                self._kill_pinned_original_leaf_before_commit(
                                    polkit=polkit,
                                    stopped_before_approval=stopped_before_approval,
                                )
                            )
                        return
                    if time.monotonic() >= deadline:
                        raise CoordinatorError("root did not observe AUTHENTICATING")
                    time.sleep(0.02)
            except BaseException as error:
                self._authentication_error = error
            finally:
                self._authentication_error = _resume_pinned_polkit(
                    self._broker_observer,
                    polkit,
                    self._authentication_error,
                )

        thread = threading.Thread(target=capture, name="root-authentication-observer")
        self._authentication_thread = thread
        _start_capture_thread(thread, self._broker_observer, polkit)

    def _arm_postcommit_capture(self, request_id: bytes) -> None:
        """Watch one normal approval through native commit, then kill only F."""
        if self._authentication_thread is not None:
            raise CoordinatorError("root authentication capture already exists")

        def capture() -> None:
            try:
                deadline = time.monotonic() + 20.0
                while True:
                    try:
                        authentication = self._direct_observer.observe_authentication(
                            request_id
                        )
                    except FileNotFoundError:
                        authentication = None
                    if (
                        authentication is not None
                        and authentication.state.name == "AUTHENTICATING"
                    ):
                        self._authenticating = authentication
                        break
                    if time.monotonic() >= deadline:
                        raise CoordinatorError("root did not observe AUTHENTICATING")
                    time.sleep(0.02)
                while True:
                    try:
                        outcome = self._direct_observer.observe_outcome(request_id)
                    except FileNotFoundError:
                        outcome = None
                    if outcome is not None and outcome.state.name == "COMMITTED":
                        self._postcommit_committed_outcome = outcome
                        self._frontend_postcommit_fault = (
                            self._kill_pinned_frontend_after_commit(outcome)
                        )
                        return
                    if time.monotonic() >= deadline:
                        raise CoordinatorError("root did not observe native COMMITTED")
                    time.sleep(0.02)
            except BaseException as error:
                self._authentication_error = error

        thread = threading.Thread(target=capture, name="root-postcommit-observer")
        self._authentication_thread = thread
        thread.start()

    def _kill_pinned_frontend_after_commit(
        self, committed_outcome: _ObservedNativeOutcome
    ) -> _FrontendPostcommitFault:
        """Pin the committed root sleep child, then kill only the still-live frontend."""
        frontend_pid = self._frontend_pid
        frontend_start = self._frontend_start
        frontend_pidfd = self._frontend_pidfd
        child = committed_outcome.committed_child
        if (
            frontend_pid is None
            or frontend_start is None
            or frontend_pidfd is None
            or child is None
        ):
            raise CoordinatorError("root post-commit fault target is unavailable")
        child_pid = getattr(child, "pid", None)
        child_start = getattr(child, "start_identity", None)
        if (
            not isinstance(child_pid, int)
            or child_pid <= 1
            or not isinstance(child_start, int)
            or child_start <= 0
            or self._process_start(frontend_pid) != frontend_start
            or not self._pidfd_is_live(frontend_pidfd)
        ):
            raise CoordinatorError("root post-commit identities are unavailable")
        initial_identity = self._broker_observer.observe_process_identity(child_pid)
        child_identity: _ObservedProcess | None = None
        try:
            if initial_identity.start_time != child_start or not self._pidfd_is_live(
                initial_identity.pidfd
            ):
                raise CoordinatorError(
                    "native committed child pre-exec identity changed"
                )
            initial_is_sleep = False
            if initial_identity.real_uid == 0 and initial_identity.effective_uid == 0:
                try:
                    _require_exact_sleep_child(initial_identity)
                except CoordinatorError:
                    pass
                else:
                    initial_is_sleep = True
            if not (
                initial_is_sleep
                or _is_expected_pkexec_transition_child(initial_identity)
                or _is_expected_held_child(
                    initial_identity, self._broker_evidence.identity
                )
            ):
                raise CoordinatorError(
                    "native committed child initial executable is unexpected"
                )
            deadline = time.monotonic() + _POSTCOMMIT_TRANSITION_SECONDS
            child_argv: tuple[str, str] | None = None
            while child_identity is None:
                try:
                    observed = self._broker_observer.observe_process_identity(child_pid)
                except RuntimeError as error:
                    if not self._pidfd_is_live(initial_identity.pidfd):
                        raise CoordinatorError(
                            "native committed child died during transition"
                        ) from error
                    if time.monotonic() >= deadline:
                        raise CoordinatorError(
                            "native committed child did not become root sleep"
                        ) from error
                    time.sleep(0.02)
                    continue
                try:
                    if observed.start_time != child_start:
                        raise CoordinatorError(
                            "native committed child start identity changed"
                        )
                    if observed.real_uid == 0 and observed.effective_uid == 0:
                        try:
                            child_argv = _require_exact_sleep_child(observed)
                        except CoordinatorError:
                            if not _is_expected_pkexec_transition_child(observed):
                                raise
                        else:
                            child_identity = observed
                            continue
                    elif (
                        observed.real_uid == _FRONTEND_UID
                        and observed.effective_uid == 0
                    ):
                        if not _is_expected_pkexec_transition_child(observed):
                            raise CoordinatorError(
                                "native committed child identity changed"
                            )
                    elif not _is_expected_held_child(
                        observed, self._broker_evidence.identity
                    ):
                        raise CoordinatorError(
                            "native committed child identity changed"
                        )
                except BaseException:
                    self._broker_observer.close_process_identity(observed)
                    raise
                self._broker_observer.close_process_identity(observed)
                if not self._pidfd_is_live(initial_identity.pidfd):
                    raise CoordinatorError(
                        "native committed child died during transition"
                    )
                if time.monotonic() >= deadline:
                    raise CoordinatorError(
                        "native committed child did not become root sleep"
                    )
                time.sleep(0.02)
            if child_argv is None:
                raise CoordinatorError("native committed child argv is unavailable")
            if not self._pidfd_is_live(child_identity.pidfd):
                raise CoordinatorError(
                    "native committed child is not live before fault"
                )
            before = time.monotonic_ns()
            signal.pidfd_send_signal(frontend_pidfd, signal.SIGKILL)
            killed_at = time.monotonic_ns()
            if not self._pidfd_is_live(child_identity.pidfd):
                raise CoordinatorError("native committed child died with frontend")
            self._broker_observer.require_process_unchanged(child_identity)
            after = time.monotonic_ns()
        except BaseException:
            if child_identity is not None:
                self._broker_observer.close_process_identity(child_identity)
            raise
        finally:
            self._broker_observer.close_process_identity(initial_identity)
        self._postcommit_child = child_identity
        return _FrontendPostcommitFault(
            frontend_pid=frontend_pid,
            frontend_start_identity=frontend_start,
            child_pid=child_identity.pid,
            child_start_identity=child_identity.start_time,
            child_real_uid=child_identity.real_uid,
            child_effective_uid=child_identity.effective_uid,
            child_executable_device=child_identity.executable_device,
            child_executable_inode=child_identity.executable_inode,
            child_executable_sha256=child_identity.executable_sha256,
            child_argv=child_argv,
            child_live_before_fault_monotonic_ns=before,
            killed_monotonic_ns=killed_at,
            child_live_after_fault_monotonic_ns=after,
        )

    def _kill_pinned_frontend_before_commit(
        self,
        *,
        polkit: _ObservedProcess,
        stopped_before_approval: _StoppedProcessObservation,
    ) -> _FrontendPrecommitFault:
        """Kill only the root-pinned frontend after AUTHENTICATING and before SIGCONT."""
        frontend_pid = self._frontend_pid
        frontend_start = self._frontend_start
        frontend_pidfd = self._frontend_pidfd
        leaf = self._leaf_identity
        if (
            frontend_pid is None
            or frontend_start is None
            or frontend_pidfd is None
            or leaf is None
        ):
            raise CoordinatorError("root pinned frontend fault target is unavailable")
        if self._process_start(frontend_pid) != frontend_start:
            raise CoordinatorError("root pinned frontend identity changed before fault")
        self._broker_observer.require_process_unchanged(leaf)
        stopped_at_frontend_kill = _observe_stopped_pinned_process(
            self._broker_observer, polkit, label="polkit daemon"
        )
        try:
            signal.pidfd_send_signal(frontend_pidfd, signal.SIGKILL)
        except OSError as error:
            raise CoordinatorError("root cannot kill the pinned frontend") from error
        return _FrontendPrecommitFault(
            polkit_before_approval=stopped_before_approval,
            polkit_at_frontend_kill=stopped_at_frontend_kill,
            frontend_pid=frontend_pid,
            frontend_start_identity=frontend_start,
            original_leaf_pid=leaf.pid,
            original_leaf_start_identity=leaf.start_time,
            killed_monotonic_ns=time.monotonic_ns(),
        )

    def _kill_pinned_original_leaf_before_commit(
        self,
        *,
        polkit: _ObservedProcess,
        stopped_before_approval: _StoppedProcessObservation,
    ) -> _OwnerPrecommitFault:
        """Kill only the pinned leaf while its frontend and S2 guardian remain live."""
        frontend_pid = self._frontend_pid
        frontend_start = self._frontend_start
        frontend_pidfd = self._frontend_pidfd
        leaf = self._leaf_identity
        guardian = self._launcher_identity
        if (
            frontend_pid is None
            or frontend_start is None
            or frontend_pidfd is None
            or leaf is None
            or guardian is None
            or leaf.pid == guardian.pid
        ):
            raise CoordinatorError("root pinned owner fault target is unavailable")
        if self._process_start(
            frontend_pid
        ) != frontend_start or not self._pidfd_is_live(frontend_pidfd):
            raise CoordinatorError("root pinned frontend changed before owner fault")
        self._broker_observer.require_process_unchanged(leaf)
        self._broker_observer.require_process_unchanged(guardian)
        leaf_parent_pid = _pinned_process_parent_pid(
            self._broker_observer, leaf, label="original leaf"
        )
        if leaf_parent_pid != guardian.pid:
            raise CoordinatorError(
                "root pinned original leaf is not the guardian child"
            )
        stopped_at_leaf_kill = _observe_stopped_pinned_process(
            self._broker_observer, polkit, label="polkit daemon"
        )
        try:
            signal.pidfd_send_signal(leaf.pidfd, signal.SIGKILL)
        except OSError as error:
            raise CoordinatorError(
                "root cannot kill the pinned original leaf"
            ) from error
        return _OwnerPrecommitFault(
            polkit_before_approval=stopped_before_approval,
            polkit_at_leaf_kill=stopped_at_leaf_kill,
            frontend_pid=frontend_pid,
            frontend_start_identity=frontend_start,
            scope_guardian_pid=guardian.pid,
            scope_guardian_start_identity=guardian.start_time,
            original_leaf_pid=leaf.pid,
            original_leaf_start_identity=leaf.start_time,
            original_leaf_parent_pid=leaf_parent_pid,
            killed_monotonic_ns=time.monotonic_ns(),
        )

    def _serve_prepared_observation(
        self, connected: socket.socket, packet: bytes
    ) -> None:
        """Capture both native PREPARED records before F first reads its challenge."""
        if self._pira is None or self._prepared_outcome is not None:
            raise CoordinatorError("root prepared observation is unavailable")
        request_id, route_id = _rpc_fields(packet, magic=b"DQOP\x01", count=2)
        if request_id != self._pira.request_id or route_id != self._pira.route_id:
            raise CoordinatorError("root prepared observation changed PIRA binding")
        deadline = time.monotonic() + _PREPARED_OBSERVATION_SECONDS
        while True:
            try:
                outcome = self._direct_observer.observe_outcome(request_id)
                authentication = self._direct_observer.observe_authentication(
                    request_id
                )
            except FileNotFoundError:
                if time.monotonic() >= deadline:
                    raise CoordinatorError(
                        "root did not observe both native PREPARED records"
                    ) from None
                time.sleep(0.02)
                continue
            if (
                outcome.state.name != "PREPARED"
                or authentication.state.name != "PREPARED"
            ):
                raise CoordinatorError(
                    "root did not observe both native PREPARED records"
                )
            break
        self.recapture_broker_owner()
        self._prepared_outcome = outcome
        self._prepared_authentication = authentication
        _packet_send(connected, _rpc_packet(b"DQOK\x01", (b"prepared",)))

    def _serve_pira_observation(self, connected: socket.socket, packet: bytes) -> None:
        """Block PIPB until root independently sees both leaf readers and Broker writers."""
        if self._pira is not None:
            raise CoordinatorError("root PIRA observation already exists")
        observed = _decode_root_phase_packet(packet)
        leaf = self._broker_observer.observe_process_identity(observed.leaf_pid)
        launcher = self._broker_observer.observe_process_identity(observed.launcher_pid)
        try:
            if (
                leaf.real_uid != _FRONTEND_UID
                or leaf.effective_uid != _FRONTEND_UID
                or launcher.real_uid != _FRONTEND_UID
                or launcher.effective_uid != _FRONTEND_UID
                or launcher.start_time != observed.launcher_start_identity
                or self._frontend_cgroup is None
                or not _process_has_socket(
                    pid=leaf.pid, inode=observed.leaf_client_socket_inode
                )
            ):
                raise CoordinatorError("root scope launcher identity changed")
            leaf_cgroup = _process_cgroup_inode(leaf.pid)
            launcher_cgroup = _process_cgroup_inode(launcher.pid)
            if leaf_cgroup != launcher_cgroup:
                raise CoordinatorError("root leaf is outside the observed S2 cgroup")
            if leaf_cgroup == self._frontend_cgroup:
                raise CoordinatorError("frontend is inside the observed S2 cgroup")
            if self._frontend_pid is None or any(
                _process_has_pipe(pid=pid, device=device, inode=inode)
                for pid in (os.getpid(), self._frontend_pid)
                for device, inode in (
                    (observed.stdout_pipe_device, observed.stdout_pipe_inode),
                    (observed.stderr_pipe_device, observed.stderr_pipe_inode),
                )
            ):
                raise CoordinatorError(
                    "root or frontend retained a command pipe reader"
                )
            if not _process_has_socket(
                pid=self._frontend_pid,
                inode=observed.frontend_listener_socket_inode,
            ):
                raise CoordinatorError("frontend listener socket does not match PIRA")
            _checked_pipe_fd(
                pid=leaf.pid,
                descriptor=observed.stdout_read_fd,
                device=observed.stdout_pipe_device,
                inode=observed.stdout_pipe_inode,
                writable=False,
            )
            _checked_pipe_fd(
                pid=leaf.pid,
                descriptor=observed.stderr_read_fd,
                device=observed.stderr_pipe_device,
                inode=observed.stderr_pipe_inode,
                writable=False,
            )
            self.recapture_broker_owner()
            writers = (
                _broker_pipe_writer(
                    broker_pid=self._broker_evidence.identity.pid,
                    device=observed.stdout_pipe_device,
                    inode=observed.stdout_pipe_inode,
                ),
                _broker_pipe_writer(
                    broker_pid=self._broker_evidence.identity.pid,
                    device=observed.stderr_pipe_device,
                    inode=observed.stderr_pipe_inode,
                ),
            )
        except BaseException:
            self._broker_observer.close_process_identity(leaf)
            self._broker_observer.close_process_identity(launcher)
            raise
        self._pira = observed
        self._leaf_identity = leaf
        self._launcher_identity = launcher
        self._leaf_cgroup = leaf_cgroup
        self._launcher_cgroup = launcher_cgroup
        self._broker_writers = writers
        _packet_send(connected, _rpc_packet(b"DQOA\x01", (b"pira",)))

    def recapture_broker_owner(self) -> None:
        """Retain the latest fixed OFD/listener snapshot under the frozen identity."""
        identity = self._broker_evidence.identity
        refreshed = _observe_installed_broker(
            self._broker_observer,
            _BrokerExpectation(
                pid=identity.pid,
                start_time=identity.start_time,
                executable_sha256=identity.executable_sha256,
            ),
        )
        try:
            _require_unchanged_broker_owner(self._broker_evidence, refreshed)
        except BaseException:
            self._broker_observer.close_broker_owner_evidence(refreshed)
            raise
        snapshot = _BrokerOwnerSnapshot(
            evidence=refreshed, captured_monotonic_ns=time.monotonic_ns()
        )
        previous = self._final_broker_snapshot
        if previous is not None:
            try:
                self._broker_observer.close_broker_owner_evidence(previous.evidence)
            except BaseException:
                self._broker_observer.close_broker_owner_evidence(refreshed)
                raise
        self._final_broker_snapshot = snapshot

    def target_challenge_binding(self) -> _TargetChallengeBinding:
        """Return the one root-verified challenge that a final PTXR must bind."""
        if self._target_challenge is None:
            raise CoordinatorError("root did not verify a target challenge")
        return self._target_challenge

    @staticmethod
    def _process_start(pid: int) -> int:
        """Read the procfs start identity for the already pidfd-pinned frontend."""
        try:
            record = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            return int(record[record.rfind(")") + 2 :].split()[19])
        except (OSError, ValueError, IndexError) as error:
            raise CoordinatorError("root seat frontend identity changed") from error

    @staticmethod
    def _pidfd_is_live(pidfd: int) -> bool:
        """Return whether the retained pidfd has no terminal readiness event."""
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        return not poller.poll(0)

    def _serve_signing(self, connected: socket.socket, packet: bytes) -> None:
        from privilege_protocol import BrokerPurpose, PublicKey, verify_broker_record
        from privilege_protocol_v2 import (
            approval_record_v2_for_challenge,
            decode_challenge_v2,
        )
        from privilege_seat_signing_wire import (
            SeatSigningBootProofRequest,
            SeatSigningBootProofSuccess,
            SeatSigningObservationSuccess,
            decode_seat_signing_request,
            encode_seat_signing_response,
        )
        from privilege_seat_wire import (
            SeatBootProof,
            SeatObservation,
            SeatObservationState,
            SignedSeatBootProof,
            SignedSeatObservation,
            encode_seat_boot_proof_record,
            encode_seat_observation_record,
        )

        request = decode_seat_signing_request(packet)
        if isinstance(request, SeatSigningBootProofRequest):
            verified = verify_broker_record(
                request.target_challenge_record,
                request.target_challenge_signature,
                self._configuration.target_broker_pin,
                BrokerPurpose.CHALLENGE_V2,
            )
            challenge = decode_challenge_v2(verified.record)
            if (
                verified.record != request.target_challenge_record
                or challenge.route_id != self._configuration.route_id
                or challenge.requester != self._configuration.requester_identity
                or challenge.target != self._configuration.target_identity
                or challenge.seat != b"laptop"
                or challenge.selected_key.decode("ascii")
                != self._configuration.selected_key_fingerprint
            ):
                raise CoordinatorError("seat boot proof challenge changed enrollment")
            binding = _TargetChallengeBinding(
                request_id=challenge.request_id,
                route_id=challenge.route_id,
                target_preflight_nonce=challenge.target_preflight_nonce,
                challenge_digest=approval_record_v2_for_challenge(
                    challenge
                ).challenge_digest,
            )
            retained_challenge = _VerifiedTargetChallenge(
                binding=binding,
                record=request.target_challenge_record,
                signature=request.target_challenge_signature,
                signer=verified.key.value,
            )
            if self._target_challenge is None:
                self._target_challenge = binding
                self._verified_target_challenge = retained_challenge
            elif (
                self._target_challenge != binding
                or self._verified_target_challenge != retained_challenge
            ):
                raise CoordinatorError("root target challenge changed during one proof")
            try:
                seat_boot = bytes.fromhex(self._assets.profile_boot_sha256)
            except ValueError as error:
                raise CoordinatorError(
                    "frozen seat boot identity is invalid"
                ) from error
            proof = SeatBootProof(
                request_id=challenge.request_id,
                route_id=challenge.route_id,
                target_preflight_nonce=challenge.target_preflight_nonce,
                target_broker=self._configuration.target_broker_pin,
                target_route=PublicKey(challenge.target),
                seat_broker=PublicKey(
                    base64.b64decode(self._assets.seat_broker_pin, validate=True)
                ),
                seat_route=PublicKey(challenge.seat),
                target_boot_identity=challenge.broker_boot_identity,
                seat_boot_identity=seat_boot,
            )
            record = encode_seat_boot_proof_record(proof)
            response = SeatSigningBootProofSuccess(
                SignedSeatBootProof(
                    proof=proof,
                    signature=_broker_signature(
                        assets=self._assets,
                        purpose="seat-boot-proof-v1",
                        record=record,
                    ),
                )
            )
        else:
            observation = SeatObservation(
                context=request.challenge.context,
                freshness_nonce=request.challenge.freshness_nonce,
                sequence=request.challenge.sequence,
                state=SeatObservationState.UNLOCKED,
            )
            record = encode_seat_observation_record(observation)
            response = SeatSigningObservationSuccess(
                SignedSeatObservation(
                    observation=observation,
                    signature=_broker_signature(
                        assets=self._assets,
                        purpose="seat-observation-v1",
                        record=record,
                    ),
                )
            )
        _packet_send(connected, encode_seat_signing_response(response))

    def _serve_approval(self, connected: socket.socket, packet: bytes) -> None:
        from privilege_origin_v2 import (
            OriginProofEnrollment,
            OriginProofSidecar,
            OriginProofVerifier,
        )
        from privilege_protocol_v2 import (
            approval_record_v2_for_challenge,
            decode_challenge_v2,
            encode_approval_record_v2,
        )
        from privilege_target_admission_probe import (
            SignedTargetAdmissionProbe,
            decode_target_admission_probe,
        )
        from privilege_target_verifier import NativeTargetExchangeSignatureVerifier

        (
            frame,
            signature,
            origin_record,
            origin_signature,
            probe_record,
            probe_signature,
        ) = _rpc_fields(packet, magic=b"DQPA\x01", count=6)
        retained_challenge = self._verified_target_challenge
        if (
            retained_challenge is None
            or frame != retained_challenge.record
            or signature != retained_challenge.signature
        ):
            raise CoordinatorError("PAP2 challenge is not root-verified")
        challenge = decode_challenge_v2(frame)
        if (
            challenge.route_id != self._configuration.route_id
            or challenge.requester != self._configuration.requester_identity
            or challenge.target != self._configuration.target_identity
            or challenge.seat != b"laptop"
            or challenge.selected_key.decode("ascii")
            != self._configuration.selected_key_fingerprint
        ):
            raise CoordinatorError("PAP2 challenge changed enrollment")
        origin = OriginProofVerifier(
            enrollment=OriginProofEnrollment(
                requester_broker=self._configuration.requester_broker_pin,
                route_id=self._configuration.route_id,
            )
        ).verify(challenge, OriginProofSidecar(origin_record, origin_signature))
        if origin is None:
            raise CoordinatorError("PAP2 origin proof is not native-verified")
        probe = decode_target_admission_probe(probe_record)
        signed_probe = SignedTargetAdmissionProbe(
            probe=probe,
            record=probe_record,
            signature=probe_signature,
            signer=self._configuration.target_broker_pin,
        )
        approval = approval_record_v2_for_challenge(challenge)
        if not NativeTargetExchangeSignatureVerifier().verify_admission_probe(
            signed_probe,
            broker_pin=self._configuration.target_broker_pin,
            route_id=challenge.route_id,
            request_id=challenge.request_id,
            seat_nonce=probe.seat_nonce,
            challenge_digest=approval.challenge_digest,
            target_boot_identity=challenge.broker_boot_identity,
        ):
            raise CoordinatorError("PAP2 target admission is not native-verified")
        retained_origin = _VerifiedOriginProof(
            record=origin_record,
            signature=origin_signature,
            requester_broker_pin=self._configuration.requester_broker_pin.value,
        )
        if (
            self._verified_origin_proof is not None
            and self._verified_origin_proof != retained_origin
        ):
            raise CoordinatorError("PAP2 origin proof changed during one proof")
        self._verified_origin_proof = retained_origin
        self._arm_authentication_capture(challenge.request_id)
        _packet_send(
            connected,
            _rpc_packet(
                b"DQPR\x01",
                (_approval_signature(record=encode_approval_record_v2(approval)),),
            ),
        )


@final
class _FrontendSeatClient:
    """UID-1000 client for root's fixed signing socket; it passes no FDs onward."""

    def __init__(self, *, path: Path, configuration: PublicRouteConfiguration) -> None:
        self._configuration = configuration
        self._endpoint = socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
        )
        self._endpoint.connect(os.fspath(path))
        self._exchange_lock = threading.Lock()

    def close(self) -> None:
        """Close this frontend-owned private connection."""
        self._endpoint.close()

    def _exchange(self, packet: bytes) -> bytes:
        """Keep each request/reply pair atomic across the freshness worker and main flow."""
        with self._exchange_lock:
            _packet_send(self._endpoint, packet)
            return _packet_receive(self._endpoint)

    def boot_proof(self, request: object) -> SignedSeatBootProof:
        from privilege_seat_signing_wire import (
            SeatSigningBootProofRequest,
            SeatSigningBootProofSuccess,
            SeatSigningOperation,
            decode_seat_signing_response,
            encode_seat_signing_request,
        )

        if not isinstance(request, SeatSigningBootProofRequest):
            raise CoordinatorError("frontend seat boot request is invalid")
        reply = self._exchange(encode_seat_signing_request(request))
        response = decode_seat_signing_response(
            reply, expected=SeatSigningOperation.BOOT_PROOF
        )
        if not isinstance(response, SeatSigningBootProofSuccess):
            raise CoordinatorError("root refused the verified seat boot proof")
        return response.proof

    def observation(self, challenge: object) -> SignedSeatObservation:
        from privilege_seat_signing_wire import (
            SeatSigningObservationRequest,
            SeatSigningObservationSuccess,
            SeatSigningOperation,
            decode_seat_signing_response,
            encode_seat_signing_request,
        )
        from privilege_seat_wire import SeatFreshnessChallenge

        if not isinstance(challenge, SeatFreshnessChallenge):
            raise CoordinatorError("frontend seat freshness challenge is invalid")
        reply = self._exchange(
            encode_seat_signing_request(SeatSigningObservationRequest(challenge))
        )
        response = decode_seat_signing_response(
            reply, expected=SeatSigningOperation.OBSERVATION
        )
        if not isinstance(response, SeatSigningObservationSuccess):
            raise CoordinatorError("root refused the verified seat observation")
        return response.observation

    def approval(
        self,
        *,
        frame: bytes,
        signature: bytes,
        origin_record: bytes,
        origin_signature: bytes,
        probe_record: bytes,
        probe_signature: bytes,
    ) -> bytes:
        """Request exactly one PAP2 only after the frontend verified target admission."""
        reply = self._exchange(
            _rpc_packet(
                b"DQPA\x01",
                (
                    frame,
                    signature,
                    origin_record,
                    origin_signature,
                    probe_record,
                    probe_signature,
                ),
            )
        )
        (pap_signature,) = _rpc_fields(reply, magic=b"DQPR\x01", count=1)
        return pap_signature

    def observe_pira(
        self,
        *,
        receipt: _LeafReceipt,
        leaf_pid: int,
        leaf_client_socket_inode: int,
        frontend_listener_socket_inode: int,
        scope: _ScopeWithPrepared,
    ) -> None:
        """Require root's independent pre-PIPB pipe observation without passing FDs."""
        prepared = scope.prepared
        packet = _root_phase_packet(
            phase="pira",
            request_id=receipt.request_id,
            route_id=receipt.route_id,
            ticket_digest=receipt.ticket_digest,
            leaf_pid=leaf_pid,
            leaf_client_socket_inode=leaf_client_socket_inode,
            frontend_listener_socket_inode=frontend_listener_socket_inode,
            launcher_pid=prepared.launcher_pid,
            launcher_start_identity=prepared.launcher_start_identity,
            scope_id=prepared.scope_id,
            stdout_read_fd=receipt.stdout_read_fd,
            stdout_pipe_device=receipt.stdout_pipe_device,
            stdout_pipe_inode=receipt.stdout_pipe_inode,
            stderr_read_fd=receipt.stderr_read_fd,
            stderr_pipe_device=receipt.stderr_pipe_device,
            stderr_pipe_inode=receipt.stderr_pipe_inode,
        )
        reply = self._exchange(packet)
        (phase,) = _rpc_fields(reply, magic=b"DQOA\x01", count=1)
        if phase != _ROOT_PHASE_PIRA:
            raise CoordinatorError("root refused the PIRA observation barrier")

    def observe_prepared(self, *, request_id: bytes, route_id: bytes) -> None:
        """Require root's raw OAPR and ledger reads before PIPB reaches the leaf."""
        reply = self._exchange(_rpc_packet(b"DQOP\x01", (request_id, route_id)))
        (phase,) = _rpc_fields(reply, magic=b"DQOK\x01", count=1)
        if phase != b"prepared":
            raise CoordinatorError("root refused the prepared observation barrier")


@final
class _SoftwareSeatController:
    """Frontend adapter that probes pending target state before one root PAP2 RPC."""

    def __init__(
        self,
        *,
        target: TargetExchangeClient,
        configuration: PublicRouteConfiguration,
        client: _FrontendSeatClient,
    ) -> None:
        self._target = target
        self._configuration = configuration
        self._client = client

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        from privilege_challenge_v2 import SignedChallengeV2Envelope
        from privilege_origin_v2 import OriginProofSidecar
        from privilege_protocol_v2 import (
            approval_record_v2_for_challenge,
            decode_challenge_v2,
            encode_approval_record_v2,
        )
        from privilege_seat_v2 import ApprovalV2
        from privilege_target_exchange import SignedTargetChallenge

        if not isinstance(envelope, SignedChallengeV2Envelope) or not isinstance(
            origin_sidecar, OriginProofSidecar
        ):
            raise CoordinatorError("frontend PAP2 inputs are invalid")
        challenge = decode_challenge_v2(envelope.frame)
        signed = SignedTargetChallenge(
            challenge=challenge,
            frame=envelope.frame,
            signature=envelope.signature,
            signer=self._configuration.target_broker_pin,
            origin_record=origin_sidecar.record,
            origin_signature=origin_sidecar.signature,
            origin_signer=self._configuration.requester_broker_pin,
        )
        probe = self._target.admission_probe(
            challenge=signed, seat_nonce=os.urandom(32)
        )
        signature = self._client.approval(
            frame=envelope.frame,
            signature=envelope.signature,
            origin_record=origin_sidecar.record,
            origin_signature=origin_sidecar.signature,
            probe_record=probe.record,
            probe_signature=probe.signature,
        )
        return ApprovalV2(
            approval_record=encode_approval_record_v2(
                approval_record_v2_for_challenge(challenge)
            ),
            signature=signature,
        )


def _load_dynamic_module(path: Path, *, label: str) -> ModuleType:
    """Register one unique module during execution and remove it if execution fails."""
    global _dynamic_module_serial
    with _DYNAMIC_MODULE_LOCK:
        _dynamic_module_serial += 1
        module_name = f"_omarchy_privilege_lab_{label}_{_dynamic_module_serial}"
        if module_name in sys.modules:
            raise CoordinatorError("root dynamic module name is already occupied")
    specification = importlib.util.spec_from_file_location(module_name, path)
    if specification is None or specification.loader is None:
        raise CoordinatorError("root dynamic module cannot be loaded")
    module = importlib.util.module_from_spec(specification)
    sys.modules[module_name] = module
    try:
        specification.loader.exec_module(module)
    except BaseException:
        if sys.modules.get(module_name) is module:
            del sys.modules[module_name]
        raise
    if sys.modules.get(module_name) is not module:
        raise CoordinatorError(
            "root dynamic module registration changed during execution"
        )
    return module


def _load_direct_proof(path: Path) -> _DirectProofRuntime:
    """Load the adjacent reviewed leaf implementation with its module registered."""
    module = _load_dynamic_module(path, label="direct_queued_proof")
    if not isinstance(module, _DirectProofRuntime):
        raise CoordinatorError("direct queued proof runtime has an unexpected surface")
    return module


def _load_observer(
    path: Path, *, queued: bool
) -> _QueuedProofObserver | _DirectQueuedObserver:
    """Load one adjacent read-only observer with its module registered."""
    module = _load_dynamic_module(path, label=path.stem.replace("-", "_"))
    if queued and _is_queued_proof_observer(module):
        return module
    if not queued and _is_direct_queued_observer(module):
        return module
    raise CoordinatorError("root observer has an unexpected surface")


def _load_native_evidence(path: Path) -> _NativeEvidenceRuntime:
    """Load the pure sibling verifier with its module registered."""
    module = _load_dynamic_module(path, label=path.stem.replace("-", "_"))
    if not _is_native_evidence_runtime(module):
        raise CoordinatorError(
            "root native evidence verifier has an unexpected surface"
        )
    return module


def _load_output_fixture(path: Path) -> _OutputFixtureRuntime:
    """Load the adjacent root-only output-fixture witness with a narrow surface."""
    module = _load_dynamic_module(path, label=path.stem.replace("-", "_"))
    if not _is_output_fixture_runtime(module):
        raise CoordinatorError("root output fixture witness has an unexpected surface")
    return module


def _systemd_main_pid(unit: str) -> int:
    """Read an installed service's systemd MainPID before a root observation."""
    try:
        completed = subprocess.run(
            ("/usr/bin/systemctl", "show", "--value", "--property", "MainPID", unit),
            capture_output=True,
            check=False,
            env={"PATH": "/usr/bin:/bin"},
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CoordinatorError("installed service identity is unavailable") from error
    if completed.returncode != 0 or completed.stderr:
        raise CoordinatorError("installed service identity is unavailable")
    try:
        text = completed.stdout.decode("ascii").strip()
        pid = int(text)
    except (UnicodeDecodeError, ValueError) as error:
        raise CoordinatorError("installed service MainPID is invalid") from error
    if pid <= 1:
        raise CoordinatorError("installed service MainPID is invalid")
    return pid


def _frozen_broker_sha256(manifest_path: Path = _FROZEN_CANDIDATE_MANIFEST) -> str:
    """Read the frozen candidate's one canonical native-Broker artifact hash."""
    try:
        document: object = json.loads(manifest_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CoordinatorError("frozen candidate manifest is unavailable") from error
    if not _json_object(document) or set(document) != {
        "artifacts",
        "proof_provider",
        "required_local_inputs",
        "state",
        "unavailable_roles",
        "version",
    }:
        raise CoordinatorError("frozen candidate manifest is invalid")
    artifacts = document.get("artifacts")
    if not _json_object(artifacts):
        raise CoordinatorError("frozen candidate manifest is invalid")
    broker = artifacts.get("native_broker")
    if not _json_object(broker) or set(broker) != {
        "mode",
        "owner",
        "path",
        "payload",
        "sha256",
    }:
        raise CoordinatorError("frozen candidate native Broker is invalid")
    digest = broker.get("sha256")
    if (
        broker.get("path") != "native/privilege-broker"
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise CoordinatorError("frozen candidate native Broker is invalid")
    return digest


def _observe_installed_broker(
    observer: _QueuedProofObserver, expectation: _BrokerExpectation | None = None
) -> _ObservedBroker:
    """Acquire root's one retained, read-only installed-Broker observation."""
    if expectation is not None:
        return observer.observe_installed_broker(expectation)
    pid = _systemd_main_pid("omarchy-privilege-broker.service")
    identity = observer.observe_process_identity(pid)
    try:
        try:
            executable = Path(f"/proc/{pid}/exe").resolve(strict=True)
        except OSError as error:
            raise CoordinatorError(
                "installed Broker executable is unavailable"
            ) from error
        if executable != _INSTALLED_BROKER:
            raise CoordinatorError("installed Broker executable path changed")
        return observer.observe_installed_broker(
            _BrokerExpectation(
                pid=identity.pid,
                start_time=identity.start_time,
                executable_sha256=_frozen_broker_sha256(),
            )
        )
    finally:
        observer.close_process_identity(identity)


def _checked_pipe_fd(
    *, pid: int, descriptor: int, device: int, inode: int, writable: bool
) -> None:
    """Check one process-owned anonymous pipe end through read-only procfs metadata."""
    try:
        metadata = Path(f"/proc/{pid}/fd/{descriptor}").stat()
        records = Path(f"/proc/{pid}/fdinfo/{descriptor}").read_text(encoding="ascii")
    except OSError as error:
        raise CoordinatorError(
            "root cannot inspect observed pipe descriptor"
        ) from error
    if metadata.st_dev != device or metadata.st_ino != inode:
        raise CoordinatorError("root observed pipe identity changed")
    flags = next(
        (line[6:] for line in records.splitlines() if line.startswith("flags:")), None
    )
    if flags is None:
        raise CoordinatorError("root observed pipe flags are unavailable")
    try:
        access = int(flags.strip(), 8) & os.O_ACCMODE
    except ValueError as error:
        raise CoordinatorError("root observed pipe flags are invalid") from error
    if (writable and access == os.O_RDONLY) or (not writable and access != os.O_RDONLY):
        raise CoordinatorError("root observed pipe direction is invalid")


def _process_cgroup_inode(pid: int) -> int:
    """Return the exact unified-cgroup inode for one root-observed process."""
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise CoordinatorError("root cannot read observed process cgroup") from error
    paths = [line[3:] for line in lines if line.startswith("0::/")]
    if len(paths) != 1 or not paths[0].startswith("/"):
        raise CoordinatorError("root observed process cgroup is invalid")
    try:
        return (Path("/sys/fs/cgroup") / paths[0].lstrip("/")).stat().st_ino
    except OSError as error:
        raise CoordinatorError("root cannot stat observed process cgroup") from error


def _broker_pipe_writer(*, broker_pid: int, device: int, inode: int) -> int:
    """Find the Broker's writable endpoint without duplicating or proxying it."""
    try:
        with os.scandir(f"/proc/{broker_pid}/fd") as entries:
            descriptors = tuple(
                int(entry.name)
                for entry in entries
                if entry.name.isascii() and entry.name.isdecimal()
            )
    except OSError as error:
        raise CoordinatorError("root cannot inspect Broker descriptors") from error
    for descriptor in descriptors:
        try:
            _checked_pipe_fd(
                pid=broker_pid,
                descriptor=descriptor,
                device=device,
                inode=inode,
                writable=True,
            )
        except CoordinatorError:
            continue
        return descriptor
    raise CoordinatorError("Broker has no observed writable output pipe")


def _process_has_pipe(*, pid: int, device: int, inode: int) -> bool:
    """Check procfs only; this never opens, duplicates, or relays a pipe descriptor."""
    try:
        with os.scandir(f"/proc/{pid}/fd") as entries:
            return any(
                (details := Path(entry.path).stat()).st_dev == device
                and details.st_ino == inode
                for entry in entries
                if entry.name.isascii() and entry.name.isdecimal()
            )
    except OSError as error:
        raise CoordinatorError(
            "root cannot inspect process pipe descriptors"
        ) from error


def _process_has_socket(*, pid: int, inode: int) -> bool:
    """Require the root-pinned leaf still owns the reported notification socket inode."""
    try:
        with os.scandir(f"/proc/{pid}/fd") as entries:
            return any(
                stat.S_ISSOCK((details := Path(entry.path).stat()).st_mode)
                and details.st_ino == inode
                for entry in entries
                if entry.name.isascii() and entry.name.isdecimal()
            )
    except OSError as error:
        raise CoordinatorError(
            "root cannot inspect original leaf socket descriptors"
        ) from error


def _require_exact_sleep_child(identity: _ObservedProcess) -> tuple[str, str]:
    """Require the pidfd-pinned committed child to be the intended root sleep."""
    try:
        executable = Path(f"/proc/{identity.pid}/exe")
        target = os.fspath(executable.readlink())
        expected = Path("/usr/bin/sleep")
        expected_fd = os.open(expected, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            expected_metadata = os.fstat(expected_fd)
            expected_digest = hashlib.sha256()
            while chunk := os.read(expected_fd, 65_536):
                expected_digest.update(chunk)
        finally:
            os.close(expected_fd)
        observed_metadata = executable.stat()
        arguments = Path(f"/proc/{identity.pid}/cmdline").read_bytes().split(b"\0")
    except OSError as error:
        raise CoordinatorError(
            "root cannot inspect committed child executable"
        ) from error
    if (
        target != os.fspath(expected)
        or observed_metadata.st_dev != expected_metadata.st_dev
        or observed_metadata.st_ino != expected_metadata.st_ino
        or identity.executable_device != expected_metadata.st_dev
        or identity.executable_inode != expected_metadata.st_ino
        or identity.executable_sha256 != expected_digest.hexdigest()
        or arguments != [b"/usr/bin/sleep", b"10", b""]
    ):
        raise CoordinatorError("native committed child is not exact root sleep 10")
    return (arguments[0].decode("ascii"), arguments[1].decode("ascii"))


def _is_expected_pkexec_transition_child(identity: _ObservedProcess) -> bool:
    """Recognize only the setuid pkexec phase between held child and root sleep."""
    if identity.real_uid not in (_FRONTEND_UID, 0) or identity.effective_uid != 0:
        return False
    try:
        expected = _PKEXEC.stat()
        executable = Path(f"/proc/{identity.pid}/exe")
        observed = executable.stat()
        target = os.fspath(executable.readlink())
    except OSError:
        return False
    return (
        target == os.fspath(_PKEXEC)
        and observed.st_dev == expected.st_dev
        and observed.st_ino == expected.st_ino
        and identity.executable_device == expected.st_dev
        and identity.executable_inode == expected.st_ino
    )


def _is_expected_held_child(
    identity: _ObservedProcess, broker: _ObservedProcess
) -> bool:
    """Recognize the UID-1000 fork of the installed Broker before G release."""
    if identity.real_uid != _FRONTEND_UID or identity.effective_uid != _FRONTEND_UID:
        return False
    try:
        executable = Path(f"/proc/{identity.pid}/exe")
        target = os.fspath(executable.readlink())
        observed = executable.stat()
    except OSError:
        return False
    return (
        target == os.fspath(_INSTALLED_BROKER)
        and observed.st_dev == broker.executable_device
        and observed.st_ino == broker.executable_inode
        and identity.executable_device == broker.executable_device
        and identity.executable_inode == broker.executable_inode
        and identity.executable_sha256 == broker.executable_sha256
    )


def _observe_stopped_pinned_process(
    observer: _QueuedProofObserver,
    process: _ObservedProcess,
    *,
    label: str,
) -> _StoppedProcessObservation:
    """Require procfs to show the still-pinned process stopped within a short bound."""
    deadline = time.monotonic() + _STOPPED_PROCESS_OBSERVATION_SECONDS
    while True:
        observer.require_process_unchanged(process)
        try:
            record = Path(f"/proc/{process.pid}/stat").read_text(encoding="ascii")
            fields = record[record.rfind(")") + 2 :].split()
            state = fields[0]
            start_identity = int(fields[19])
        except (OSError, ValueError, IndexError) as error:
            raise CoordinatorError(
                f"root cannot observe pinned {label} state"
            ) from error
        if start_identity != process.start_time:
            raise CoordinatorError(f"root pinned {label} start identity changed")
        if state in ("T", "t"):
            observer.require_process_unchanged(process)
            return _StoppedProcessObservation(
                pid=process.pid,
                start_identity=start_identity,
                state=state,
                captured_monotonic_ns=time.monotonic_ns(),
            )
        if time.monotonic() >= deadline:
            raise CoordinatorError(f"root did not observe pinned {label} stopped")
        time.sleep(0.02)


def _pinned_process_parent_pid(
    observer: _QueuedProofObserver,
    process: _ObservedProcess,
    *,
    label: str,
) -> int:
    """Read one live pinned process's parent without accepting a PID reuse."""
    observer.require_process_unchanged(process)
    try:
        record = Path(f"/proc/{process.pid}/stat").read_text(encoding="ascii")
        fields = record[record.rfind(")") + 2 :].split()
        parent_pid = int(fields[1])
        start_identity = int(fields[19])
    except (OSError, ValueError, IndexError) as error:
        raise CoordinatorError(f"root cannot observe pinned {label} parent") from error
    if parent_pid <= 1 or start_identity != process.start_time:
        raise CoordinatorError(f"root pinned {label} identity changed")
    observer.require_process_unchanged(process)
    return parent_pid


def _pidfd_has_exited(pidfd: int) -> bool:
    """Read retained pidfd readiness without looking up a reusable numeric PID."""
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(0))


def _cleanup_pinned_original_processes(
    observer: _QueuedProofObserver,
    identities: tuple[_ObservedProcess, ...],
) -> tuple[_PinnedProcessCleanup, ...]:
    """Terminate every distinct retained original-scope process through its pidfd."""
    seen: set[tuple[int, int]] = set()
    cleaned: list[_PinnedProcessCleanup] = []
    for identity in identities:
        key = (identity.pid, identity.start_time)
        if key in seen:
            continue
        seen.add(key)
        if _pidfd_has_exited(identity.pidfd):
            cleaned.append(
                _PinnedProcessCleanup(
                    pid=identity.pid,
                    start_identity=identity.start_time,
                    action="already-exited",
                    captured_monotonic_ns=time.monotonic_ns(),
                )
            )
            continue
        observer.require_process_unchanged(identity)
        try:
            signal.pidfd_send_signal(identity.pidfd, signal.SIGTERM)
        except OSError as error:
            raise CoordinatorError(
                "root cannot terminate the pinned original scope"
            ) from error
        deadline = time.monotonic() + 5.0
        while not _pidfd_has_exited(identity.pidfd):
            if time.monotonic() >= deadline:
                raise CoordinatorError(
                    "pinned original scope did not exit after SIGTERM"
                )
            time.sleep(0.02)
        cleaned.append(
            _PinnedProcessCleanup(
                pid=identity.pid,
                start_identity=identity.start_time,
                action="sigterm-exited",
                captured_monotonic_ns=time.monotonic_ns(),
            )
        )
    return tuple(cleaned)


def _resume_pinned_polkit(
    observer: _QueuedProofObserver,
    polkit: _ObservedProcess,
    primary: BaseException | None,
) -> BaseException | None:
    """Always resume the exact pidfd target before any fallible validation or close."""
    errors: list[BaseException] = []
    try:
        signal.pidfd_send_signal(polkit.pidfd, signal.SIGCONT)
    except BaseException as error:
        errors.append(error)
    try:
        observer.require_process_unchanged(polkit)
    except BaseException as error:
        errors.append(error)
    try:
        observer.close_process_identity(polkit)
    except BaseException as error:
        errors.append(error)
    if primary is not None:
        for error in errors:
            primary.add_note(f"pinned polkit cleanup failed: {error}")
        return primary
    if errors:
        return errors[0]
    return None


def _start_capture_thread(
    thread: _ThreadStarter, observer: _QueuedProofObserver, polkit: _ObservedProcess
) -> None:
    """Start a capture worker or synchronously resume and close its stopped subject."""
    try:
        thread.start()
    except BaseException as error:
        cleanup = _resume_pinned_polkit(observer, polkit, error)
        if cleanup is None:
            raise CoordinatorError("pinned polkit capture start failed") from error
        raise cleanup from None


def _leaf_invocation(case: ProofCase) -> object:
    """Measure the installed executable and build the only original-leaf invocation."""
    from privilege_invocation import decode_executable_inspection
    from privilege_protocol import Invocation

    command = (
        b"/usr/bin/ls"
        if case == "output"
        else b"/usr/bin/sleep"
        if case == "frontend-postcommit-loss"
        else b"/usr/bin/true"
    )
    try:
        inspected = subprocess.run(
            (os.fspath(_INVOCATION_INSPECTOR), command.decode("ascii")),
            capture_output=True,
            check=False,
            env={"PATH": "/usr/bin:/bin"},
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CoordinatorError(
            "installed invocation inspector is unavailable"
        ) from error
    if inspected.returncode != 0 or inspected.stderr:
        raise CoordinatorError("installed invocation inspector refused the command")
    identity = decode_executable_inspection(inspected.stdout, expected_path=command)
    return Invocation(
        argv=(command, b"10")
        if case == "frontend-postcommit-loss"
        else (command,)
        if case != "output"
        else (
            command,
            b"--",
            b"/root/omarchy-privilege-output-proof/present",
            b"/root/omarchy-privilege-output-proof/absent",
        ),
        executable_path=command,
        executable_identity=identity,
        working_directory=b"/",
        environment_policy=hashlib.sha256(
            b"omarchy-stock-pkexec-environment-v1"
        ).digest(),
        output_machine=b"main",
        output_uid=_FRONTEND_UID,
    )


def _read_public_configuration(path: Path) -> PublicRouteConfiguration:
    """Read a bounded regular root-authored public configuration as UID 1000."""
    try:
        metadata = path.stat()
        contents = path.read_bytes()
    except OSError as error:
        raise CoordinatorError(
            "frontend public configuration is unavailable"
        ) from error
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or stat.S_IMODE(metadata.st_mode) != 0o644
        or len(contents) > 8_192
    ):
        raise CoordinatorError("frontend public configuration is unsafe")
    return _decode_public_configuration(contents)


def _open_frontend_route_lease(
    *, configuration: PublicRouteConfiguration, routes: _FrontendRouteOperations
) -> RouteLease:
    """Open and validate F's one finite native route lease before PILS."""
    from privilege_route_client import OpenRoute

    try:
        selected_key = configuration.selected_key_fingerprint.encode("ascii")
    except UnicodeEncodeError as error:
        raise CoordinatorError("frontend selected key is not ASCII") from error
    lease = routes.open(
        OpenRoute(
            route_id=configuration.route_id,
            requested_lifetime_ns=_ROUTE_LEASE_LIFETIME_NS,
            selected_key=selected_key,
        )
    )
    if (
        lease.route_id == configuration.route_id
        and lease.selected_key == selected_key
        and 0 < lease.remaining_lifetime_ns <= _ROUTE_LEASE_LIFETIME_NS
    ):
        return lease
    failure = CoordinatorError("frontend route open returned an invalid lease")
    if lease.route_id == configuration.route_id and lease.selected_key == selected_key:
        try:
            _close_frontend_route_lease(routes=routes, lease=lease)
        except BaseException as error:
            failure.add_note(f"frontend invalid lease cleanup also failed: {error}")
    raise failure


def _close_frontend_route_lease(
    *, routes: _FrontendRouteOperations, lease: RouteLease
) -> None:
    """Close an owned route and require the broker's exact closed-lease binding."""
    closed = routes.close(lease.route_id)
    if (
        closed.route_id != lease.route_id
        or closed.remaining_lifetime_ns != 0
        or closed.selected_key != lease.selected_key
    ):
        raise CoordinatorError("frontend route close returned an invalid closed lease")


def _run_frontend_cleanup(actions: tuple[Callable[[], None], ...]) -> None:
    """Run every owned cleanup action without hiding an earlier execution uncertainty."""
    errors: list[BaseException] = []
    for action in actions:
        try:
            action()
        except BaseException as error:
            errors.append(error)
    if not errors:
        return
    primary = sys.exception()
    if primary is not None:
        for error in errors:
            primary.add_note(f"frontend cleanup also failed: {error}")
        return
    failure = errors[0]
    for error in errors[1:]:
        failure.add_note(f"frontend cleanup also failed: {error}")
    raise failure


@dataclass(frozen=True, slots=True)
class _ScopeConsoleSample:
    """One bounded, nonblocking failure sample from an existing scope console pipe."""

    contents: bytes
    eof: bool
    truncated: bool


@dataclass(slots=True)
class _ScopeStdio:
    """F-owned anonymous console pipes with the exact native scope directions."""

    stdin_read: int
    stdin_write: int
    stdout_read: int
    stdout_write: int
    stderr_read: int
    stderr_write: int

    @classmethod
    def create(cls) -> _ScopeStdio:
        """Create three distinct anonymous pipe pairs for one PIPES scope."""
        stdin_read, stdin_write = os.pipe2(os.O_CLOEXEC)
        stdout_read, stdout_write = os.pipe2(os.O_CLOEXEC)
        stderr_read, stderr_write = os.pipe2(os.O_CLOEXEC)
        return cls(
            stdin_read=stdin_read,
            stdin_write=stdin_write,
            stdout_read=stdout_read,
            stdout_write=stdout_write,
            stderr_read=stderr_read,
            stderr_write=stderr_write,
        )

    @property
    def scope_descriptors(self) -> tuple[int, int, int]:
        """Return stdin read, stdout write, and stderr write in native-required order."""
        return self.stdin_read, self.stdout_write, self.stderr_write

    def close_scope_ends(self) -> None:
        """Close F's duplicates after the native broker duplicated them into S2."""
        for name in ("stdin_read", "stdout_write", "stderr_write"):
            descriptor = getattr(self, name)
            if descriptor >= 0:
                os.close(descriptor)
                setattr(self, name, -1)

    def close_stdin(self) -> None:
        """Give the scoped leaf a closed stdin without allocating an input reader."""
        if self.stdin_write >= 0:
            os.close(self.stdin_write)
            self.stdin_write = -1

    @staticmethod
    def _sample_console_descriptor(descriptor: int) -> _ScopeConsoleSample:
        """Read at most one bounded diagnostic sample without waiting for the leaf."""
        if descriptor < 0:
            raise CoordinatorError("scope console descriptor is unavailable")
        try:
            was_blocking = os.get_blocking(descriptor)
            os.set_blocking(descriptor, False)
        except OSError as error:
            raise CoordinatorError(
                "scope console descriptor cannot become nonblocking"
            ) from error
        contents = bytearray()
        try:
            while len(contents) <= _MAX_SCOPE_CONSOLE_DIAGNOSTIC_BYTES:
                try:
                    chunk = os.read(
                        descriptor,
                        _MAX_SCOPE_CONSOLE_DIAGNOSTIC_BYTES + 1 - len(contents),
                    )
                except BlockingIOError:
                    return _ScopeConsoleSample(
                        bytes(contents), eof=False, truncated=False
                    )
                if not chunk:
                    return _ScopeConsoleSample(
                        bytes(contents), eof=True, truncated=False
                    )
                contents.extend(chunk)
            return _ScopeConsoleSample(
                bytes(contents[:_MAX_SCOPE_CONSOLE_DIAGNOSTIC_BYTES]),
                eof=False,
                truncated=True,
            )
        except OSError as error:
            raise CoordinatorError("scope console diagnostic read failed") from error
        finally:
            try:
                os.set_blocking(descriptor, was_blocking)
            except OSError as error:
                raise CoordinatorError(
                    "scope console descriptor cannot restore blocking mode"
                ) from error

    def sample_failure_console(self) -> tuple[_ScopeConsoleSample, _ScopeConsoleSample]:
        """Return bounded stdout/stderr samples from F-owned scope console readers."""
        return (
            self.sample_stdout_console(),
            self.sample_stderr_console(),
        )

    def sample_stdout_console(self) -> _ScopeConsoleSample:
        """Read a bounded failure sample from the existing scope stdout reader."""
        return self._sample_console_descriptor(self.stdout_read)

    def sample_stderr_console(self) -> _ScopeConsoleSample:
        """Read a bounded failure sample from the existing scope stderr reader."""
        return self._sample_console_descriptor(self.stderr_read)

    def close(self) -> None:
        """Close only frontend-owned console endpoints; never target output pipes."""
        for descriptor in (
            self.stdin_read,
            self.stdin_write,
            self.stdout_read,
            self.stdout_write,
            self.stderr_read,
            self.stderr_write,
        ):
            if descriptor >= 0:
                os.close(descriptor)
        self.stdin_read = self.stdin_write = -1
        self.stdout_read = self.stdout_write = -1
        self.stderr_read = self.stderr_write = -1


def _diagnose_frontend_failure(
    *, scope: _FrontendScope | None, stdio: _ScopeStdio
) -> None:
    """Emit bounded scope-console and native-exit facts without replacing failure state."""
    primary = sys.exception()
    if primary is None:
        return
    fields = ["OMARCHY_PRIVILEGE_DIRECT_QUEUED_FRONTEND_DIAGNOSTIC"]
    for label, sample_console in (
        ("stdout", stdio.sample_stdout_console),
        ("stderr", stdio.sample_stderr_console),
    ):
        try:
            sample = sample_console()
        except BaseException as error:
            primary.add_note(f"frontend scope {label} diagnostics failed: {error}")
            fields.append(f"scope_{label}=unavailable")
        else:
            fields.extend(
                (
                    f"scope_{label}_base64={base64.b64encode(sample.contents).decode('ascii')}",
                    f"scope_{label}_eof={int(sample.eof)}",
                    f"scope_{label}_truncated={int(sample.truncated)}",
                )
            )
    if scope is None:
        fields.append("scope_exit=unavailable")
    else:
        try:
            exit_record = scope.query_exit()
        except BaseException as error:
            primary.add_note(f"frontend native scope exit diagnostics failed: {error}")
            fields.append("scope_exit=unavailable")
        else:
            state = (
                "pending"
                if exit_record.kind.value == "running"
                else exit_record.kind.value
            )
            fields.extend(
                (
                    f"scope_exit={state}",
                    f"scope_exit_code={exit_record.code}",
                    f"scope_exit_route={exit_record.route_id.hex()}",
                    f"scope_exit_scope={exit_record.scope_id.hex()}",
                    f"scope_exit_pid={exit_record.launcher_pid}",
                    f"scope_exit_start={exit_record.launcher_start_identity}",
                )
            )
    try:
        sys.stderr.write(" ".join(fields) + "\n")
        sys.stderr.flush()
    except BaseException as error:
        primary.add_note(f"frontend failure diagnostic journal write failed: {error}")


def _poll_terminal_target(
    *, target: TargetExchangeClient, request_id: bytes
) -> SignedTargetExecutionResult:
    """Require a later native PTXR exited/signaled result, never an unknown replacement."""
    from privilege_target_exchange import TargetOutcomeKind

    deadline = time.monotonic() + 180.0
    while True:
        result = target.active_result(request_id)
        kind = result.state.outcome.kind
        if kind in (TargetOutcomeKind.EXITED, TargetOutcomeKind.SIGNALED):
            return result
        if kind is TargetOutcomeKind.UNKNOWN:
            raise CoordinatorError("native target result became unknown after commit")
        if kind not in (TargetOutcomeKind.NOT_STARTED, TargetOutcomeKind.COMMITTED):
            raise CoordinatorError(
                "native target result has an invalid post-commit state"
            )
        if time.monotonic() >= deadline:
            raise CoordinatorError("native target result did not become terminal")
        time.sleep(0.1)


def _terminal_before_leaf_output(
    *,
    listener: _LeafNotification,
    target: TargetExchangeClient,
    request_id: bytes,
    route_id: bytes,
    ticket_digest: bytes,
) -> tuple[SignedTargetExecutionResult, _LeafOutput]:
    """Wait for native terminal publication before receiving leaf-owned drained bytes."""
    terminal = _poll_terminal_target(target=target, request_id=request_id)
    output = listener.receive_output(
        expected_request_id=request_id,
        expected_route_id=route_id,
        expected_ticket_digest=ticket_digest,
    )
    return terminal, output


def _observe_precommit_loss_settlement(
    observer: _DirectQueuedObserver, request_id: bytes
) -> tuple[_ObservedNativeOutcome, _ObservedNativeAuthentication]:
    """Read actual durable CANCELLED and SETTLED records after the frontend dies."""
    deadline = time.monotonic() + 15.0
    while True:
        try:
            outcome = observer.observe_outcome(request_id)
            authentication = observer.observe_authentication(request_id)
        except FileNotFoundError:
            outcome = None
            authentication = None
        if (
            outcome is not None
            and authentication is not None
            and outcome.state.name == "CANCELLED"
            and authentication.state.name == "SETTLED"
        ):
            return outcome, authentication
        if time.monotonic() >= deadline:
            raise CoordinatorError(
                "root did not observe durable CANCELLED and SETTLED records"
            )
        time.sleep(0.02)


def _observe_postcommit_loss_settlement(
    observer: _DirectQueuedObserver, request_id: bytes
) -> tuple[_ObservedNativeOutcome, _ObservedNativeAuthentication]:
    """Read the terminal native result that continued after the frontend died."""
    deadline = time.monotonic() + 20.0
    while True:
        try:
            outcome = observer.observe_outcome(request_id)
            authentication = observer.observe_authentication(request_id)
        except FileNotFoundError:
            outcome = None
            authentication = None
        if (
            outcome is not None
            and authentication is not None
            and outcome.state.name == "EXITED"
            and outcome.code == 0
            and authentication.state.name == "SETTLED"
        ):
            return outcome, authentication
        if time.monotonic() >= deadline:
            raise CoordinatorError(
                "root did not observe durable EXITED and SETTLED records"
            )
        time.sleep(0.02)


def _owner_precommit_active_result(
    *, target: TargetExchangeClient, request_id: bytes, route_id: bytes
) -> SignedTargetExecutionResult:
    """Require F to receive the exact signed NotStarted PTXR after owner loss."""
    from privilege_target_client import TargetExchangeRefused
    from privilege_target_exchange import TargetExchangeError, TargetOutcomeKind

    deadline = time.monotonic() + 15.0
    while True:
        try:
            result = target.active_result(request_id)
        except TargetExchangeRefused as error:
            if error.error is not TargetExchangeError.UNAVAILABLE:
                raise CoordinatorError(
                    "owner-loss active result was refused unexpectedly"
                ) from error
            result = None
        if result is not None:
            outcome = result.state.outcome
            if (
                outcome.request_id != request_id
                or outcome.route_id != route_id
                or outcome.kind is not TargetOutcomeKind.NOT_STARTED
                or outcome.code is not None
            ):
                raise CoordinatorError("owner-loss active result is not NotStarted")
            return result
        if time.monotonic() >= deadline:
            raise CoordinatorError("owner-loss active result did not become available")
        time.sleep(0.02)


def _write_owner_precommit_frontend_evidence(
    *,
    path: Path,
    request_id: bytes,
    route_id: bytes,
    refusal_error: str,
    result: SignedTargetExecutionResult,
) -> None:
    """Retain F's bounded real refusal and native-signed terminal reply for root."""
    if len(request_id) != 16 or len(route_id) != 16 or refusal_error != "DENIED":
        raise CoordinatorError("owner-loss frontend evidence is invalid")
    path.write_text(
        "request_id="
        + request_id.hex()
        + "\nroute_id="
        + route_id.hex()
        + "\nrefusal_error="
        + refusal_error
        + "\ntarget_record_base64="
        + base64.b64encode(result.record).decode("ascii")
        + "\ntarget_signature_base64="
        + base64.b64encode(result.signature).decode("ascii")
        + "\ntarget_signer_base64="
        + base64.b64encode(result.signer.value).decode("ascii")
        + "\n",
        encoding="ascii",
    )


def _owner_precommit_frontend_evidence(path: Path) -> _OwnerPrecommitFrontendEvidence:
    """Read F's canonical negative evidence without treating it as a success report."""
    try:
        lines = _frontend_evidence_bytes(path).decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise CoordinatorError("owner-loss frontend evidence is not ASCII") from error
    fields: dict[str, str] = {}
    for line in lines:
        name, separator, value = line.partition("=")
        if not separator or not name or name in fields:
            raise CoordinatorError("owner-loss frontend evidence is malformed")
        fields[name] = value
    if set(fields) != {
        "request_id",
        "route_id",
        "refusal_error",
        "target_record_base64",
        "target_signature_base64",
        "target_signer_base64",
    }:
        raise CoordinatorError("owner-loss frontend evidence fields changed")
    try:
        request_id = bytes.fromhex(fields["request_id"])
        route_id = bytes.fromhex(fields["route_id"])
        record = base64.b64decode(fields["target_record_base64"], validate=True)
        signature = base64.b64decode(fields["target_signature_base64"], validate=True)
        signer = base64.b64decode(fields["target_signer_base64"], validate=True)
    except ValueError as error:
        raise CoordinatorError(
            "owner-loss frontend evidence values are invalid"
        ) from error
    if (
        len(request_id) != 16
        or len(route_id) != 16
        or fields["refusal_error"] != "DENIED"
        or not 11 <= len(record) <= 4_096
        or not signature
        or len(signature) > 16_384
        or not signer
        or len(signer) > 512
    ):
        raise CoordinatorError("owner-loss frontend evidence is unsafe")
    return _OwnerPrecommitFrontendEvidence(
        request_id=request_id,
        route_id=route_id,
        refusal_error=fields["refusal_error"],
        target_record=record,
        target_signature=signature,
        target_signer=signer,
    )


def _frontend_launch_request(
    *,
    arguments: _FrontendArguments,
    configuration: PublicRouteConfiguration,
    listener_path: Path,
    nonce: bytes,
) -> InteractiveLaunchRequest:
    """Build the one PIPES launch whose leaf argv the real parser must accept."""
    from privilege_scope_launch import InteractiveLaunchRequest, InteractiveTopology

    bootstrap = (
        "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
        "runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    ).encode("ascii")
    leaf_role = b"guardian" if arguments.case == "owner-precommit-loss" else b"leaf"
    guardian_runtime_arguments = (
        (b"--runtime-lib", os.fspath(arguments.runtime_lib).encode("ascii"))
        if leaf_role == b"guardian"
        else ()
    )
    return InteractiveLaunchRequest(
        route_id=configuration.route_id,
        topology=InteractiveTopology.PIPES,
        argv=(
            b"/usr/bin/python3",
            b"-B",
            b"-I",
            b"-c",
            bootstrap,
            os.fspath(arguments.runtime_lib).encode("ascii"),
            os.fspath(arguments.proof_runtime).encode("ascii"),
            leaf_role,
            b"--case",
            arguments.case.encode("ascii"),
            b"--notification",
            os.fspath(listener_path).encode("ascii"),
            b"--nonce",
            nonce.hex().encode("ascii"),
            b"--proof-runtime",
            os.fspath(arguments.proof_runtime).encode("ascii"),
            *guardian_runtime_arguments,
            b"--route",
            configuration.route_id.hex().encode("ascii"),
        ),
        cwd=b"/",
        environment=(b"PATH=/home/ntw/.local/bin:/usr/bin:/bin",),
    )


def _frontend_main(arguments: _FrontendArguments) -> int:
    """Run the UID-1000 outside-S2 controller around the original parked leaf."""
    from privilege_route_client import RouteClient
    from privilege_scope_client import InteractiveScopeClient
    from privilege_seat_approval_session import SeatApprovalSession

    if os.getuid() != _FRONTEND_UID or os.geteuid() != _FRONTEND_UID:
        return _HOST_REFUSAL
    configuration = _read_public_configuration(arguments.config)
    proof = _load_direct_proof(arguments.proof_runtime)
    listener_directory = Path(tempfile.mkdtemp(prefix="leaf-", dir="/run/user/1000"))
    listener_directory.chmod(0o700)
    nonce = os.urandom(32)
    listener = proof.LeafNotificationListener.create(
        directory=listener_directory, nonce=nonce
    )
    stdio = _ScopeStdio.create()
    client = _FrontendSeatClient(
        path=arguments.seat_socket, configuration=configuration
    )
    scope: _FrontendScope | None = None
    routes: _FrontendRouteOperations | None = None
    route_lease: RouteLease | None = None
    target: TargetExchangeClient | None = None
    owner_loss_request_id: bytes | None = None
    owner_loss_refusal: str | None = None
    owner_loss_result: SignedTargetExecutionResult | None = None
    try:
        request = _frontend_launch_request(
            arguments=arguments,
            configuration=configuration,
            listener_path=listener.path,
            nonce=nonce,
        )
        routes = RouteClient(transport=LocalBrokerChannel())
        route_lease = _open_frontend_route_lease(
            configuration=configuration, routes=routes
        )
        stdio.close_stdin()
        scope = InteractiveScopeClient().prepare(
            request, stdio_fds=stdio.scope_descriptors
        )
        scope.release()
        stdio.close_scope_ends()
        peer = listener.accept_original_leaf()

        receipt = listener.receive_receipt_unbound()
        client.observe_pira(
            receipt=receipt,
            leaf_pid=peer.pid,
            leaf_client_socket_inode=peer.client_socket_inode,
            frontend_listener_socket_inode=peer.accepted_socket_inode,
            scope=scope,
        )
        receipt_request_id = receipt.request_id
        receipt_route_id = receipt.route_id
        ticket_digest = receipt.ticket_digest
        owner_loss_request_id = receipt_request_id

        def observe_prepared_before_receive(request_id: bytes, route_id: bytes) -> None:
            if request_id != receipt_request_id or route_id != receipt_route_id:
                raise CoordinatorError("PTX PREPARE changed the original PIRA binding")
            client.observe_prepared(request_id=request_id, route_id=route_id)

        def after_prepare(prepared: PreparedDirectQueuedCommand) -> None:
            request_id = prepared.request_id
            route_id = prepared.route_id
            if (
                request_id != receipt_request_id
                or route_id != receipt_route_id
                or prepared.ticket_digest != ticket_digest
            ):
                raise CoordinatorError("PIRD changed the original PIRA receipt binding")
            listener.send_prepared(
                request_id=request_id,
                route_id=route_id,
                challenge_digest=prepared.challenge_digest,
            )
            listener.receive_turn_attached(
                expected_request_id=request_id, expected_route_id=route_id
            )

        target, controller = production_direct_clients(
            configuration, before_prepare_receive=observe_prepared_before_receive
        )
        session = SeatApprovalSession(
            signer=client,
            controller=_SoftwareSeatController(
                target=target, configuration=configuration, client=client
            ),
        )
        result = run_prepared_frontend_approval(
            proof_boundary=proof,
            controller=controller,
            session=session,
            target=target,
            after_prepare=after_prepare,
        )
        terminal, output = _terminal_before_leaf_output(
            listener=listener,
            target=target,
            request_id=result.state.outcome.request_id,
            route_id=configuration.route_id,
            ticket_digest=ticket_digest,
        )
        native_outcome = terminal.state.outcome
        if (
            native_outcome.request_id != result.state.outcome.request_id
            or native_outcome.route_id != configuration.route_id
            or int(native_outcome.kind) != output.terminal_status
            or native_outcome.code != output.terminal_code
        ):
            raise CoordinatorError(
                "native terminal result disagrees with original leaf PIRX"
            )
        status = (
            f"leaf_peer_pid={peer.pid}\n"
            f"frontend_listener_socket_inode={peer.accepted_socket_inode}\n"
            f"request_id={result.state.outcome.request_id.hex()}\n"
            f"terminal_code={output.terminal_code}\n"
            f"terminal_status={output.terminal_status}\n"
            f"native_terminal_status={int(native_outcome.kind)}\n"
            f"stdout_pipe_inode={output.stdout_pipe_inode}\n"
            f"stderr_pipe_inode={output.stderr_pipe_inode}\n"
            f"stdout_sha256={output.stdout_sha256.hex()}\n"
            f"stderr_sha256={output.stderr_sha256.hex()}\n"
            f"stdout_base64={base64.b64encode(output.stdout).decode('ascii')}\n"
            f"stderr_base64={base64.b64encode(output.stderr).decode('ascii')}\n"
            f"stdout_eof={int(output.stdout_eof)}\n"
            f"stderr_eof={int(output.stderr_eof)}\n"
            f"target_record_base64={base64.b64encode(terminal.record).decode('ascii')}\n"
            f"target_signature_base64={base64.b64encode(terminal.signature).decode('ascii')}\n"
            f"target_signer_base64={base64.b64encode(terminal.signer.value).decode('ascii')}\n"
        )
        arguments.status.write_text(status, encoding="ascii")
        return 0
    except Exception as error:
        from privilege_target_client import TargetExchangeRefused
        from privilege_target_exchange import TargetExchangeError

        if (
            arguments.case != "owner-precommit-loss"
            or not isinstance(error, TargetExchangeRefused)
            or error.error is not TargetExchangeError.DENIED
            or target is None
            or owner_loss_request_id is None
        ):
            _diagnose_frontend_failure(scope=scope, stdio=stdio)
            raise
        owner_loss_refusal = error.error.name
        owner_loss_result = _owner_precommit_active_result(
            target=target,
            request_id=owner_loss_request_id,
            route_id=configuration.route_id,
        )
    finally:
        actions: list[Callable[[], None]] = []
        if scope is not None and owner_loss_result is None:
            actions.append(scope.close)
        if route_lease is not None and routes is not None and owner_loss_result is None:
            owned_routes = routes
            owned_lease = route_lease

            def close_route_lease() -> None:
                _close_frontend_route_lease(routes=owned_routes, lease=owned_lease)

            actions.append(close_route_lease)
        actions.extend(
            (stdio.close, client.close, listener.close, listener_directory.rmdir)
        )
        _run_frontend_cleanup(tuple(actions))
    if owner_loss_result is None:
        raise CoordinatorError("owner-loss frontend did not retain its refusal")
    _write_owner_precommit_frontend_evidence(
        path=arguments.status,
        request_id=owner_loss_request_id,
        route_id=configuration.route_id,
        refusal_error=owner_loss_refusal,
        result=owner_loss_result,
    )
    return _OWNER_PRECOMMIT_LOSS_EXIT


def _leaf_main(arguments: _LeafArguments) -> int:
    """Execute only the original requester leaf inside native S2 as UID 1000."""
    if os.getuid() != _FRONTEND_UID or os.geteuid() != _FRONTEND_UID:
        return _HOST_REFUSAL
    proof = _load_direct_proof(arguments.proof_runtime)
    proof.run_original_leaf(
        notification_path=arguments.notification,
        nonce=bytes.fromhex(arguments.nonce),
        route_id=bytes.fromhex(arguments.route),
        invocation=_leaf_invocation(arguments.case),
    )
    return 0


def _guardian_main(arguments: _GuardianArguments) -> int:
    """Keep one S2 parent live after its genuine original leaf has exited."""
    if os.getuid() != _FRONTEND_UID or os.geteuid() != _FRONTEND_UID:
        return _HOST_REFUSAL
    bootstrap = (
        "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
        "runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    )
    child = subprocess.Popen(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            "-c",
            bootstrap,
            os.fspath(arguments.runtime_lib),
            os.fspath(arguments.proof_runtime),
            "leaf",
            "--case",
            arguments.case,
            "--notification",
            os.fspath(arguments.notification),
            "--nonce",
            arguments.nonce,
            "--proof-runtime",
            os.fspath(arguments.proof_runtime),
            "--route",
            arguments.route,
        ),
        close_fds=True,
        env={"PATH": "/home/ntw/.local/bin:/usr/bin:/bin"},
    )
    try:
        for descriptor in (0, 1, 2):
            os.close(descriptor)
    except OSError as error:
        child.terminate()
        child.wait(timeout=5)
        raise CoordinatorError(
            "owner-loss guardian cannot close inherited stdio"
        ) from error
    child.wait()
    while True:
        signal.pause()


def _close_dead_frontend_route_main(
    arguments: _DeadFrontendRouteCleanupArguments,
) -> int:
    """Close the dead frontend's finite route through the production UID-1000 client."""
    from privilege_route_client import RouteClient

    if os.getuid() != _FRONTEND_UID or os.geteuid() != _FRONTEND_UID:
        return _HOST_REFUSAL
    configuration = _read_public_configuration(arguments.config)
    try:
        route_id = bytes.fromhex(arguments.route)
        selected_key = configuration.selected_key_fingerprint.encode("ascii")
    except (UnicodeEncodeError, ValueError) as error:
        raise CoordinatorError(
            "dead frontend route cleanup arguments are invalid"
        ) from error
    if route_id != configuration.route_id:
        raise CoordinatorError("dead frontend route cleanup changed the frozen route")
    closed = RouteClient(transport=LocalBrokerChannel()).close(route_id)
    if (
        closed.route_id != route_id
        or closed.selected_key != selected_key
        or closed.remaining_lifetime_ns != 0
    ):
        raise CoordinatorError("dead frontend route cleanup returned an invalid lease")
    sys.stdout.write(
        "route_id="
        + closed.route_id.hex()
        + "\nselected_key_base64="
        + base64.b64encode(closed.selected_key).decode("ascii")
        + "\nremaining_lifetime_ns="
        + str(closed.remaining_lifetime_ns)
        + "\n"
    )
    sys.stdout.flush()
    return 0


def _case(value: object) -> ProofCase:
    """Narrow one command-line proof case to the closed supported set."""
    if value == "true":
        return "true"
    if value == "output":
        return "output"
    if value == "frontend-precommit-loss":
        return "frontend-precommit-loss"
    if value == "owner-precommit-loss":
        return "owner-precommit-loss"
    if value == "frontend-postcommit-loss":
        return "frontend-postcommit-loss"
    raise CoordinatorError("direct queued proof case is invalid")


def _text_argument(namespace: argparse.Namespace, name: str) -> str:
    """Read one parser field without allowing argparse's dynamic values to spread."""
    value: object = getattr(namespace, name, None)
    if not isinstance(value, str) or not value:
        raise CoordinatorError(f"direct queued {name} argument is invalid")
    return value


def _path_argument(namespace: argparse.Namespace, name: str) -> Path:
    """Read one parser path field without allowing argparse's dynamic values to spread."""
    value: object = getattr(namespace, name, None)
    if not isinstance(value, Path):
        raise CoordinatorError(f"direct queued {name} argument is invalid")
    return value


def _arguments(
    argv: tuple[str, ...],
) -> (
    _CoordinatorArguments
    | _FrontendArguments
    | _LeafArguments
    | _GuardianArguments
    | _DeadFrontendRouteCleanupArguments
):
    parser = argparse.ArgumentParser(prog="direct-queued-coordinator")
    subcommands = parser.add_subparsers(dest="role", required=True)
    coordinator = subcommands.add_parser("coordinator")
    coordinator.add_argument(
        "--case",
        choices=(
            "true",
            "output",
            "frontend-precommit-loss",
            "owner-precommit-loss",
            "frontend-postcommit-loss",
        ),
        required=True,
    )
    coordinator.add_argument("--assets", type=Path, required=True)
    coordinator.add_argument("--report", type=Path, required=True)
    frontend = subcommands.add_parser("frontend")
    frontend.add_argument("--case", required=True)
    frontend.add_argument("--config", type=Path, required=True)
    frontend.add_argument("--proof-runtime", type=Path, required=True)
    frontend.add_argument("--runtime-lib", type=Path, required=True)
    frontend.add_argument("--seat-socket", type=Path, required=True)
    frontend.add_argument("--status", type=Path, required=True)
    leaf = subcommands.add_parser("leaf")
    leaf.add_argument("--case", required=True)
    leaf.add_argument("--notification", type=Path, required=True)
    leaf.add_argument("--nonce", required=True)
    leaf.add_argument("--proof-runtime", type=Path, required=True)
    leaf.add_argument("--route", required=True)
    guardian = subcommands.add_parser("guardian")
    guardian.add_argument("--case", required=True)
    guardian.add_argument("--notification", type=Path, required=True)
    guardian.add_argument("--nonce", required=True)
    guardian.add_argument("--proof-runtime", type=Path, required=True)
    guardian.add_argument("--runtime-lib", type=Path, required=True)
    guardian.add_argument("--route", required=True)
    cleanup = subcommands.add_parser("close-dead-frontend-route")
    cleanup.add_argument("--config", type=Path, required=True)
    cleanup.add_argument("--route", required=True)
    namespace = parser.parse_args(argv)
    role = _text_argument(namespace, "role")
    if role == "coordinator":
        return _CoordinatorArguments(
            case=_case(_text_argument(namespace, "case")),
            assets=_path_argument(namespace, "assets"),
            report=_path_argument(namespace, "report"),
        )
    if role == "frontend":
        return _FrontendArguments(
            case=_case(_text_argument(namespace, "case")),
            config=_path_argument(namespace, "config"),
            proof_runtime=_path_argument(namespace, "proof_runtime"),
            runtime_lib=_path_argument(namespace, "runtime_lib"),
            seat_socket=_path_argument(namespace, "seat_socket"),
            status=_path_argument(namespace, "status"),
        )
    if role == "leaf":
        return _LeafArguments(
            case=_case(_text_argument(namespace, "case")),
            notification=_path_argument(namespace, "notification"),
            nonce=_text_argument(namespace, "nonce"),
            proof_runtime=_path_argument(namespace, "proof_runtime"),
            route=_text_argument(namespace, "route"),
        )
    if role == "guardian":
        return _GuardianArguments(
            case=_case(_text_argument(namespace, "case")),
            notification=_path_argument(namespace, "notification"),
            nonce=_text_argument(namespace, "nonce"),
            proof_runtime=_path_argument(namespace, "proof_runtime"),
            runtime_lib=_path_argument(namespace, "runtime_lib"),
            route=_text_argument(namespace, "route"),
        )
    if role == "close-dead-frontend-route":
        return _DeadFrontendRouteCleanupArguments(
            config=_path_argument(namespace, "config"),
            route=_text_argument(namespace, "route"),
        )
    raise CoordinatorError("direct queued role is invalid")


def _hex_field(contents: bytes, name: str) -> str:
    """Read one canonical SHA-256 JSON field without accepting a loose document."""
    match = re.search(rb'"' + name.encode("ascii") + rb'":"([0-9a-f]{64})"', contents)
    if match is None:
        raise CoordinatorError(f"root proof binding {name} is absent")
    return match.group(1).decode("ascii")


def _decimal_field(contents: bytes, name: str) -> int:
    """Read one positive canonical decimal JSON field."""
    match = re.search(rb'"' + name.encode("ascii") + rb'":([1-9][0-9]*)', contents)
    if match is None:
        raise CoordinatorError(f"root proof binding {name} is absent")
    return int(match.group(1))


def _frozen_assets(
    *,
    proof: _DirectProofRuntime,
    assets_path: Path,
    configuration: PublicRouteConfiguration,
    expected_seat_broker_pin: str,
) -> _FrozenAssets:
    """Validate the root-only bundle against installed enrollment and policy bindings."""
    plan_path = Path("/var/lib/omarchy-privilege/enrollment-plan.json")
    policy_path = Path("/etc/omarchy-privilege/root-policy-v1.json")
    public_path = Path("/etc/omarchy-privilege/public-enrollment-v2.json")
    try:
        plan = plan_path.read_bytes()
        policy = policy_path.read_bytes()
        public = public_path.read_bytes()
    except OSError as error:
        raise CoordinatorError(
            "installed enrollment proof bindings are unavailable"
        ) from error
    try:
        plan_hash = assets_path.name
        if (
            re.fullmatch(r"[0-9a-f]{64}", plan_hash) is None
            or hashlib.sha256(plan).hexdigest() != plan_hash
        ):
            raise ValueError
        owner = {
            "0406": _hex_field(plan, "0406"),
            "0407": _hex_field(plan, "0407"),
        }
        return proof.validate_frozen_proof_assets(
            proof_root=assets_path,
            plan_sha256=plan_hash,
            expected_public_enrollment_sha256=hashlib.sha256(public).hexdigest(),
            expected_route_id=configuration.route_id.hex(),
            expected_target_broker_pin=base64.b64encode(
                configuration.target_broker_pin.value
            ).decode("ascii"),
            expected_seat_broker_pin=expected_seat_broker_pin,
            expected_profile_source_sha256=_hex_field(plan, "profile_source_sha256"),
            expected_profile_review_sha256=_hex_field(plan, "profile_review_sha256"),
            expected_profile_boot_sha256=_hex_field(policy, "boot_identity"),
            expected_profile_generation=_decimal_field(policy, "policy_generation"),
            expected_owner_handles_sha256=owner,
            expected_uid=0,
            expected_gid=0,
        )
    except (ValueError, UnicodeDecodeError) as error:
        raise CoordinatorError(
            "installed enrollment proof bindings are invalid"
        ) from error


def _frontend_evidence_bytes(path: Path) -> bytes:
    """Consume one stable, regular, single-link UID-1000 status file through its FD."""
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
    except OSError as error:
        raise CoordinatorError("frontend evidence is unavailable") from error
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != _FRONTEND_UID
            or before.st_gid != _FRONTEND_GID
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > _MAX_FRONTEND_EVIDENCE_BYTES
        ):
            raise CoordinatorError("frontend evidence file is unsafe")
        chunks: list[bytes] = []
        remaining = _MAX_FRONTEND_EVIDENCE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
        after = os.fstat(descriptor)
    except OSError as error:
        raise CoordinatorError("frontend evidence cannot be read safely") from error
    finally:
        os.close(descriptor)
    if (
        len(contents) != before.st_size
        or len(contents) > _MAX_FRONTEND_EVIDENCE_BYTES
        or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
    ):
        raise CoordinatorError("frontend evidence changed while root consumed it")
    return contents


def _frontend_evidence(path: Path, *, case: ProofCase) -> _FrontendEvidence:
    """Validate F's stable bounded leaf evidence before root renders its own JSON report."""
    try:
        lines = _frontend_evidence_bytes(path).decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise CoordinatorError("frontend evidence is not ASCII") from error
    values: dict[str, str] = {}
    for line in lines:
        name, separator, value = line.partition("=")
        if not separator or not name or name in values:
            raise CoordinatorError("frontend evidence is malformed")
        values[name] = value
    required = {
        "leaf_peer_pid",
        "frontend_listener_socket_inode",
        "request_id",
        "terminal_code",
        "terminal_status",
        "native_terminal_status",
        "stdout_pipe_inode",
        "stderr_pipe_inode",
        "stdout_sha256",
        "stderr_sha256",
        "stdout_base64",
        "stderr_base64",
        "stdout_eof",
        "stderr_eof",
        "target_record_base64",
        "target_signature_base64",
        "target_signer_base64",
    }
    if set(values) != required:
        raise CoordinatorError("frontend evidence fields changed")
    try:
        stdout = base64.b64decode(values["stdout_base64"], validate=True)
        stderr = base64.b64decode(values["stderr_base64"], validate=True)
        target_record = base64.b64decode(values["target_record_base64"], validate=True)
        target_signature = base64.b64decode(
            values["target_signature_base64"], validate=True
        )
        target_signer = base64.b64decode(values["target_signer_base64"], validate=True)
        integer_fields = {
            name: int(values[name])
            for name in required
            if name
            not in {
                "request_id",
                "stdout_sha256",
                "stderr_sha256",
                "stdout_base64",
                "stderr_base64",
                "target_record_base64",
                "target_signature_base64",
                "target_signer_base64",
            }
        }
    except ValueError as error:
        raise CoordinatorError("frontend evidence values are malformed") from error
    if (
        len(stdout) > 8_192
        or len(stderr) > 8_192
        or not 11 <= len(target_record) <= 4_096
        or not target_signature
        or len(target_signature) > 16_384
        or not target_signer
        or len(target_signer) > 512
        or hashlib.sha256(stdout).hexdigest() != values["stdout_sha256"]
        or hashlib.sha256(stderr).hexdigest() != values["stderr_sha256"]
        or integer_fields["stdout_eof"] != 1
        or integer_fields["stderr_eof"] != 1
        or integer_fields["terminal_status"] not in {3, 4}
        or integer_fields["native_terminal_status"] != integer_fields["terminal_status"]
        or len(values["request_id"]) != 32
        or re.fullmatch(r"[0-9a-f]{64}", values["stdout_sha256"]) is None
        or re.fullmatch(r"[0-9a-f]{64}", values["stderr_sha256"]) is None
    ):
        raise CoordinatorError(
            "frontend evidence does not prove a clean terminal result"
        )
    expected_stdout, expected_stderr, expected_code = _expected_leaf_output(case)
    if (
        integer_fields["terminal_code"] != expected_code
        or stdout != expected_stdout
        or stderr != expected_stderr
    ):
        failure = CoordinatorError("frontend output does not match the proof case")
        failure.add_note(
            "frontend output mismatch "
            f"actual_terminal_code={integer_fields['terminal_code']} "
            f"actual_terminal_status={integer_fields['terminal_status']} "
            f"actual_native_terminal_status={integer_fields['native_terminal_status']} "
            f"actual_stdout_base64={base64.b64encode(stdout).decode('ascii')} "
            f"actual_stderr_base64={base64.b64encode(stderr).decode('ascii')}"
        )
        raise failure
    try:
        request_id = bytes.fromhex(values["request_id"])
    except ValueError as error:
        raise CoordinatorError("frontend request ID is invalid") from error
    return _FrontendEvidence(
        leaf_peer_pid=integer_fields["leaf_peer_pid"],
        frontend_listener_socket_inode=integer_fields["frontend_listener_socket_inode"],
        request_id=request_id,
        terminal_code=integer_fields["terminal_code"],
        terminal_status=integer_fields["terminal_status"],
        native_terminal_status=integer_fields["native_terminal_status"],
        stdout_pipe_inode=integer_fields["stdout_pipe_inode"],
        stderr_pipe_inode=integer_fields["stderr_pipe_inode"],
        stdout=stdout,
        stderr=stderr,
        stdout_sha256=values["stdout_sha256"],
        stderr_sha256=values["stderr_sha256"],
        stdout_eof=bool(integer_fields["stdout_eof"]),
        stderr_eof=bool(integer_fields["stderr_eof"]),
        target_record=target_record,
        target_signature=target_signature,
        target_signer=target_signer,
    )


def _expected_leaf_output(case: ProofCase) -> tuple[bytes, bytes, int]:
    """Return the fixed visible streams and terminal code for each positive command."""
    if case == "true":
        return b"", b"", 0
    if case == "output":
        absent = b"/root/omarchy-privilege-output-proof/absent"
        return (
            b"/root/omarchy-privilege-output-proof/present\n",
            b"ls: cannot access '" + absent + b"': No such file or directory\n",
            2,
        )
    raise CoordinatorError("negative proof case has no positive output contract")


def _verify_frontend_terminal_result(
    *,
    evidence: _FrontendEvidence,
    configuration: PublicRouteConfiguration,
    challenge: _TargetChallengeBinding,
) -> None:
    """Verify F's retained signed PTXR against root's original challenge facts."""
    from privilege_protocol import PublicKey
    from privilege_target_exchange import (
        SignedTargetExecutionResult,
        TargetOutcomeKind,
        decode_target_execution_result_record,
    )

    try:
        state = decode_target_execution_result_record(evidence.target_record)
    except ValueError as error:
        raise CoordinatorError("frontend target result record is invalid") from error
    result = SignedTargetExecutionResult(
        state=state,
        record=evidence.target_record,
        signature=evidence.target_signature,
        signer=PublicKey(evidence.target_signer),
    )
    if not NativeTargetExchangeSignatureVerifier().verify_result(
        result,
        broker_pin=configuration.target_broker_pin,
        route_id=challenge.route_id,
        request_id=challenge.request_id,
    ):
        raise CoordinatorError("frontend target result is not native-verified")
    outcome = state.outcome
    if (
        evidence.request_id != challenge.request_id
        or outcome.target_preflight_nonce != challenge.target_preflight_nonce
        or outcome.challenge_digest != challenge.challenge_digest
        or outcome.kind is not TargetOutcomeKind.EXITED
        or evidence.terminal_status != int(TargetOutcomeKind.EXITED)
        or evidence.native_terminal_status != int(TargetOutcomeKind.EXITED)
        or outcome.code != evidence.terminal_code
    ):
        raise CoordinatorError(
            "frontend target result changed the root challenge binding"
        )


def _verify_owner_precommit_frontend_result(
    *,
    evidence: _OwnerPrecommitFrontendEvidence,
    configuration: PublicRouteConfiguration,
    challenge: _TargetChallengeBinding,
) -> None:
    """Require F's refusal follow-up to be one signed native NotStarted result."""
    from privilege_protocol import PublicKey
    from privilege_target_exchange import (
        SignedTargetExecutionResult,
        TargetOutcomeKind,
        decode_target_execution_result_record,
    )

    try:
        state = decode_target_execution_result_record(evidence.target_record)
    except ValueError as error:
        raise CoordinatorError(
            "owner-loss frontend target result is invalid"
        ) from error
    result = SignedTargetExecutionResult(
        state=state,
        record=evidence.target_record,
        signature=evidence.target_signature,
        signer=PublicKey(evidence.target_signer),
    )
    if not NativeTargetExchangeSignatureVerifier().verify_result(
        result,
        broker_pin=configuration.target_broker_pin,
        route_id=challenge.route_id,
        request_id=challenge.request_id,
    ):
        raise CoordinatorError(
            "owner-loss frontend target result is not native-verified"
        )
    outcome = state.outcome
    if (
        evidence.refusal_error != "DENIED"
        or evidence.request_id != challenge.request_id
        or evidence.route_id != challenge.route_id
        or outcome.request_id != challenge.request_id
        or outcome.route_id != challenge.route_id
        or outcome.target_preflight_nonce != challenge.target_preflight_nonce
        or outcome.challenge_digest != challenge.challenge_digest
        or outcome.kind is not TargetOutcomeKind.NOT_STARTED
        or outcome.code is not None
    ):
        raise CoordinatorError(
            "owner-loss frontend result changed verified cancellation"
        )


def _current_boot_evidence() -> tuple[bytes, bytes]:
    """Read the guest's current UUID and the native SHA-256 boot identity once."""
    try:
        raw_boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
        boot_uuid = bytes.fromhex(raw_boot.decode("ascii").strip().replace("-", ""))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise CoordinatorError("root cannot read the current boot identity") from error
    if len(boot_uuid) != 16 or not any(boot_uuid):
        raise CoordinatorError("root current boot UUID is invalid")
    return boot_uuid, hashlib.sha256(raw_boot).digest()


def _current_profile_epoch() -> int:
    """Read the root-owned epoch that the native authentication record must repeat."""
    try:
        contents = Path("/var/lib/omarchy-privilege/profile-epoch").read_text(
            encoding="ascii"
        )
    except OSError as error:
        raise CoordinatorError("root cannot read the current profile epoch") from error
    if re.fullmatch(r"[1-9][0-9]*\n", contents) is None:
        raise CoordinatorError("root current profile epoch is invalid")
    return int(contents[:-1])


def _raw_native_record(record: _RawNativeRecord) -> dict[str, int | str]:
    """Render exact root-read ledger bytes and their independent capture metadata."""
    return {
        "raw_base64": base64.b64encode(record.raw_bytes).decode("ascii"),
        "raw_sha256": record.raw_sha256,
        "captured_monotonic_ns": record.captured_monotonic_ns,
    }


def _frontend_precommit_fault_report(
    fault: _FrontendPrecommitFault,
) -> dict[str, int | str]:
    """Render root's bounded pidfd fault facts without representing a frontend result."""
    return {
        "polkit_before_approval_pid": fault.polkit_before_approval.pid,
        "polkit_before_approval_start_identity": fault.polkit_before_approval.start_identity,
        "polkit_before_approval_state": fault.polkit_before_approval.state,
        "polkit_before_approval_captured_monotonic_ns": (
            fault.polkit_before_approval.captured_monotonic_ns
        ),
        "polkit_at_frontend_kill_pid": fault.polkit_at_frontend_kill.pid,
        "polkit_at_frontend_kill_start_identity": (
            fault.polkit_at_frontend_kill.start_identity
        ),
        "polkit_at_frontend_kill_state": fault.polkit_at_frontend_kill.state,
        "polkit_at_frontend_kill_captured_monotonic_ns": (
            fault.polkit_at_frontend_kill.captured_monotonic_ns
        ),
        "frontend_pid": fault.frontend_pid,
        "frontend_start_identity": fault.frontend_start_identity,
        "original_leaf_pid": fault.original_leaf_pid,
        "original_leaf_start_identity": fault.original_leaf_start_identity,
        "frontend_killed_monotonic_ns": fault.killed_monotonic_ns,
    }


def _owner_precommit_fault_report(
    fault: _OwnerPrecommitFault,
) -> dict[str, int | str]:
    """Serialize only root-observed owner-loss facts; no status is inferred."""
    return {
        "polkit_before_approval_pid": fault.polkit_before_approval.pid,
        "polkit_before_approval_start_identity": fault.polkit_before_approval.start_identity,
        "polkit_before_approval_state": fault.polkit_before_approval.state,
        "polkit_before_approval_captured_monotonic_ns": (
            fault.polkit_before_approval.captured_monotonic_ns
        ),
        "polkit_at_leaf_kill_pid": fault.polkit_at_leaf_kill.pid,
        "polkit_at_leaf_kill_start_identity": fault.polkit_at_leaf_kill.start_identity,
        "polkit_at_leaf_kill_state": fault.polkit_at_leaf_kill.state,
        "polkit_at_leaf_kill_captured_monotonic_ns": (
            fault.polkit_at_leaf_kill.captured_monotonic_ns
        ),
        "frontend_pid": fault.frontend_pid,
        "frontend_start_identity": fault.frontend_start_identity,
        "scope_guardian_pid": fault.scope_guardian_pid,
        "scope_guardian_start_identity": fault.scope_guardian_start_identity,
        "original_leaf_pid": fault.original_leaf_pid,
        "original_leaf_start_identity": fault.original_leaf_start_identity,
        "original_leaf_parent_pid": fault.original_leaf_parent_pid,
        "original_leaf_killed_monotonic_ns": fault.killed_monotonic_ns,
    }


def _frontend_postcommit_fault_report(
    fault: _FrontendPostcommitFault,
) -> dict[str, object]:
    """Serialize the root-only post-commit child and frontend fault observations."""
    return {
        "frontend_pid": fault.frontend_pid,
        "frontend_start_identity": fault.frontend_start_identity,
        "committed_child_pid": fault.child_pid,
        "committed_child_start_identity": fault.child_start_identity,
        "committed_child_real_uid": fault.child_real_uid,
        "committed_child_effective_uid": fault.child_effective_uid,
        "committed_child_executable_device": fault.child_executable_device,
        "committed_child_executable_inode": fault.child_executable_inode,
        "committed_child_executable_sha256": fault.child_executable_sha256,
        "committed_child_argv": list(fault.child_argv),
        "child_live_before_fault_monotonic_ns": fault.child_live_before_fault_monotonic_ns,
        "frontend_killed_monotonic_ns": fault.killed_monotonic_ns,
        "child_live_after_fault_monotonic_ns": fault.child_live_after_fault_monotonic_ns,
    }


def _broker_owner_snapshot_report(snapshot: _BrokerOwnerSnapshot) -> dict[str, object]:
    """Serialize only the exact read-only Broker ownership facts root retained."""
    evidence = snapshot.evidence
    identity = evidence.identity

    def path_report(path: _ObservedFixedPath) -> dict[str, int | str]:
        return {
            "path": os.fspath(path.path),
            "device": path.device,
            "inode": path.inode,
        }

    return {
        "captured_monotonic_ns": snapshot.captured_monotonic_ns,
        "identity": {
            "pid": identity.pid,
            "start_time": identity.start_time,
            "executable_device": identity.executable_device,
            "executable_inode": identity.executable_inode,
            "executable_sha256": identity.executable_sha256,
            "real_uid": identity.real_uid,
            "effective_uid": identity.effective_uid,
            "pidfd": identity.pidfd,
        },
        "outcomes_root": path_report(evidence.outcomes_root),
        "outcomes_lock_path": path_report(evidence.outcomes_lock_path),
        "listener_path": path_report(evidence.listener_path),
        "outcome_lock": {
            "holder_pid": evidence.outcome_lock.holder_pid,
            "lock_fd": evidence.outcome_lock.lock_fd,
            "device": evidence.outcome_lock.device,
            "inode": evidence.outcome_lock.inode,
            "lock_record": evidence.outcome_lock.lock_record,
        },
        "listener": {
            "holder_pid": evidence.listener.holder_pid,
            "fd": evidence.listener.fd,
            "socket_inode": evidence.listener.socket_inode,
        },
    }


def _require_unchanged_broker_owner(
    initial: _ObservedBroker, latest: _ObservedBroker
) -> None:
    """Reject a live Broker recapture that changed immutable ownership facts."""
    initial_identity = initial.identity
    latest_identity = latest.identity
    if (
        (
            initial_identity.pid,
            initial_identity.start_time,
            initial_identity.executable_device,
            initial_identity.executable_inode,
            initial_identity.executable_sha256,
            initial_identity.real_uid,
            initial_identity.effective_uid,
        )
        != (
            latest_identity.pid,
            latest_identity.start_time,
            latest_identity.executable_device,
            latest_identity.executable_inode,
            latest_identity.executable_sha256,
            latest_identity.real_uid,
            latest_identity.effective_uid,
        )
        or (
            initial.outcomes_root.path,
            initial.outcomes_root.device,
            initial.outcomes_root.inode,
            initial.outcomes_lock_path.path,
            initial.outcomes_lock_path.device,
            initial.outcomes_lock_path.inode,
            initial.listener_path.path,
            initial.listener_path.device,
            initial.listener_path.inode,
        )
        != (
            latest.outcomes_root.path,
            latest.outcomes_root.device,
            latest.outcomes_root.inode,
            latest.outcomes_lock_path.path,
            latest.outcomes_lock_path.device,
            latest.outcomes_lock_path.inode,
            latest.listener_path.path,
            latest.listener_path.device,
            latest.listener_path.inode,
        )
        or (
            initial.outcome_lock.holder_pid,
            initial.outcome_lock.lock_fd,
            initial.outcome_lock.device,
            initial.outcome_lock.inode,
            initial.outcome_lock.lock_record,
        )
        != (
            latest.outcome_lock.holder_pid,
            latest.outcome_lock.lock_fd,
            latest.outcome_lock.device,
            latest.outcome_lock.inode,
            latest.outcome_lock.lock_record,
        )
        or (
            initial.listener.holder_pid,
            initial.listener.fd,
            initial.listener.socket_inode,
        )
        != (
            latest.listener.holder_pid,
            latest.listener.fd,
            latest.listener.socket_inode,
        )
    ):
        raise CoordinatorError("root broker ownership changed during proof")


def _output_fixture_report(
    *,
    fixture: _OutputFixtureRuntime,
    initial: object,
    final: object,
    request_id: bytes,
    route_id: bytes,
    plan_sha256: str,
    profile_boot_sha256: str,
    profile_epoch: int,
    policy_generation: int,
) -> dict[str, object]:
    """Bind two root fixture snapshots to the accepted request and frozen profile."""
    if (
        len(request_id) != 16
        or not any(request_id)
        or len(route_id) != 16
        or not any(route_id)
        or re.fullmatch(r"[0-9a-f]{64}", plan_sha256) is None
        or re.fullmatch(r"[0-9a-f]{64}", profile_boot_sha256) is None
        or profile_epoch <= 0
        or policy_generation <= 0
    ):
        raise CoordinatorError("root output fixture binding is invalid")
    return {
        "binding": {
            "request_id": request_id.hex(),
            "route_id": route_id.hex(),
            "plan_sha256": plan_sha256,
            "profile_boot_sha256": profile_boot_sha256,
            "profile_epoch": profile_epoch,
            "policy_generation": policy_generation,
        },
        "pre_profile": fixture.snapshot_report(initial),
        "final_before_terminal": fixture.snapshot_report(final),
    }


def _frontend_report(evidence: _FrontendEvidence) -> dict[str, int | str | bool]:
    """Render F's retained evidence without replacing any byte-bearing binding."""
    return {
        "leaf_peer_pid": evidence.leaf_peer_pid,
        "frontend_listener_socket_inode": evidence.frontend_listener_socket_inode,
        "request_id": evidence.request_id.hex(),
        "terminal_code": evidence.terminal_code,
        "terminal_status": evidence.terminal_status,
        "native_terminal_status": evidence.native_terminal_status,
        "stdout_pipe_inode": evidence.stdout_pipe_inode,
        "stderr_pipe_inode": evidence.stderr_pipe_inode,
        "stdout_base64": base64.b64encode(evidence.stdout).decode("ascii"),
        "stderr_base64": base64.b64encode(evidence.stderr).decode("ascii"),
        "stdout_sha256": evidence.stdout_sha256,
        "stderr_sha256": evidence.stderr_sha256,
        "stdout_eof": evidence.stdout_eof,
        "stderr_eof": evidence.stderr_eof,
        "target_record_base64": base64.b64encode(evidence.target_record).decode(
            "ascii"
        ),
        "target_signature_base64": base64.b64encode(evidence.target_signature).decode(
            "ascii"
        ),
        "target_signer_base64": base64.b64encode(evidence.target_signer).decode(
            "ascii"
        ),
    }


def _stop_owned_frontend(frontend: subprocess.Popen[bytes]) -> None:
    """Bound the only process root started without touching any native scoped process."""
    if frontend.poll() is not None:
        return
    frontend.terminate()
    try:
        frontend.wait(timeout=10)
    except subprocess.TimeoutExpired:
        frontend.kill()
        try:
            frontend.wait(timeout=10)
        except subprocess.TimeoutExpired as error:
            raise CoordinatorError("root frontend could not be reaped") from error


def _parse_dead_frontend_route_cleanup(
    stdout: bytes,
    *,
    expected_route_id: bytes,
    expected_selected_key: bytes,
) -> _DeadFrontendRouteCleanup:
    """Accept only root's bounded canonical UID-1000 RouteClient close reply."""
    if len(stdout) > 1024:
        raise CoordinatorError("dead frontend route cleanup status is oversized")
    try:
        lines = stdout.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise CoordinatorError(
            "dead frontend route cleanup status is not ASCII"
        ) from error
    if len(lines) != 3:
        raise CoordinatorError("dead frontend route cleanup status has invalid fields")
    fields: dict[str, str] = {}
    for line in lines:
        key, separator, value = line.partition("=")
        if separator != "=" or not key or key in fields:
            raise CoordinatorError("dead frontend route cleanup status is malformed")
        fields[key] = value
    if set(fields) != {
        "route_id",
        "selected_key_base64",
        "remaining_lifetime_ns",
    }:
        raise CoordinatorError("dead frontend route cleanup status changed shape")
    try:
        route_id = bytes.fromhex(fields["route_id"])
        selected_key = base64.b64decode(fields["selected_key_base64"], validate=True)
        remaining_lifetime_ns = int(fields["remaining_lifetime_ns"])
    except ValueError as error:
        raise CoordinatorError(
            "dead frontend route cleanup status has invalid values"
        ) from error
    if (
        route_id != expected_route_id
        or selected_key != expected_selected_key
        or remaining_lifetime_ns != 0
    ):
        raise CoordinatorError(
            "dead frontend route cleanup status changed closed lease"
        )
    return _DeadFrontendRouteCleanup(
        route_id=route_id,
        selected_key=selected_key,
        remaining_lifetime_ns=remaining_lifetime_ns,
        captured_monotonic_ns=time.monotonic_ns(),
    )


def _close_dead_frontend_route(
    *,
    config: Path,
    proof_runtime: Path,
    runtime_lib: Path,
    route_id: bytes,
    selected_key: bytes,
) -> _DeadFrontendRouteCleanup:
    """Run the reviewed UID-1000 route close after root verified frontend loss."""
    wheel_gid = grp.getgrnam("wheel").gr_gid
    bootstrap = (
        "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
        "runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    )
    completed = subprocess.run(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            "-c",
            bootstrap,
            os.fspath(runtime_lib),
            os.fspath(proof_runtime),
            "close-dead-frontend-route",
            "--config",
            os.fspath(config),
            "--route",
            route_id.hex(),
        ),
        capture_output=True,
        check=False,
        user=_FRONTEND_UID,
        group=_FRONTEND_GID,
        extra_groups=(wheel_gid,),
        env={"PATH": "/usr/bin:/bin"},
        timeout=15,
    )
    if completed.returncode != 0 or completed.stderr:
        raise CoordinatorError("UID-1000 dead frontend route cleanup failed")
    return _parse_dead_frontend_route_cleanup(
        completed.stdout,
        expected_route_id=route_id,
        expected_selected_key=selected_key,
    )


def _root_main(arguments: _CoordinatorArguments) -> int:
    """Run one guarded root/F/leaf composition and retain only structured evidence."""
    from privilege_enrollment import load_production_enrollment

    _require_isolated_guest()
    proof_runtime = Path(__file__).with_name("direct-queued-proof.py")
    runtime_lib = Path(__file__).with_name("lib")
    proof = _load_direct_proof(proof_runtime)
    queued_observer = _load_observer(
        Path(__file__).with_name("queued-proof-observe.py"), queued=True
    )
    direct_observer = _load_observer(
        Path(__file__).with_name("direct-queued-observe.py"), queued=False
    )
    native_evidence = _load_native_evidence(
        Path(__file__).with_name("direct-queued-evidence.py")
    )
    output_fixture = (
        _load_output_fixture(
            Path(__file__).with_name("direct-queued-output-fixture.py")
        )
        if arguments.case == "output"
        else None
    )
    if not isinstance(queued_observer, _QueuedProofObserver) or not isinstance(
        direct_observer, _DirectQueuedObserver
    ):
        raise CoordinatorError("root observer has an unexpected surface")
    enrollment = load_production_enrollment()
    configuration = public_route_configuration(enrollment)
    selected = enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0407"
    )
    assets = _frozen_assets(
        proof=proof,
        assets_path=arguments.assets,
        configuration=configuration,
        expected_seat_broker_pin=base64.b64encode(
            selected.seat.broker_public_key.value
        ).decode("ascii"),
    )
    initial_output_fixture = (
        output_fixture.read_snapshot() if output_fixture is not None else None
    )
    if _RUNTIME.exists():
        raise CoordinatorError("direct queued runtime path already exists")
    config = _write_public_configuration(
        directory=_RUNTIME, configuration=configuration
    )
    status = _RUNTIME / "frontend-status"
    status.touch(mode=0o600)
    os.chown(status, _FRONTEND_UID, _FRONTEND_GID)
    broker_evidence = _observe_installed_broker(queued_observer)
    service = _RootSeatService(
        assets=assets,
        configuration=configuration,
        runtime=_RUNTIME,
        broker_observer=queued_observer,
        broker_evidence=broker_evidence,
        direct_observer=direct_observer,
        frontend_precommit_loss=arguments.case == "frontend-precommit-loss",
        owner_precommit_loss=arguments.case == "owner-precommit-loss",
        frontend_postcommit_loss=arguments.case == "frontend-postcommit-loss",
    )
    service.start()
    server: threading.Thread | None = None
    frontend: subprocess.Popen[bytes] | None = None
    try:
        wheel_gid = grp.getgrnam("wheel").gr_gid
        bootstrap = (
            "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
            "runpy.run_path(sys.argv.pop(1),run_name='__main__')"
        )
        command = (
            "/usr/bin/python3",
            "-B",
            "-I",
            "-c",
            bootstrap,
            os.fspath(runtime_lib),
            os.fspath(proof_runtime),
            "frontend",
            "--case",
            arguments.case,
            "--config",
            os.fspath(config),
            "--proof-runtime",
            os.fspath(proof_runtime),
            "--runtime-lib",
            os.fspath(runtime_lib),
            "--seat-socket",
            os.fspath(service.path),
            "--status",
            os.fspath(status),
        )
        frontend = subprocess.Popen(
            command,
            user=_FRONTEND_UID,
            group=_FRONTEND_GID,
            extra_groups=(wheel_gid,),
            close_fds=True,
            env={"PATH": "/usr/bin:/bin"},
        )
        service.pin_frontend(frontend.pid)
        server = threading.Thread(target=service.serve_once, name="root-seat-service")
        server.start()
        frontend_status = frontend.wait(timeout=180)
        if arguments.case == "frontend-postcommit-loss":
            service.require_service_healthy()
            request_id = service.postcommit_loss_request_id()
            if frontend_status != -signal.SIGKILL:
                raise CoordinatorError("root pinned frontend did not exit by SIGKILL")
            frontend_exit_observed_at = time.monotonic_ns()
            child_live_after_exit_at = (
                service.observe_postcommit_child_after_frontend_exit(
                    frontend_exit_observed_at
                )
            )
            terminal_outcome, settled_authentication = (
                _observe_postcommit_loss_settlement(direct_observer, request_id)
            )
            if terminal_outcome.captured_monotonic_ns <= child_live_after_exit_at:
                raise CoordinatorError(
                    "native terminal observation predates live post-exit child"
                )
            service.verify_native_postcommit_loss_evidence(
                verifier=native_evidence,
                terminal_outcome=terminal_outcome,
                settled_authentication=settled_authentication,
            )
            route_cleanup = _close_dead_frontend_route(
                config=config,
                proof_runtime=proof_runtime,
                runtime_lib=runtime_lib,
                route_id=configuration.route_id,
                selected_key=configuration.selected_key_fingerprint.encode("ascii"),
            )
            original_scope_cleanup = service.cleanup_postcommit_original_scope()
            service.recapture_broker_owner()
            service.require_service_healthy()
            root_evidence = service.native_evidence()
            root_evidence["frontend_exit_status"] = frontend_status
            root_evidence["frontend_exit_observed_monotonic_ns"] = (
                frontend_exit_observed_at
            )
            root_evidence["committed_child_live_after_frontend_exit_monotonic_ns"] = (
                child_live_after_exit_at
            )
            root_evidence["dead_frontend_route_cleanup"] = {
                "route_id": route_cleanup.route_id.hex(),
                "selected_key_base64": base64.b64encode(
                    route_cleanup.selected_key
                ).decode("ascii"),
                "remaining_lifetime_ns": route_cleanup.remaining_lifetime_ns,
                "captured_monotonic_ns": route_cleanup.captured_monotonic_ns,
            }
            root_evidence["original_scope_cleanup"] = [
                {
                    "pid": cleanup.pid,
                    "start_identity": cleanup.start_identity,
                    "action": cleanup.action,
                    "captured_monotonic_ns": cleanup.captured_monotonic_ns,
                }
                for cleanup in original_scope_cleanup
            ]
            report = (
                json.dumps(
                    {
                        "case": arguments.case,
                        "frontend": None,
                        "native": {
                            "authentication": _raw_native_record(
                                settled_authentication
                            ),
                            "outcome": _raw_native_record(terminal_outcome),
                            "root": root_evidence,
                        },
                        "version": 1,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("ascii")
                + b"\n"
            )
            arguments.report.write_bytes(report)
            return 0
        if arguments.case == "owner-precommit-loss":
            if frontend_status != _OWNER_PRECOMMIT_LOSS_EXIT:
                raise CoordinatorError("owner-loss frontend did not exit by refusal")
            service.require_service_healthy()
            frontend_evidence = _owner_precommit_frontend_evidence(status)
            request_id = service.precommit_loss_request_id()
            if frontend_evidence.request_id != request_id:
                raise CoordinatorError("owner-loss frontend changed the root request")
            _verify_owner_precommit_frontend_result(
                evidence=frontend_evidence,
                configuration=configuration,
                challenge=service.target_challenge_binding(),
            )
            native_outcome, native_authentication = _observe_precommit_loss_settlement(
                direct_observer, request_id
            )
            service.verify_native_precommit_loss_evidence(
                verifier=native_evidence,
                cancelled_outcome=native_outcome,
                settled_authentication=native_authentication,
            )
            route_cleanup = _close_dead_frontend_route(
                config=config,
                proof_runtime=proof_runtime,
                runtime_lib=runtime_lib,
                route_id=configuration.route_id,
                selected_key=configuration.selected_key_fingerprint.encode("ascii"),
            )
            original_scope_cleanup = service.cleanup_precommit_original_scope()
            service.recapture_broker_owner()
            service.require_service_healthy()
            root_evidence = service.native_evidence()
            root_evidence["dead_frontend_route_cleanup"] = {
                "route_id": route_cleanup.route_id.hex(),
                "selected_key_base64": base64.b64encode(
                    route_cleanup.selected_key
                ).decode("ascii"),
                "remaining_lifetime_ns": route_cleanup.remaining_lifetime_ns,
                "captured_monotonic_ns": route_cleanup.captured_monotonic_ns,
            }
            root_evidence["original_scope_cleanup"] = [
                {
                    "pid": cleanup.pid,
                    "start_identity": cleanup.start_identity,
                    "action": cleanup.action,
                    "captured_monotonic_ns": cleanup.captured_monotonic_ns,
                }
                for cleanup in original_scope_cleanup
            ]
            report = (
                json.dumps(
                    {
                        "case": arguments.case,
                        "frontend": {
                            "refusal_error": frontend_evidence.refusal_error,
                            "request_id": frontend_evidence.request_id.hex(),
                            "route_id": frontend_evidence.route_id.hex(),
                            "target_record_base64": base64.b64encode(
                                frontend_evidence.target_record
                            ).decode("ascii"),
                            "target_signature_base64": base64.b64encode(
                                frontend_evidence.target_signature
                            ).decode("ascii"),
                            "target_signer_base64": base64.b64encode(
                                frontend_evidence.target_signer
                            ).decode("ascii"),
                        },
                        "native": {
                            "authentication": _raw_native_record(native_authentication),
                            "outcome": _raw_native_record(native_outcome),
                            "root": root_evidence,
                        },
                        "version": 1,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("ascii")
                + b"\n"
            )
            arguments.report.write_bytes(report)
            return 0
        if arguments.case == "frontend-precommit-loss":
            if frontend_status != -signal.SIGKILL:
                raise CoordinatorError("root pinned frontend did not exit by SIGKILL")
            service.require_service_healthy()
            request_id = service.precommit_loss_request_id()
            native_outcome, native_authentication = _observe_precommit_loss_settlement(
                direct_observer, request_id
            )
            service.verify_native_precommit_loss_evidence(
                verifier=native_evidence,
                cancelled_outcome=native_outcome,
                settled_authentication=native_authentication,
            )
            route_cleanup = _close_dead_frontend_route(
                config=config,
                proof_runtime=proof_runtime,
                runtime_lib=runtime_lib,
                route_id=configuration.route_id,
                selected_key=configuration.selected_key_fingerprint.encode("ascii"),
            )
            original_scope_cleanup = service.cleanup_precommit_original_scope()
            service.recapture_broker_owner()
            service.require_service_healthy()
            root_evidence = service.native_evidence()
            root_evidence["dead_frontend_route_cleanup"] = {
                "route_id": route_cleanup.route_id.hex(),
                "selected_key_base64": base64.b64encode(
                    route_cleanup.selected_key
                ).decode("ascii"),
                "remaining_lifetime_ns": route_cleanup.remaining_lifetime_ns,
                "captured_monotonic_ns": route_cleanup.captured_monotonic_ns,
            }
            root_evidence["original_scope_cleanup"] = [
                {
                    "pid": cleanup.pid,
                    "start_identity": cleanup.start_identity,
                    "action": cleanup.action,
                    "captured_monotonic_ns": cleanup.captured_monotonic_ns,
                }
                for cleanup in original_scope_cleanup
            ]
            report = (
                json.dumps(
                    {
                        "case": arguments.case,
                        "frontend": None,
                        "native": {
                            "authentication": _raw_native_record(native_authentication),
                            "outcome": _raw_native_record(native_outcome),
                            "root": root_evidence,
                        },
                        "version": 1,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("ascii")
                + b"\n"
            )
            arguments.report.write_bytes(report)
            return 0
        if frontend_status != 0:
            raise CoordinatorError("UID-1000 frontend did not complete the proof")
        service.require_service_healthy()
        final_output_fixture = None
        if output_fixture is not None:
            if initial_output_fixture is None:
                raise CoordinatorError("root output fixture witness is unavailable")
            final_output_fixture = output_fixture.capture_current()
            output_fixture.require_unchanged(
                initial_output_fixture, final_output_fixture
            )
        evidence = _frontend_evidence(status, case=arguments.case)
        request_id = evidence.request_id
        native_outcome = direct_observer.observe_outcome(request_id)
        native_authentication = direct_observer.observe_authentication(request_id)
        service.verify_frontend_binding(evidence)
        _verify_frontend_terminal_result(
            evidence=evidence,
            configuration=configuration,
            challenge=service.target_challenge_binding(),
        )
        service.verify_native_terminal_evidence(
            verifier=native_evidence,
            outcome=native_outcome,
            settled_authentication=native_authentication,
            expected_exit_code=evidence.terminal_code,
        )
        service.recapture_broker_owner()
        service.require_service_healthy()
        root_evidence = service.native_evidence()
        if output_fixture is not None:
            if initial_output_fixture is None or final_output_fixture is None:
                raise CoordinatorError("root output fixture witness is incomplete")
            context = service.native_verification_context()
            root_evidence["output_fixture"] = _output_fixture_report(
                fixture=output_fixture,
                initial=initial_output_fixture,
                final=final_output_fixture,
                request_id=evidence.request_id,
                route_id=configuration.route_id,
                plan_sha256=assets.proof_root.name,
                profile_boot_sha256=assets.profile_boot_sha256,
                profile_epoch=context.profile_epoch,
                policy_generation=context.policy_generation,
            )
        report = (
            json.dumps(
                {
                    "case": arguments.case,
                    "frontend": _frontend_report(evidence),
                    "native": {
                        "authentication": _raw_native_record(native_authentication),
                        "outcome": _raw_native_record(native_outcome),
                        "root": root_evidence,
                    },
                    "version": 1,
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("ascii")
            + b"\n"
        )
        arguments.report.write_bytes(report)
        return 0
    except subprocess.TimeoutExpired as error:
        raise CoordinatorError("UID-1000 frontend exceeded proof deadline") from error
    finally:
        try:
            if frontend is not None:
                _stop_owned_frontend(frontend)
            service.close()
        finally:
            queued_observer.close_broker_owner_evidence(broker_evidence)
        if server is not None:
            server.join(timeout=1.0)
            if server.is_alive():
                raise CoordinatorError("root seat service did not stop")
        for path in (status, config):
            path.unlink(missing_ok=True)
        _RUNTIME.rmdir()


def main(argv: tuple[str, ...]) -> int:
    """Dispatch a root coordinator, its frontend, or the original S2 leaf role."""
    arguments = _arguments(argv)
    if isinstance(arguments, _CoordinatorArguments):
        if os.geteuid() != 0:
            return _HOST_REFUSAL
        return _root_main(arguments)
    if isinstance(arguments, _FrontendArguments):
        return _frontend_main(arguments)
    if isinstance(arguments, _LeafArguments):
        return _leaf_main(arguments)
    if isinstance(arguments, _GuardianArguments):
        return _guardian_main(arguments)
    return _close_dead_frontend_route_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main(tuple(sys.argv[1:])))
    stdout: bytes
    stderr: bytes
