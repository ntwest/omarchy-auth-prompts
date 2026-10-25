"""Seat-side composition of root-owned approval and target freshness.

This module does not execute as root and never receives a PIN.  It wires the
seat's signed boot proof and observation chain to the root admission service.
The caller must provide an authentication-turn owner; queue implementation is
outside this composition boundary.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, final

from privilege_popup_adapter import SubprocessPrivilegePopupShell
from privilege_root_seat_controller import RootSeatController
from privilege_seat_admission_channel import UnixSeatAdmissionChannel
from privilege_seat_admission_client import SeatAdmissionClient
from privilege_seat_approval_session import SeatApprovalOperation, SeatApprovalSession
from privilege_seat_signing_client import SeatSigningClient, UnixSeatSigningChannel

if TYPE_CHECKING:
    from privilege_origin_v2 import OriginProofSidecar
    from privilege_popup_adapter import PrivilegePopupShell
    from privilege_seat_admission_wire import (
        SeatAdmissionAdmitRequest,
        SeatAdmissionAdmitSuccess,
        SeatAdmissionApprovalSuccess,
        SeatAdmissionBeginRequest,
        SeatAdmissionBeginSuccess,
        SeatAdmissionCancelSuccess,
    )
    from privilege_seat_signing_wire import SeatSigningBootProofRequest
    from privilege_seat_v2 import ApprovalV2
    from privilege_seat_wire import (
        SeatFreshnessChallenge,
        SignedSeatBootProof,
        SignedSeatObservation,
    )
    from privilege_target_admission_probe import SignedTargetAdmissionProbe
    from privilege_target_exchange import SignedTargetChallenge


class AuthenticationTurns(Protocol):
    """The caller-owned serialized authentication turn around root signing."""

    def acquire(self, *, kind: str) -> None:
        """Acquire one named authentication turn before the root popup opens."""
        ...

    def release(self) -> None:
        """Release the turn after root signing and its cleanup complete."""
        ...


class _SeatSigner(Protocol):
    def boot_proof(self, request: SeatSigningBootProofRequest) -> SignedSeatBootProof:
        """Return one target-bound seat boot proof."""
        ...

    def observation(self, challenge: SeatFreshnessChallenge) -> SignedSeatObservation:
        """Return one signed unlocked observation."""
        ...


class _RootSeatTarget(Protocol):
    def seat_boot_proof(self, proof: SignedSeatBootProof) -> SeatFreshnessChallenge:
        """Start the target-issued seat freshness chain."""
        ...

    def seat_observation(
        self, observation: SignedSeatObservation
    ) -> SeatFreshnessChallenge:
        """Advance one target-issued seat freshness chain."""
        ...

    def admission_probe(
        self, *, challenge: SignedTargetChallenge, seat_nonce: bytes
    ) -> SignedTargetAdmissionProbe:
        """Return one target-signed proof for root admission."""
        ...


class _AdmissionClient(Protocol):
    def begin(self, request: SeatAdmissionBeginRequest) -> SeatAdmissionBeginSuccess:
        """Reserve one root admission nonce."""
        ...

    def admit(self, request: SeatAdmissionAdmitRequest) -> SeatAdmissionAdmitSuccess:
        """Admit one target-live proof to the root service."""
        ...

    def approval(self, request_id: bytes) -> SeatAdmissionApprovalSuccess:
        """Request one root-side hardware signature."""
        ...

    def cancel(self, request_id: bytes) -> SeatAdmissionCancelSuccess:
        """Cancel one exact root-side admission."""
        ...


class _RootController(Protocol):
    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        """Return one root-signed PAP2 result without exposing a PIN."""
        ...


class _AdmissionFactory(Protocol):
    def __call__(self) -> _AdmissionClient:
        """Construct one root admission client for one approval session."""
        ...


class _ShellFactory(Protocol):
    def __call__(self) -> PrivilegePopupShell:
        """Construct the fixed shell client for one root approval controller."""
        ...


class _ControllerFactory(Protocol):
    def __call__(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: _RootSeatTarget,
        admission: _AdmissionClient,
        shell: PrivilegePopupShell,
    ) -> _RootController:
        """Bind one root controller to the exact seat-approved inputs."""
        ...


def _production_signer() -> _SeatSigner:
    return SeatSigningClient(channel=UnixSeatSigningChannel())


def _production_admission() -> _AdmissionClient:
    return SeatAdmissionClient(channel=UnixSeatAdmissionChannel())


def _production_shell() -> PrivilegePopupShell:
    return SubprocessPrivilegePopupShell("/usr/share/omarchy/bin/omarchy-shell")


@final
class _TurnBoundController:
    def __init__(self, *, controller: _RootController, turns: AuthenticationTurns) -> None:
        self._controller = controller
        self._turns = turns

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        """Hold the caller-owned turn through root signing and root cleanup."""
        self._turns.acquire(kind="pkexec")
        primary_error: BaseException | None = None
        try:
            return self._controller.run(envelope, origin_sidecar)
        except BaseException as error:
            primary_error = error
            raise
        finally:
            try:
                self._turns.release()
            except Exception as cleanup_error:
                if primary_error is not None:
                    primary_error.add_note(
                        "authentication-turn release also failed after root approval"
                    )
                else:
                    raise cleanup_error


@final
class RootSeatApprovalSession:
    """Seat-side root approval composition with caller-owned authentication turns."""

    def __init__(
        self,
        *,
        turns: AuthenticationTurns,
        signer: _SeatSigner | None = None,
        admission_factory: _AdmissionFactory = _production_admission,
        shell_factory: _ShellFactory = _production_shell,
        controller_factory: _ControllerFactory = RootSeatController,
    ) -> None:
        self._turns = turns
        self._signer = _production_signer() if signer is None else signer
        self._admission_factory = admission_factory
        self._shell_factory = shell_factory
        self._controller_factory = controller_factory

    def open(
        self,
        *,
        challenge: SignedTargetChallenge,
        origin: OriginProofSidecar,
        target: _RootSeatTarget,
    ) -> SeatApprovalOperation:
        """Start the existing freshness pump around one root-owned approval."""
        controller = self._controller_factory(
            challenge=challenge,
            origin=origin,
            target=target,
            admission=self._admission_factory(),
            shell=self._shell_factory(),
        )
        session = SeatApprovalSession(
            signer=self._signer,
            controller=_TurnBoundController(controller=controller, turns=self._turns),
        )
        return session.open(challenge=challenge, origin=origin, target=target)
