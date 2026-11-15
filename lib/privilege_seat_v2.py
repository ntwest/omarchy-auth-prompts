"""Present one fully verified version-two privilege approval before PIN entry.

The controller has no transport, broker, popup implementation, or hardware
provider.  Its injected boundaries must first verify the target challenge and
the requester origin proof, then the controller may offer a one-use PIN to the
admitted signer for one PAP2 record.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_pin import PrivilegePinHandoff, SignerPeerVerifier
from privilege_protocol import (
    MAX_RENDERED_COMMAND_BYTES,
    ProtocolError,
    numbered_argv,
    validate_pkexec_strings,
)
from privilege_protocol_v2 import (
    ChallengeV2,
    approval_record_v2_for_challenge,
    encode_approval_record_v2,
    is_challenge_v4,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_origin_v2 import OriginProof

MAX_APPROVAL_SECONDS = 600.0


class UnverifiedV2Approval(ValueError):
    """The seat could not verify every record required before PIN entry."""


class UnknownV2EnrolledKey(ValueError):
    """The verified selected key has no safe local display label."""


class SeatV2Locked(ValueError):
    """The seat lock state does not permit approval."""


class SeatV2Expired(ValueError):
    """The target's approval lifetime elapsed at the seat."""


class SeatV2Cancelled(ValueError):
    """The approval popup was cancelled before a signature was made."""


class SeatV2SignatureRejected(ValueError):
    """The signer did not produce one nonempty PAP2 signature."""


class SeatV2CleanupFailed(RuntimeError):
    """The seat could not close the popup or release its signer turn."""


class _ChallengeVerifier(Protocol):
    def verify(self, envelope: object, *, broker_pin: object) -> ChallengeV2 | None:
        """Return only a canonical target-broker ChallengeV2."""
        raise NotImplementedError


class _OriginVerifier(Protocol):
    def verify(self, challenge: object, sidecar: object) -> OriginProof | None:
        """Return only a POR bound to the exact canonical target challenge."""
        raise NotImplementedError


class _Roster(Protocol):
    def label_for(self, fingerprint: bytes) -> str | None:
        """Resolve an enrolled selected key to a reviewed display label."""
        raise NotImplementedError


class _MachineRoster(Protocol):
    def label_for(self, broker_key: bytes) -> str | None:
        """Resolve a broker identity to a reviewed display label."""
        raise NotImplementedError


class _AccountRoster(Protocol):
    def account_for(self, caller_uid: int) -> str | None:
        """Resolve an attested caller UID to its reviewed account name."""
        raise NotImplementedError


class _Popup(Protocol):
    def request_pin(self, context: CardContextV2) -> bytearray | None:
        """Present complete verified context and return one mutable PIN buffer."""
        raise NotImplementedError

    def close(self) -> None:
        """Remove the approval card after signing or refusal."""
        raise NotImplementedError


class _Signer(Protocol):
    def signer_child_token(self) -> object:
        """Return the native-issued token for the one admitted signing child."""
        raise NotImplementedError

    def sign_pap2(self, approval_record: bytes, handoff: PrivilegePinHandoff) -> bytes:
        """Claim one PIN and sign exactly one canonical PAP2 record."""
        raise NotImplementedError


class _Turns(Protocol):
    locked: bool | None

    def acquire(self, kind: str) -> None:
        """Acquire one named authentication turn."""
        raise NotImplementedError

    def release(self, kind: str) -> None:
        """Release one named authentication turn."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class CardContextV2:
    """Every verified field that remains visible until the PAP2 signature returns."""

    requester: str
    requesting_account: str
    attested_original_caller_uid: int
    target: str
    execution_account: str
    seat: str
    selected_key: str
    key_fingerprint: str
    request_id: str
    command: tuple[str, ...]
    argv_bytes: tuple[bytes, ...]
    approval_deadline_monotonic: float


@dataclass(frozen=True, slots=True)
class ApprovalV2:
    """The exact PAP2 record and its one hardware signature."""

    approval_record: bytes
    signature: bytes


def _text(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnverifiedV2Approval("verified challenge has non-UTF-8 card text") from exc


def _wipe(pin: bytearray) -> None:
    pin[:] = b"\0" * len(pin)


def _machine_label(roster: _MachineRoster, broker_key: bytes) -> str:
    value = roster.label_for(broker_key)
    if (
        value is None
        or not value
        or len(value) > 80
        or value.strip() != value
        or any(ord(character) < 32 or ord(character) > 126 for character in value)
        or "unknown" in value.casefold()
    ):
        raise UnverifiedV2Approval("verified broker identity has no safe machine label")
    return value


def _key_label(roster: _Roster, fingerprint: bytes) -> str:
    value = roster.label_for(fingerprint)
    if (
        value is None
        or not value
        or len(value) > 80
        or value.strip() != value
        or any(ord(character) < 32 or ord(character) > 126 for character in value)
        or "unknown" in value.casefold()
    ):
        raise UnknownV2EnrolledKey("selected privilege key has no safe seat label")
    return value


@final
class SeatControllerV2:
    """Verify target and origin records before displaying one V2 approval card."""

    def __init__(
        self,
        *,
        clock: Callable[[], float],
        popup: _Popup,
        signer: _Signer,
        turns: _Turns,
        roster: _Roster,
        machine_roster: _MachineRoster,
        account_roster: _AccountRoster,
        challenge_verifier: _ChallengeVerifier,
        origin_verifier: _OriginVerifier,
        target_broker_pin: object,
        signer_peer_verifier: SignerPeerVerifier,
    ) -> None:
        self._clock = clock
        self._popup = popup
        self._signer = signer
        self._turns = turns
        self._roster = roster
        self._machine_roster = machine_roster
        self._account_roster = account_roster
        self._challenge_verifier = challenge_verifier
        self._origin_verifier = origin_verifier
        self._target_broker_pin = target_broker_pin
        self._signer_peer_verifier = signer_peer_verifier

    def _verify(self, envelope: object, origin_sidecar: object) -> tuple[ChallengeV2, OriginProof]:
        challenge = self._challenge_verifier.verify(
            envelope,
            broker_pin=self._target_broker_pin,
        )
        if challenge is None:
            raise UnverifiedV2Approval("target broker challenge was not verified")
        origin = self._origin_verifier.verify(challenge, origin_sidecar)
        if (
            origin is None
            or origin.caller_uid != challenge.attested_original_caller_uid
            or origin.caller_pid != challenge.attested_original_caller_pid
            or origin.caller_start_identity != challenge.attested_original_caller_start_identity
        ):
            raise UnverifiedV2Approval("requester origin proof was not verified")
        return challenge, origin

    def _context(
        self,
        challenge: ChallengeV2,
        origin: OriginProof,
        deadline: float,
    ) -> CardContextV2:
        account = self._account_roster.account_for(origin.caller_uid)
        if account != "ntw":
            raise UnverifiedV2Approval("verified origin has no requesting account mapping")
        if is_challenge_v4(challenge):
            raise UnknownV2EnrolledKey("the version-two seat does not approve a key-choice challenge")
        label = _key_label(self._roster, challenge.selected_key)
        requester = _machine_label(self._machine_roster, challenge.requester)
        target = _machine_label(self._machine_roster, challenge.target)
        seat = _machine_label(self._machine_roster, challenge.seat)
        try:
            validate_pkexec_strings(
                challenge.invocation.argv,
                display_limit=MAX_RENDERED_COMMAND_BYTES,
            )
            command = numbered_argv(challenge.invocation.argv)
        except ProtocolError as exc:
            raise UnverifiedV2Approval("verified challenge has an unsafe command display") from exc
        return CardContextV2(
            requester=requester,
            requesting_account=account,
            attested_original_caller_uid=origin.caller_uid,
            target=target,
            execution_account="root",
            seat=seat,
            selected_key=label,
            key_fingerprint=_text(challenge.selected_key),
            request_id=challenge.request_id.hex(),
            command=command,
            argv_bytes=challenge.invocation.argv,
            approval_deadline_monotonic=deadline,
        )

    def run(self, envelope: object, origin_sidecar: object) -> ApprovalV2:
        """Verify complete V2 context, then obtain one hardware PAP2 signature."""
        challenge, origin = self._verify(envelope, origin_sidecar)
        remaining = challenge.approval_deadline_ns / 1_000_000_000
        if not 0.0 < remaining <= MAX_APPROVAL_SECONDS:
            raise UnverifiedV2Approval("target broker supplied an invalid approval lifetime")
        deadline = self._clock() + remaining
        context = self._context(challenge, origin, deadline)
        if self._turns.locked is not False:
            raise SeatV2Locked("seat is locked or lock status is unavailable")
        approval_record = encode_approval_record_v2(approval_record_v2_for_challenge(challenge))
        self._turns.acquire("signer")
        handoff: PrivilegePinHandoff | None = None
        pin: bytearray | None = None
        primary_error: BaseException | None = None
        try:
            pin = self._popup.request_pin(context)
            if pin is None:
                raise SeatV2Cancelled("version-two privilege approval was cancelled")
            if self._clock() >= deadline:
                raise SeatV2Expired("privilege approval expired before signer setup")
            handoff = PrivilegePinHandoff(
                expected_peer=self._signer.signer_child_token(),
                peer_verifier=self._signer_peer_verifier,
            )
            handoff.offer(pin)
            pin = None
            if self._clock() >= deadline:
                raise SeatV2Expired("privilege approval expired before signing")
            signature = self._signer.sign_pap2(approval_record, handoff)
            if not signature:
                raise SeatV2SignatureRejected("signer returned an empty PAP2 signature")
            handoff.complete_delivery()
            if self._clock() >= deadline:
                raise SeatV2Expired("privilege approval expired after signing")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            if pin is not None:
                _wipe(pin)
            if handoff is not None and not handoff.delivered:
                handoff.cancel()
            cleanup_error: Exception | None = None
            try:
                try:
                    self._popup.close()
                except Exception as exc:
                    cleanup_error = exc
            finally:
                closing_error = sys.exception()
                try:
                    self._turns.release("signer")
                except Exception as exc:
                    if closing_error is None and cleanup_error is None:
                        cleanup_error = exc
            if cleanup_error is not None and primary_error is None:
                raise SeatV2CleanupFailed(
                    "approval card could not close or release its turn"
                ) from cleanup_error
        self._turns.acquire("target")
        try:
            return ApprovalV2(approval_record=approval_record, signature=signature)
        finally:
            self._turns.release("target")
