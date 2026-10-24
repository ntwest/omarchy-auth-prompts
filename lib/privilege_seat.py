"""A software-injected controller for one verified remote privilege approval."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_pin import PrivilegePinHandoff, SignerPeerVerifier
from privilege_protocol import (
    MAX_RENDERED_COMMAND_BYTES,
    BrokerPurpose,
    Challenge,
    ProtocolError,
    numbered_argv,
    validate_pkexec_strings,
)

if TYPE_CHECKING:
    from collections.abc import Callable


MAX_APPROVAL_SECONDS = 600.0


class UnverifiedChallenge(ValueError):
    """The seat could not establish the target broker's exact challenge."""


class UnknownEnrolledKey(ValueError):
    """The selected key has no trusted local display mapping."""


class SeatLocked(ValueError):
    """The seat is locked or lock state cannot be determined."""


class SeatExpired(ValueError):
    """The target's signed approval lifetime elapsed at the seat."""


class SeatCancelled(ValueError):
    """The popup was cancelled before a signature was made."""


class SeatSignatureRejected(ValueError):
    """The signer did not complete exactly one nonempty handoff-backed signature."""


class SeatCleanupFailed(RuntimeError):
    """The approval UI or hardware turn could not be released safely."""


class _Verifier(Protocol):
    def verify(
        self, envelope: object, *, broker_pin: object, purpose: BrokerPurpose
    ) -> Challenge | None:
        """Return only the canonical challenge verified by the native boundary."""
        raise NotImplementedError


class _Roster(Protocol):
    def label_for(self, fingerprint: bytes) -> str | None:
        """Resolve an enrolled key fingerprint to a reviewed local label."""
        raise NotImplementedError


class _MachineRoster(Protocol):
    def label_for(self, broker_key: bytes) -> str | None:
        """Resolve one pinned broker key to a trusted human machine label."""
        raise NotImplementedError


class _AccountRoster(Protocol):
    def account_for(self, caller_uid: int) -> str | None:
        """Resolve the signed caller UID to its reviewed version-one account name."""
        raise NotImplementedError


class _Popup(Protocol):
    def request_pin(self, context: CardContext) -> bytearray | None:
        """Present complete verified context and return one mutable PIN buffer."""
        raise NotImplementedError

    def close(self) -> None:
        """Remove the approval card after signing or any refusal."""
        raise NotImplementedError


class _Signer(Protocol):
    def signer_child_token(self) -> object:
        """Return the native-issued token for the held signer child only."""
        raise NotImplementedError

    def sign(self, challenge: Challenge, handoff: PrivilegePinHandoff) -> bytes:
        """Claim the PIN through the handoff and make exactly one approval signature."""
        raise NotImplementedError


class _Turns(Protocol):
    locked: bool | None

    def acquire(self, kind: str) -> None:
        """Acquire one named authentication turn."""

    def release(self, kind: str) -> None:
        """Release one named authentication turn."""


@dataclass(frozen=True, slots=True)
class CardContext:
    """Every immutable, native-verified field the approval card must retain."""

    requester: str
    requesting_account: str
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
class Approval:
    """The one signature produced after a complete verified presentation."""

    signature: bytes


def _text(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnverifiedChallenge("verified challenge has non-UTF-8 card text") from exc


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
        raise UnverifiedChallenge("verified broker identity has no safe machine label")
    return value


@final
class SeatController:
    """Verify first, then make one PIN-and-touch signing attempt through injected services."""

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
        verifier: _Verifier,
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
        self._verifier = verifier
        self._target_broker_pin = target_broker_pin
        self._signer_peer_verifier = signer_peer_verifier

    def _verify(self, envelope: object) -> Challenge:
        challenge = self._verifier.verify(
            envelope,
            broker_pin=self._target_broker_pin,
            purpose=BrokerPurpose.CHALLENGE,
        )
        if (
            challenge is None
            or challenge.protocol_version != 1
            or challenge.purpose is not BrokerPurpose.CHALLENGE
        ):
            raise UnverifiedChallenge("target broker challenge was not verified")
        if challenge.execution_uid != 0:
            raise UnverifiedChallenge("verified challenge does not execute as root")
        return challenge

    def _context(self, challenge: Challenge, deadline: float) -> CardContext:
        account = self._account_roster.account_for(challenge.caller_uid)
        if account != "ntw":
            raise UnverifiedChallenge("verified challenge has no requesting account mapping")
        label = self._roster.label_for(challenge.selected_key)
        if label is None:
            raise UnknownEnrolledKey("selected privilege key is not enrolled at this seat")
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
            raise UnverifiedChallenge("verified challenge has an unsafe command display") from exc
        return CardContext(
            requester=requester,
            requesting_account=account,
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

    def run(self, challenge: object) -> Approval:
        """Verify the broker envelope, present its canonical context, then sign once."""
        canonical = self._verify(challenge)
        remaining = canonical.approval_deadline_ns / 1_000_000_000
        if not 0.0 < remaining <= MAX_APPROVAL_SECONDS:
            raise UnverifiedChallenge("target broker supplied an invalid approval lifetime")
        deadline = self._clock() + remaining
        context = self._context(canonical, deadline)
        if self._turns.locked is not False:
            raise SeatLocked("seat is locked or lock status is unavailable")
        self._turns.acquire("signer")
        handoff: PrivilegePinHandoff | None = None
        pin: bytearray | None = None
        primary_error: BaseException | None = None
        try:
            pin = self._popup.request_pin(context)
            if pin is None:
                raise SeatCancelled("privilege approval was cancelled")
            if self._clock() >= deadline:
                raise SeatExpired("privilege approval expired before signer setup")
            handoff = PrivilegePinHandoff(
                expected_peer=self._signer.signer_child_token(),
                peer_verifier=self._signer_peer_verifier,
            )
            handoff.offer(pin)
            pin = None
            if self._clock() >= deadline:
                raise SeatExpired("privilege approval expired before signing")
            signature = self._signer.sign(canonical, handoff)
            if not signature:
                raise SeatSignatureRejected("signer returned an empty privilege approval signature")
            handoff.complete_delivery()
            if self._clock() >= deadline:
                raise SeatExpired("privilege approval expired after signing")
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
                raise SeatCleanupFailed("approval card could not close or release its turn") from cleanup_error
        self._turns.acquire("target")
        try:
            return Approval(signature=signature)
        finally:
            self._turns.release("target")
