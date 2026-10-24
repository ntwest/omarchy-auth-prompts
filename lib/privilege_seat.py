"""A software-injected controller for one verified remote privilege approval."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_protocol import BrokerPurpose, Challenge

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


class _Popup(Protocol):
    def request_pin(self, context: CardContext) -> bytearray | None:
        """Present complete verified context and return one mutable PIN buffer."""
        raise NotImplementedError


class _Signer(Protocol):
    def sign(self, challenge: Challenge, pin: bytearray) -> bytes:
        """Make exactly one approval signature with the selected key."""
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
    target: str
    execution_account: str
    seat: str
    selected_key: str
    key_fingerprint: str
    request_id: str
    command: tuple[str, ...]
    approval_deadline_monotonic: float


@dataclass(frozen=True, slots=True)
class Approval:
    """The one signature produced after a complete verified presentation."""

    signature: bytes


def _wipe(pin: bytearray) -> None:
    pin[:] = b"\0" * len(pin)


def _text(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnverifiedChallenge("verified challenge has non-UTF-8 card text") from exc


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
        verifier: _Verifier,
        target_broker_pin: object,
    ) -> None:
        self._clock = clock
        self._popup = popup
        self._signer = signer
        self._turns = turns
        self._roster = roster
        self._verifier = verifier
        self._target_broker_pin = target_broker_pin

    def _verify(self, envelope: object) -> Challenge:
        challenge = self._verifier.verify(
            envelope,
            broker_pin=self._target_broker_pin,
            purpose=BrokerPurpose.CHALLENGE,
        )
        if challenge is None or challenge.protocol_version != 1:
            raise UnverifiedChallenge("target broker challenge was not verified")
        return challenge

    def _context(self, challenge: Challenge, deadline: float) -> CardContext:
        label = self._roster.label_for(challenge.selected_key)
        if label is None:
            raise UnknownEnrolledKey("selected privilege key is not enrolled at this seat")
        return CardContext(
            requester=_text(challenge.requester),
            target=_text(challenge.target),
            execution_account="root",
            seat=_text(challenge.seat),
            selected_key=label,
            key_fingerprint=_text(challenge.selected_key),
            request_id=challenge.request_id.hex(),
            command=tuple(_text(argument) for argument in challenge.invocation.argv),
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
        pin: bytearray | None = None
        try:
            pin = self._popup.request_pin(context)
            if pin is None:
                raise SeatCancelled("privilege approval was cancelled")
            if self._clock() >= deadline:
                raise SeatExpired("privilege approval expired before signing")
            return Approval(signature=self._signer.sign(canonical, pin))
        finally:
            if pin is not None:
                _wipe(pin)
            self._turns.release("signer")
            if pin is not None and self._clock() < deadline:
                self._turns.acquire("target")
                self._turns.release("target")
