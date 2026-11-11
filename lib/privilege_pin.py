"""One-use, native-peer-bound PIN storage for a single privilege approval."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, final

MAX_PIN_BYTES = 1_024


class PinPeerRejected(ValueError):
    """The caller is not the signer peer admitted for this PIN."""


class PinAlreadyClaimed(ValueError):
    """The PIN was already given to its admitted signer."""


class PinCancelled(ValueError):
    """The approval was cancelled before its signer could use the PIN."""


class PinNotClaimed(ValueError):
    """A signer reported success without taking the offered PIN."""


class SignerPeerVerifier(Protocol):
    """Native adapter that authenticates a live signer child against its admitted token."""

    def verify_signer_child(self, peer: object, expected_peer: object) -> bool:
        """Return whether native kernel state proves this is the admitted signer child."""
        raise NotImplementedError


class _PinStorage(Protocol):
    def copy(self, pin: bytearray) -> bytearray:
        """Retain an independent PIN buffer."""
        raise NotImplementedError

    def wipe(self, pin: bytearray) -> None:
        """Overwrite the complete PIN buffer."""
        raise NotImplementedError


@dataclass
class _PrivatePinStorage:
    def copy(self, pin: bytearray) -> bytearray:
        return bytearray(pin)

    def wipe(self, pin: bytearray) -> None:
        pin[:] = b"\0" * len(pin)


@final
class PrivilegePinHandoff:
    """Hold one PIN until a required native adapter admits its one signer child."""

    def __init__(
        self,
        *,
        expected_peer: object,
        peer_verifier: SignerPeerVerifier,
        storage: _PinStorage | None = None,
    ) -> None:
        self._expected_peer = expected_peer
        self._peer_verifier = peer_verifier
        self._storage = _PrivatePinStorage() if storage is None else storage
        self._retained: bytearray | None = None
        self._claimed = False
        self._delivered = False
        self._cancelled = False

    @property
    def claimed(self) -> bool:
        """Whether the native-admitted signer has claimed the one PIN buffer."""
        return self._claimed

    @property
    def delivered(self) -> bool:
        """Whether delivery completed and its retained buffer was wiped."""
        return self._delivered

    def offer(self, pin: bytearray) -> None:
        """Copy a bounded PIN, then wipe the popup-owned input on every path."""
        try:
            if self._cancelled:
                raise PinCancelled("privilege PIN handoff was cancelled")
            if self._retained is not None or self._claimed:
                raise PinAlreadyClaimed("privilege PIN was already offered")
            if not 0 < len(pin) <= MAX_PIN_BYTES or 0 in pin:
                raise ValueError("invalid privilege PIN")
            retained = self._storage.copy(pin)
            if retained is pin:
                self._storage.wipe(retained)
                raise ValueError("PIN storage must retain an independent buffer")
            self._retained = retained
        finally:
            self._storage.wipe(pin)

    def claim(self, peer: object) -> bytearray:
        """Transfer the retained PIN to the one signer child the native adapter admits."""
        if not self._peer_verifier.verify_signer_child(peer, self._expected_peer):
            raise PinPeerRejected("privilege PIN peer is not the admitted signer child")
        if self._cancelled:
            raise PinCancelled("privilege PIN handoff was cancelled")
        if self._claimed or self._delivered:
            raise PinAlreadyClaimed("privilege PIN was already claimed")
        if self._retained is None:
            raise ValueError("privilege PIN was not offered")
        self._claimed = True
        return self._retained

    def complete_delivery(self) -> None:
        """Wipe a claimed PIN after the signer returns from its one signing operation."""
        if self._cancelled:
            raise PinCancelled("privilege PIN handoff was cancelled")
        if not self._claimed or self._retained is None:
            raise PinNotClaimed("privilege PIN was not claimed by the signer")
        self._storage.wipe(self._retained)
        self._retained = None
        self._delivered = True

    def cancel(self) -> None:
        """Wipe the retained PIN and permanently close the handoff."""
        if self._retained is not None:
            self._storage.wipe(self._retained)
            self._retained = None
        self._cancelled = True
