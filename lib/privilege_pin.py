"""One-use, peer-bound PIN storage for a single privilege approval."""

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
    """Hold one PIN until exactly the enrolled local signer claims it."""

    def __init__(self, *, expected_peer: object, storage: _PinStorage | None = None) -> None:
        self._expected_peer = expected_peer
        self._storage = _PrivatePinStorage() if storage is None else storage
        self._retained: bytearray | None = None
        self._claimed = False
        self._cancelled = False

    def offer(self, pin: bytearray) -> None:
        """Copy a bounded PIN, then wipe the popup-owned input on every path."""
        try:
            if self._cancelled:
                raise PinCancelled("privilege PIN handoff was cancelled")
            if self._retained is not None or self._claimed:
                raise PinAlreadyClaimed("privilege PIN was already offered")
            if not 0 < len(pin) <= MAX_PIN_BYTES or 0 in pin:
                raise ValueError("invalid privilege PIN")
            self._retained = self._storage.copy(pin)
        finally:
            self._storage.wipe(pin)

    def claim(self, peer: object) -> bytearray:
        """Transfer the retained PIN to the one enrolled peer exactly once."""
        if peer != self._expected_peer:
            raise PinPeerRejected("privilege PIN peer is not enrolled")
        if self._cancelled:
            raise PinCancelled("privilege PIN handoff was cancelled")
        if self._claimed:
            raise PinAlreadyClaimed("privilege PIN was already claimed")
        if self._retained is None:
            raise ValueError("privilege PIN was not offered")
        self._claimed = True
        return self._retained

    def cancel(self) -> None:
        """Wipe the retained PIN and permanently close the handoff."""
        if self._retained is not None:
            self._storage.wipe(self._retained)
        self._cancelled = True
