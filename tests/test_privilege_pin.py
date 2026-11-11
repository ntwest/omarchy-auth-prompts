"""Red behavioral contracts for the one-use privilege PIN handoff."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType


@dataclass(frozen=True)
class _SoftwareKernelPeer:
    """A test-only opaque peer token standing in for locally authenticated kernel identity."""

    pidfd_token: str
    start_identity: int
    role: str


@dataclass
class _NativeSignerPeerVerifier:
    """A test seam for the required native signer-child identity adapter."""

    calls: list[tuple[object, object]]

    def verify_signer_child(self, peer: object, expected_peer: object) -> bool:
        self.calls.append((peer, expected_peer))
        return peer == expected_peer


@dataclass
class _ObservingPinStorage:
    """Controlled test seam for retained bytes; it is not a production PIN inspector."""

    retained: bytearray | None = None

    def copy(self, pin: bytearray) -> bytearray:
        self.retained = bytearray(pin)
        return self.retained

    def wipe(self, pin: bytearray) -> None:
        pin[:] = b"\0" * len(pin)


def _pin_module() -> ModuleType:
    """Load the future handoff without opening an authenticator or inspecting host processes."""
    return import_module("privilege_pin")


def test_offer_wipes_the_mutable_caller_pin_before_returning() -> None:
    """A copied PIN survives only in the handoff, never in the popup's mutable buffer."""
    module = _pin_module()
    peer = _SoftwareKernelPeer("pidfd-7", 42, "signer")
    verifier = _NativeSignerPeerVerifier(calls=[])
    handoff = module.PrivilegePinHandoff(expected_peer=peer, peer_verifier=verifier)
    pin = bytearray(b"2468")

    handoff.offer(pin)

    assert pin == bytearray(b"\0\0\0\0")
    assert handoff.claim(peer) == bytearray(b"2468")
    assert verifier.calls == [(peer, peer)]


def test_only_the_verified_signing_child_can_claim_once() -> None:
    """A sibling, stale PID incarnation, and repeat claim each fail without yielding a PIN."""
    module = _pin_module()
    signer = _SoftwareKernelPeer("pidfd-7", 42, "signer")
    verifier = _NativeSignerPeerVerifier(calls=[])
    handoff = module.PrivilegePinHandoff(expected_peer=signer, peer_verifier=verifier)
    handoff.offer(bytearray(b"2468"))

    for attacker in (
        _SoftwareKernelPeer("pidfd-8", 42, "signer"),
        _SoftwareKernelPeer("pidfd-7", 43, "signer"),
        _SoftwareKernelPeer("pidfd-7", 42, "sibling"),
    ):
        with pytest.raises(module.PinPeerRejected):
            handoff.claim(attacker)
    assert handoff.claim(signer) == bytearray(b"2468")
    with pytest.raises(module.PinAlreadyClaimed):
        handoff.claim(signer)
    assert verifier.calls == [
        (attacker, signer) for attacker in (
            _SoftwareKernelPeer("pidfd-8", 42, "signer"),
            _SoftwareKernelPeer("pidfd-7", 43, "signer"),
            _SoftwareKernelPeer("pidfd-7", 42, "sibling"),
        )
    ] + [(signer, signer), (signer, signer)]


def test_cancel_wipes_the_pending_pin_and_rejects_every_later_claim() -> None:
    """Cancellation is cleanup, not an implicit deferred signing success path."""
    module = _pin_module()
    peer = _SoftwareKernelPeer("pidfd-7", 42, "signer")
    storage = _ObservingPinStorage()
    handoff = module.PrivilegePinHandoff(
        expected_peer=peer,
        peer_verifier=_NativeSignerPeerVerifier(calls=[]),
        storage=storage,
    )
    pin = bytearray(b"2468")
    handoff.offer(pin)

    handoff.cancel()

    assert pin == bytearray(b"\0\0\0\0")
    assert storage.retained is not None
    assert storage.retained == bytearray(b"\0\0\0\0")
    with pytest.raises(module.PinCancelled):
        handoff.claim(peer)


def test_handoff_requires_an_explicit_native_peer_verifier() -> None:
    """Peer equality in the Python caller cannot stand in for native child authentication."""
    module = _pin_module()
    peer = _SoftwareKernelPeer("pidfd-7", 42, "signer")

    with pytest.raises(TypeError):
        module.PrivilegePinHandoff(expected_peer=peer)


def test_delivery_wipes_the_claimed_buffer_and_closes_the_handoff() -> None:
    """A successful signing delivery cannot leave a reusable mutable PIN behind."""
    module = _pin_module()
    peer = _SoftwareKernelPeer("pidfd-7", 42, "signer")
    storage = _ObservingPinStorage()
    handoff = module.PrivilegePinHandoff(
        expected_peer=peer,
        peer_verifier=_NativeSignerPeerVerifier(calls=[]),
        storage=storage,
    )
    handoff.offer(bytearray(b"2468"))
    claimed = handoff.claim(peer)

    handoff.complete_delivery()

    assert claimed == bytearray(b"\0\0\0\0")
    assert storage.retained == bytearray(b"\0\0\0\0")
    with pytest.raises(module.PinAlreadyClaimed):
        handoff.claim(peer)
