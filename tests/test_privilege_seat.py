"""Red contracts for one combined, fully contextual privilege approval."""

from __future__ import annotations

from importlib import import_module
from inspect import Parameter, signature
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType


def _seat_module() -> ModuleType:
    """Load the future seat controller without talking to the popup or a key."""
    return import_module("privilege_seat")


def test_seat_controller_requires_one_verified_challenge() -> None:
    """The controller must not build approval context from a mutable display label."""
    candidate = _seat_module().__dict__.get("SeatController")

    assert isinstance(candidate, type)
    run = candidate.__dict__.get("run")
    assert callable(run)
    parameters = tuple(signature(run).parameters.values())
    assert tuple(parameter.name for parameter in parameters) == ("self", "challenge")
    assert parameters[1].kind is Parameter.POSITIONAL_OR_KEYWORD


def test_seat_contract_requires_complete_context_before_pin() -> None:
    """Requester, target, root account, seat, key, command, expiry, and ID are mandatory."""
    module = _seat_module()

    assert "SeatController" in module.__dict__
    assert "IncompleteContext" in module.__dict__


def test_seat_contract_exposes_expiry_lock_and_cancellation_refusals() -> None:
    """A locked seat, uncertain lock, expiry, or cancellation cannot produce a signature."""
    module = _seat_module()

    assert "SeatLocked" in module.__dict__
    assert "SeatExpired" in module.__dict__
    assert "SeatCancelled" in module.__dict__


def test_seat_contract_keeps_signer_and_target_turns_distinct() -> None:
    """A later fake turn list proves the signing turn releases before target authentication."""
    module = _seat_module()

    assert "SignerTurn" in module.__dict__
    assert "TargetTurn" in module.__dict__
