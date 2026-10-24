"""Red contracts for the one-use privilege PIN handoff."""

from __future__ import annotations

from importlib import import_module
from inspect import Parameter, signature
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType


def _pin_module() -> ModuleType:
    """Load the future privilege handoff without opening an authenticator."""
    return import_module("privilege_pin")


def _method_parameters(name: str) -> tuple[Parameter, ...]:
    candidate = _pin_module().__dict__.get("PrivilegePinHandoff")
    assert isinstance(candidate, type)
    method = candidate.__dict__.get(name)
    assert callable(method)
    return tuple(signature(method).parameters.values())


def test_handoff_offer_binds_a_mutable_pin_to_one_verified_child() -> None:
    """The implementation must wipe caller-owned PIN bytes after offering them."""
    parameters = _method_parameters("offer")

    assert tuple(parameter.name for parameter in parameters) == ("self", "pin")


def test_handoff_claim_requires_the_verified_kernel_peer() -> None:
    """A stale helper, sibling, or substituted PID cannot claim the PIN."""
    parameters = _method_parameters("claim")

    assert tuple(parameter.name for parameter in parameters) == ("self", "peer")
    assert parameters[1].kind is Parameter.POSITIONAL_OR_KEYWORD


def test_handoff_cancellation_has_no_implicit_success_path() -> None:
    """Cancellation must wipe the PIN and make every later claim fail closed."""
    parameters = _method_parameters("cancel")

    assert tuple(parameter.name for parameter in parameters) == ("self",)
