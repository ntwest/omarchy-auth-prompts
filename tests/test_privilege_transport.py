"""Red contracts for the pinned, private broker transport."""

from __future__ import annotations

from importlib import import_module
from inspect import Parameter, signature
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType


def _transport_module() -> ModuleType:
    """Load transport code only when a test is run; it never opens SSH itself."""
    return import_module("privilege_transport")


def test_broker_client_accepts_only_a_typed_message() -> None:
    """Caller-provided labels, route names, and process IDs are never authentication proof."""
    candidate = _transport_module().__dict__.get("BrokerClient")

    assert isinstance(candidate, type)
    request = candidate.__dict__.get("request")
    assert callable(request)
    parameters = tuple(signature(request).parameters.values())
    assert tuple(parameter.name for parameter in parameters) == ("self", "message")
    assert parameters[1].kind is Parameter.POSITIONAL_OR_KEYWORD


def test_transport_contract_requires_pinned_broker_identity_not_general_forwarding() -> None:
    """A fake transport later supplies only pinned broker records and framed messages."""
    module = _transport_module()

    assert "BrokerClient" in module.__dict__
    assert "ForwardAgent" not in module.__dict__
    assert "SSH_AUTH_SOCK" not in module.__dict__


def test_transport_contract_keeps_cold_ssh_authentication_separate() -> None:
    """Opening a new SSH connection cannot spend the one privilege approval PIN."""
    module = _transport_module()

    assert "ColdAuthenticationRequired" in module.__dict__
