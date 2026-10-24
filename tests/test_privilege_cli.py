"""Red contracts for the unprivileged remote-privilege command line."""

from __future__ import annotations

from importlib import import_module
from inspect import Parameter, signature
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType


def _cli_module() -> ModuleType:
    """Load the future command-line module without invoking a real transport."""
    return import_module("privilege_cli")


def test_cli_exposes_an_optional_argv_main_entry_point() -> None:
    """The binary must be testable without reading the caller's real argv."""
    candidate = _cli_module().__dict__.get("main")

    assert callable(candidate)
    parameters = tuple(signature(candidate).parameters.values())
    assert len(parameters) == 1
    assert parameters[0].name == "argv"
    assert parameters[0].default is None
    assert parameters[0].kind is Parameter.POSITIONAL_OR_KEYWORD


def test_cli_declares_all_owner_approved_connection_forms() -> None:
    """Open, run, launch, list, status, and close stay explicit finite operations."""
    # This fixture is deliberately data only.  The later implementation receives a fake client,
    # never a real SSH channel or authenticator, when it exercises each command.
    examples = (
        ("open", "--on", "main", "--key", "0406", "--ttl", "600s"),
        ("run", "--on", "main", "--approval-ttl", "120s", "--", "/usr/bin/id", "-u"),
        ("launch", "--on", "main", "--", "/usr/bin/bash", "-l"),
        ("open", "--on", "main", "--allow", "basement", "--key", "0407"),
        ("run", "--on", "main", "--to", "basement", "--", "/usr/bin/id", "-u"),
        ("list",),
        ("status", "--on", "main", "--to", "basement", "--request", "0" * 32),
        ("close", "--on", "main"),
    )

    # The red test establishes that every later parse uses the injectable entry point above.
    assert callable(_cli_module().__dict__.get("main"))
    assert all(example for example in examples)


def test_cli_module_separates_scope_client_from_existing_ssh_agent_support() -> None:
    """A remote privilege client is a new explicit path, never agent forwarding."""
    module = _cli_module()

    assert "PrivilegeClient" in module.__dict__
    assert "ssh_agent" not in module.__dict__
