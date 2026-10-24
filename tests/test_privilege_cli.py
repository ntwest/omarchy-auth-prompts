"""Red behavioral contracts for the unprivileged remote-privilege command line."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType


_NON_ASCII_TTL = "\N{ARABIC-INDIC DIGIT ONE}\N{ARABIC-INDIC DIGIT TWO}\N{ARABIC-INDIC DIGIT ZERO}s"


@dataclass
class _FakeClient:
    """Deterministic broker client: it records requests and never opens SSH."""

    replies: list[object] = field(default_factory=list)
    requests: list[object] = field(default_factory=list)

    def request(self, message: object) -> object:
        self.requests.append(message)
        if not self.replies:
            raise AssertionError("CLI sent an unexpected extra broker request")
        return self.replies.pop(0)


class _KeyReplacementRequired(Exception):
    """A test-only broker refusal for an unacknowledged physical-key change."""


@runtime_checkable
class _ParsedRequest(Protocol):
    """The stable typed fields emitted for every command form."""

    operation: str
    on: str | None
    target: str | None
    allowed_targets: tuple[str, ...]
    selected_key: str | None
    route_ttl_seconds: int | None
    approval_ttl_seconds: int | None
    argv: tuple[str, ...]
    request_id: str | None
    attach_existing: bool
    replace_route: bool


@dataclass
class _ExistingRouteClient:
    """A stateful software broker fixture for one opened route and its selected key."""

    selected_key: str
    reply: object
    requests: list[object] = field(default_factory=list)

    def request(self, message: object) -> object:
        assert isinstance(message, _ParsedRequest)
        self.requests.append(message)
        if message.operation != "open" or message.selected_key is None:
            raise AssertionError("key replacement test must submit an open request with a key")
        if message.selected_key != self.selected_key and not message.replace_route:
            raise _KeyReplacementRequired("explicit --replace is required for a selected-key change")
        self.selected_key = message.selected_key
        return self.reply


def _cli_module() -> ModuleType:
    """Load only the future CLI module; no process or transport is constructed here."""
    return import_module("privilege_cli")


def _parse(argv: Sequence[str]) -> _ParsedRequest:
    """Use the explicit injectable parser seam rather than the owner's real argv."""
    request = _cli_module().parse_request(argv)
    assert isinstance(request, _ParsedRequest)
    return request


def test_open_parses_selected_key_route_ttl_and_onward_allowance() -> None:
    """Opening a finite route binds the selected key and optional onward target."""
    request = _parse(("open", "--on", "main", "--allow", "basement", "--key", "0407", "--ttl", "600s"))

    assert request.operation == "open"
    assert request.on == "main"
    assert request.allowed_targets == ("basement",)
    assert request.selected_key == "0407"
    assert request.route_ttl_seconds == 600


def test_open_requires_an_explicit_route_replacement_to_move_the_selected_key() -> None:
    """Changing the physical key never silently mutates an active route."""
    request = _parse(("open", "--on", "main", "--replace", "--key", "0406", "--ttl", "600s"))

    assert request.operation == "open"
    assert request.replace_route is True
    assert request.selected_key == "0406"


def test_existing_route_rejects_a_silent_selected_key_swap() -> None:
    """A broker-reported route must require --replace before a different key can take it over."""
    module = _cli_module()
    silent_swap = _parse(("open", "--on", "main", "--key", "0407", "--ttl", "600s"))
    reply = object()
    client = _ExistingRouteClient(selected_key="0406", reply=reply)

    with pytest.raises(_KeyReplacementRequired):
        module.dispatch(silent_swap, client)
    assert client.selected_key == "0406"

    replacement = _parse(("open", "--on", "main", "--replace", "--key", "0407", "--ttl", "600s"))

    assert module.dispatch(replacement, client) is reply
    assert client.selected_key == "0407"
    assert client.requests == [silent_swap, replacement]


def test_run_parses_an_explicit_approval_ttl_and_exact_argv() -> None:
    """The command is passed as ordered arguments, never joined into a shell string."""
    request = _parse(("run", "--on", "main", "--approval-ttl", "120s", "--", "/usr/bin/id", "-u"))

    assert request.operation == "run"
    assert request.on == "main"
    assert request.target == "main"
    assert request.approval_ttl_seconds == 120
    assert request.argv == ("/usr/bin/id", "-u")


def test_launch_parses_a_scoped_unprivileged_command_tree() -> None:
    """Launch is explicit and does not attach an already-running agent."""
    request = _parse(("launch", "--on", "main", "--", "/usr/bin/bash", "-l"))

    assert request.operation == "launch"
    assert request.on == "main"
    assert request.target == "main"
    assert request.argv == ("/usr/bin/bash", "-l")
    assert request.attach_existing is False


def test_launch_rejects_an_onward_target() -> None:
    """A launched requester tree stays on its named requester machine."""
    module = _cli_module()

    with pytest.raises(module.CLIError):
        module.parse_request(("launch", "--on", "main", "--to", "basement", "--", "/usr/bin/bash"))


def test_onward_run_requires_a_named_target_in_the_opened_route() -> None:
    """The requester and target stay separate for main-to-basement routing."""
    request = _parse(("run", "--on", "main", "--to", "basement", "--", "/usr/bin/id", "-u"))

    assert request.operation == "run"
    assert request.on == "main"
    assert request.target == "basement"
    assert request.argv == ("/usr/bin/id", "-u")


def test_omitted_onward_target_normalizes_to_the_requester() -> None:
    """Direct runs and status inspection identify their target as the requester machine."""
    run_request = _parse(("run", "--on", "main", "--", "/usr/bin/id", "-u"))
    status_request = _parse(("status", "--on", "main", "--request", "0" * 32))

    assert run_request.target == "main"
    assert status_request.target == "main"


@pytest.mark.parametrize(
    ("argv", "operation"),
    [
        (("list",), "list"),
        (("status", "--on", "main", "--to", "basement", "--request", "0" * 32), "status"),
        (("close", "--on", "main"), "close"),
    ],
)
def test_list_status_and_close_parse_as_distinct_typed_requests(
    argv: Sequence[str], operation: str
) -> None:
    """Inspection and closure cannot be mistaken for a new invocation submission."""
    request = _parse(argv)

    assert request.operation == operation
    if operation == "status":
        assert request.target == "basement"
        assert request.request_id == "0" * 32


def test_dispatch_calls_the_injected_client_once_and_returns_its_typed_reply() -> None:
    """CLI dispatch has no ambient SSH-agent or local-pkexec fallback path."""
    module = _cli_module()
    request = _parse(("list",))
    reply = object()
    client = _FakeClient(replies=[reply])

    assert module.dispatch(request, client) is reply
    assert client.requests == [request]


def test_status_dispatch_submits_only_the_status_request() -> None:
    """Status reads one existing request and must never prepare or run another command."""
    module = _cli_module()
    request = _parse(("status", "--on", "main", "--to", "basement", "--request", "0" * 32))
    reply = object()
    client = _FakeClient(replies=[reply])

    assert module.dispatch(request, client) is reply
    assert len(client.requests) == 1
    submitted = client.requests[0]
    assert isinstance(submitted, _ParsedRequest)
    assert submitted.operation == "status"
    assert submitted.request_id == "0" * 32
    assert submitted.operation not in {"run", "prepare"}


def test_out_of_scope_onward_target_is_refused_without_a_local_fallback() -> None:
    """A typed remote refusal remains a refusal; it must not run target-local pkexec."""
    module = _cli_module()
    request = _parse(("run", "--on", "main", "--to", "basement", "--", "/usr/bin/id", "-u"))
    client = _FakeClient(replies=[module.ScopeRefused("basement is not allowed by this route")])

    with pytest.raises(module.ScopeRefused):
        module.dispatch(request, client)
    assert client.requests == [request]


def test_cli_exposes_an_optional_argv_main_entry_point() -> None:
    """The installed binary remains testable without reading the caller's real argv."""
    candidate = _cli_module().main

    assert callable(candidate)
    assert candidate.__defaults__ == (None,)


@pytest.mark.parametrize(
    "argv",
    [
        ("open", "--on", "main", "--key", "0406", "--ttl", "0s"),
        ("open", "--on", "main", "--key", "0406", "--ttl", "86401s"),
        ("run", "--on", "main", "--approval-ttl", "601s", "--", "/usr/bin/id"),
        ("run", "--on", "main", "--approval-ttl", "nope", "--", "/usr/bin/id"),
        ("open", "--on", "main", "--key", "0406", "--ttl", "9" * 5_000 + "s"),
        ("open", "--on", "main", "--key", "0406", "--ttl", _NON_ASCII_TTL),
        ("run", "--on", "main", "--approval-ttl", "120s", "--"),
        ("launch", "--on", "main", "--"),
    ],
)
def test_finite_ttls_and_nonempty_commands_are_required(argv: Sequence[str]) -> None:
    """Malformed finite lifetimes and empty commands stop before any client dispatch."""
    module = _cli_module()

    with pytest.raises(module.CLIError):
        module.parse_request(argv)


@pytest.mark.parametrize(
    "argv",
    [
        ("open", "--on", "main", "--key", "0406", "--ttl", "9" * 5_000 + "s"),
        ("open", "--on", "main", "--key", "0406", "--ttl", _NON_ASCII_TTL),
    ],
)
def test_invalid_ttl_text_makes_main_fail_closed(argv: Sequence[str]) -> None:
    """Malformed TTL text must not escape main as an integer-conversion traceback."""
    module = _cli_module()

    assert module.main(argv) == 64


@pytest.mark.parametrize(
    "argv",
    [
        ("open", "--on", "unknown-machine", "--key", "0406", "--ttl", "600s"),
        ("open", "--on", "main", "--allow", "main", "--key", "0406", "--ttl", "600s"),
        ("run", "--on", "main", "--to", "unknown-machine", "--", "/usr/bin/id"),
        ("run", "--on", "main", "--to", "main", "--", "/usr/bin/id"),
    ],
)
def test_unknown_or_self_target_is_refused_by_the_cli(argv: Sequence[str]) -> None:
    """The CLI names only the enrolled three-machine topology before transport exists."""
    module = _cli_module()

    with pytest.raises(module.CLIError):
        module.parse_request(argv)


def test_main_fails_closed_without_a_configured_production_client() -> None:
    """Parsing a command never silently opens SSH or falls back to local pkexec."""
    module = _cli_module()

    assert module.main(("list",)) == 64
