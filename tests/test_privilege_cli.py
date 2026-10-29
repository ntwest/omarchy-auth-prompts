"""Behavioral contracts for the inactive ``privilege-seat`` command line."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from runpy import run_path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType


_NON_ASCII_TTL = (
    "\N{ARABIC-INDIC DIGIT ONE}\N{ARABIC-INDIC DIGIT TWO}\N{ARABIC-INDIC DIGIT ZERO}s"
)


@runtime_checkable
class _ParsedRequest(Protocol):
    operation: str
    approval_seat: str | None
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
class _FakeTransport:
    """A transport seam that records requests and cannot reach a live service."""

    reply: object = field(default_factory=object)
    requests: list[object] = field(default_factory=list)

    def request(self, message: object) -> object:
        self.requests.append(message)
        return self.reply


def _module() -> ModuleType:
    return import_module("privilege_cli")


def _parse(argv: Sequence[str]) -> _ParsedRequest:
    request = _module().parse_request(argv)
    assert isinstance(request, _ParsedRequest)
    return request


def test_open_binds_the_exact_requester_key_lifetime_and_onward_routes() -> None:
    request = _parse(
        (
            "open",
            "--on",
            "main",
            "--allow",
            "laptop",
            "--allow",
            "basement",
            "--key",
            "0407",
            "--ttl",
            "600s",
        )
    )

    assert request.operation == "open"
    assert request.on == "main"
    assert request.allowed_targets == ("laptop", "basement")
    assert request.selected_key == "0407"
    assert request.route_ttl_seconds == 600
    assert request.attach_existing is False


def test_open_defaults_to_a_finite_route_and_marks_key_replacement() -> None:
    default_request = _parse(("open", "--on", "laptop", "--key", "0406"))
    replacement = _parse(("open", "--on", "laptop", "--replace", "--key", "0407"))

    assert default_request.route_ttl_seconds == 600
    assert replacement.replace_route is True
    assert replacement.selected_key == "0407"


def test_run_binds_the_requester_destination_command_and_approval_ttl() -> None:
    request = _parse(
        (
            "run",
            "--on",
            "main",
            "--to",
            "basement",
            "--approval-ttl",
            "120s",
            "--",
            "/usr/bin/id",
            "-u",
        )
    )

    assert request.operation == "run"
    assert request.on == "main"
    assert request.target == "basement"
    assert request.approval_ttl_seconds == 120
    assert request.argv == ("/usr/bin/id", "-u")


def test_run_defaults_to_its_requester_and_a_finite_approval_deadline() -> None:
    request = _parse(("run", "--on", "laptop", "--", "/usr/bin/id", "-u"))

    assert request.target == "laptop"
    assert request.approval_ttl_seconds == 120


def test_launch_starts_a_new_requester_scope_without_attaching_existing_processes() -> (
    None
):
    request = _parse(("launch", "--on", "main", "--", "/usr/bin/bash", "-l"))

    assert request.operation == "launch"
    assert request.on == "main"
    assert request.target == "main"
    assert request.attach_existing is False
    assert request.argv == ("/usr/bin/bash", "-l")


def test_list_status_and_close_remain_separate_operations() -> None:
    listed = _parse(("list",))
    status = _parse(
        ("status", "--on", "main", "--to", "basement", "--request", "A" * 32)
    )
    closed = _parse(("close", "--on", "main"))

    assert listed.operation == "list"
    assert status.operation == "status"
    assert status.target == "basement"
    assert status.request_id == "a" * 32
    assert closed.operation == "close"
    assert closed.on == "main"


@pytest.mark.parametrize(
    "argv",
    [
        ("open", "--on", "main", "--key", "0406", "--allow", "main"),
        (
            "open",
            "--on",
            "main",
            "--key",
            "0406",
            "--allow",
            "laptop",
            "--allow",
            "laptop",
        ),
        ("open", "--on", "main", "--key", "0406", "--replace", "--replace"),
        ("open", "--on", "main", "--key", "unknown"),
        ("run", "--on", "main", "--to", "main", "--", "/usr/bin/id"),
        ("launch", "--on", "main", "--to", "basement", "--", "/usr/bin/bash"),
        ("status", "--on", "main", "--request", "g" * 32),
        ("close", "--on", "main", "--ttl", "60s"),
        ("list", "--on", "main"),
        ("open", "--on", "basement", "--key", "0406"),
        ("run", "--on", "basement", "--", "/usr/bin/id"),
        ("run", "--on", "unknown", "--", "/usr/bin/id"),
    ],
)
def test_unknown_or_ambiguous_route_fields_are_refused(argv: Sequence[str]) -> None:
    with pytest.raises(_module().CLIError):
        _module().parse_request(argv)


@pytest.mark.parametrize(
    "argv",
    [
        ("open", "--on", "main", "--key", "0406", "--ttl", "0s"),
        ("open", "--on", "main", "--key", "0406", "--ttl", "86401s"),
        ("open", "--on", "main", "--key", "0406", "--ttl", _NON_ASCII_TTL),
        ("run", "--on", "main", "--approval-ttl", "601s", "--", "/usr/bin/id"),
        ("run", "--on", "main", "--approval-ttl", "nope", "--", "/usr/bin/id"),
        ("run", "--on", "main", "--"),
        ("launch", "--on", "main", "--", "id"),
        ("launch", "--on", "main", "--", "/usr/bin/id\0bad"),
        ("launch", "--on", "main", "--", "/usr/bin/id", "\ud800"),
    ],
)
def test_invalid_deadlines_or_commands_stop_before_transport(
    argv: Sequence[str],
) -> None:
    with pytest.raises(_module().CLIError):
        _module().parse_request(argv)


def test_dispatch_uses_only_the_explicitly_injected_transport_once() -> None:
    module = _module()
    request = _parse(("list",))
    transport = _FakeTransport()

    assert module.dispatch(request, transport) is transport.reply
    assert transport.requests == [request]


def test_main_refuses_by_default_without_opening_any_transport(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = _module().main(("open", "--on", "main", "--key", "0406"))

    captured = capsys.readouterr()
    assert exit_code == 69
    assert captured.out == ""
    assert "remote privilege transport is not installed" in captured.err
    assert "request refused before approval" in captured.err


def test_main_has_a_future_transport_seam_without_claiming_success(
    capsys: pytest.CaptureFixture[str],
) -> None:
    transport = _FakeTransport()

    assert _module().main(("list",), client=transport) == 0

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert len(transport.requests) == 1


def test_launcher_import_does_not_parse_arguments_or_construct_a_transport() -> None:
    launcher = Path(__file__).parent.parent / "bin" / "privilege-seat"

    namespace = run_path(str(launcher), run_name="privilege_seat_test")

    assert callable(namespace["_main"])


def test_enter_starts_a_new_local_scope_with_explicit_seat_and_key() -> None:
    request = _parse(
        ("enter", "--seat", "main", "--key", "0407", "--", "/bin/bash", "-l")
    )
    assert request.operation == "enter"
    assert request.approval_seat == "main"
    assert request.selected_key == "0407"
    assert request.on is None
    assert request.target is None
    assert request.argv == ("/bin/bash", "-l")
    assert request.attach_existing is False
    assert request.route_ttl_seconds is None
    assert request.approval_ttl_seconds is None


def test_enter_default_shell_is_root_selected() -> None:
    request = _parse(("enter", "--seat", "laptop", "--key", "0406"))
    assert request.argv == ()
    assert request.approval_seat == "laptop"


@pytest.mark.parametrize(
    "arguments",
    [
        ("enter", "--seat", "main"),
        ("enter", "--key", "0407"),
        ("enter", "--seat", "basement", "--key", "0407"),
        ("enter", "--seat", "main", "--key", "0407", "--on", "laptop"),
        ("enter", "--seat", "main", "--key", "0407", "--attach-existing"),
        ("enter", "--seat", "main", "--key", "0407", "--seat", "laptop"),
        ("enter", "--seat", "main", "--key", "0407", "--", "bash"),
    ],
)
def test_enter_refuses_inference_or_existing_process_adoption(
    arguments: tuple[str, ...],
) -> None:
    module = _module()
    with pytest.raises(ValueError):
        module.parse_request(arguments)


def test_enter_default_dispatch_still_refuses_without_released_backend(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _module().main(("enter", "--seat", "main", "--key", "0407")) == 69
    assert "refused before approval" in capsys.readouterr().err
