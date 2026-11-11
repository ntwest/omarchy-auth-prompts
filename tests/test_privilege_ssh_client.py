"""Ordinary SSH argument recognition and fixed-helper carrier contracts."""

from __future__ import annotations

import os
import subprocess
import threading
from dataclasses import dataclass, replace
from fcntl import LOCK_UN, flock
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING

import privilege_ssh_client as module
from privilege_ssh_client import (
    ParsedSSHCommand,
    PrivateControlListener,
    ResolvedSession,
    SourceRouteCoordinator,
    acquire_route_lock,
    carrier_argv,
    parse_supported_ssh,
    render_remote_command,
)
from privilege_ssh_session import (
    CompletionObservation,
    ControlClient,
    SessionHint,
    encode_hint,
    target_control_socket,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest
    from privilege_cli import PrivilegeCLIResponse


def _hint() -> SessionHint:
    nonce = bytes.fromhex("02" * 32)
    return SessionHint(
        seat="main",
        target="basement",
        key_label="0407",
        generation=7,
        route_id=bytes.fromhex("01" * 16),
        session_nonce=nonce,
        control_socket=target_control_socket(nonce),
    )


def test_supported_ssh_form_keeps_the_shell_command_as_one_framed_value() -> None:
    parsed = parse_supported_ssh(("-tt", "-lntw", "-p2200", "lab", "printf", "a b"))

    assert parsed is not None
    assert parsed == ParsedSSHCommand(
        host="lab",
        port=2200,
        command=("printf", "a b"),
        tty_mode="force",
    )
    assert render_remote_command(parsed.command) == b"printf a b".hex()


def test_unsupported_ssh_option_is_not_intercepted() -> None:
    assert parse_supported_ssh(("-J", "jump", "basement")) is None


def test_repeated_identity_or_port_forms_are_not_reinterpreted() -> None:
    assert parse_supported_ssh(("-l", "ntw", "-lntw", "basement")) is None
    assert parse_supported_ssh(("-p", "22", "-p2222", "basement")) is None


def test_carrier_uses_its_own_master_and_only_its_private_reverse_forward() -> None:
    parsed = ParsedSSHCommand(
        host="basement",
        port=22,
        command=(),
        tty_mode="default",
    )
    argv = carrier_argv(
        parsed,
        hint=_hint(),
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_basement"),
        source_socket=Path("/run/user/1000/private/control.sock"),
        stdin_isatty=True,
    )

    assert argv[:27] == (
        "/usr/bin/ssh",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=no",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-i",
        "/home/ntw/.ssh/id_ed25519_sk_basement",
        "-R",
        "/run/user/1000/omarchy-privilege-ssh-"
        + "02" * 32
        + ".sock:/run/user/1000/private/control.sock",
        "-tt",
        "-p",
        "22",
        "-l",
        "ntw",
        "basement",
        "/home/ntw/.local/bin/privilege-ssh-entry",
        "login",
    )
    assert argv[27:] == ("--session", encode_hint(_hint()))


def test_carrier_pins_the_root_enrolled_identity_when_ssh_config_omits_it() -> None:
    argv = carrier_argv(
        ParsedSSHCommand("basement", None, (), "default"),
        hint=_hint(),
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_basement"),
        source_socket=Path("/run/user/1000/private/control.sock"),
        stdin_isatty=False,
    )

    assert ("-o", "IdentitiesOnly=yes") in pairwise(argv)
    assert ("-i", "/home/ntw/.ssh/id_ed25519_sk_basement") in pairwise(argv)


def test_noninteractive_shell_does_not_gain_a_tty_from_the_fixed_helper() -> None:
    parsed = ParsedSSHCommand(
        host="basement",
        port=None,
        command=("id",),
        tty_mode="default",
    )

    argv = carrier_argv(
        parsed,
        hint=_hint(),
        identity_file=Path("/home/ntw/.ssh/id_ed25519_sk_basement"),
        source_socket=Path("/run/user/1000/private/control.sock"),
        stdin_isatty=True,
    )

    assert "-tt" not in argv
    assert "-T" in argv


def test_unsubmitted_attempt_can_close_only_the_route_this_coordinator_opened() -> None:
    from privilege_cli import PrivilegeCLIResponse

    calls: list[tuple[str, ...]] = []

    def request(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        calls.append(arguments)
        return PrivilegeCLIResponse(0)

    coordinator = SourceRouteCoordinator(_hint(), runtime_request=request)
    coordinator.acquire()

    assert coordinator.finish(
        CompletionObservation(
            attempt_nonce=bytes.fromhex("03" * 16),
            request_id=None,
            kind="not_submitted",
            code=None,
            output_complete=False,
        )
    )
    assert calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_abort_after_ready_leaves_possible_native_work_for_status_recovery() -> None:
    from privilege_cli import PrivilegeCLIResponse

    calls: list[tuple[str, ...]] = []

    def request(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        calls.append(arguments)
        return PrivilegeCLIResponse(0)

    coordinator = SourceRouteCoordinator(_hint(), runtime_request=request)
    coordinator.acquire()
    coordinator.ready()
    coordinator.abort()

    assert calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
    ]


def test_second_route_lock_waits_for_the_first_then_acquires_without_rejection() -> (
    None
):
    route_id = bytes.fromhex("09" * 16)
    first_stop = threading.Event()
    second_stop = threading.Event()
    waiting = threading.Event()
    acquired = threading.Event()
    first = acquire_route_lock(route_id, stop=first_stop)
    assert first is not None
    second: list[int | None] = []

    def wait_for_lock() -> None:
        second.append(
            acquire_route_lock(route_id, stop=second_stop, on_wait=waiting.set)
        )
        acquired.set()

    thread = threading.Thread(target=wait_for_lock)
    thread.start()
    assert waiting.wait(timeout=1.0)
    flock(first, LOCK_UN)
    os.close(first)
    assert acquired.wait(timeout=1.0)
    assert len(second) == 1
    assert second[0] is not None
    flock(second[0], LOCK_UN)
    os.close(second[0])
    thread.join(timeout=1.0)


def test_main_passes_an_unrecognized_call_to_system_ssh_byte_for_byte(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []

    def run(
        argv: tuple[str, ...], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 23)

    monkeypatch.setattr(module.subprocess, "run", run)

    assert module.main(("-J", "jump", "other-host")) == 23
    assert calls == [("/usr/bin/ssh", "-J", "jump", "other-host")]


def test_main_uses_the_enrolled_carrier_instead_of_the_raw_ssh_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []

    def run(
        argv: tuple[str, ...], **_kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    def resolve(_parsed: ParsedSSHCommand) -> ResolvedSession:
        return ResolvedSession(_hint(), Path("/home/ntw/.ssh/id_ed25519_sk_basement"))

    monkeypatch.setattr(module, "_resolve_session", resolve)
    monkeypatch.setattr(module.subprocess, "run", run)

    assert module.main(("basement",)) == 0
    assert len(calls) == 1
    assert calls[0][0] == "/usr/bin/ssh"
    assert "-R" in calls[0]
    assert ("-o", "IdentitiesOnly=yes") in pairwise(calls[0])
    assert ("-i", "/home/ntw/.ssh/id_ed25519_sk_basement") in pairwise(calls[0])
    assert "/home/ntw/.local/bin/privilege-ssh-entry" in calls[0]


@dataclass
class _Coordinator:
    acquired: int = 0
    observed: CompletionObservation | None = None

    def acquire(self) -> None:
        self.acquired += 1

    def finish(self, observation: CompletionObservation) -> bool:
        self.observed = observation
        return True

    def ready(self) -> None:
        return None

    def abort(self) -> None:
        return None


def test_private_listener_relays_one_bound_control_client_round_trip(
    tmp_path: Path,
) -> None:
    hint = _hint()
    coordinator = _Coordinator()
    attempt = bytes.fromhex("03" * 16)
    observation = CompletionObservation(
        attempt_nonce=attempt,
        request_id=None,
        kind="not_submitted",
        code=None,
        output_complete=False,
    )
    with PrivateControlListener(hint, coordinator) as listener:
        client = ControlClient(replace(hint, control_socket=listener.path), timeout=1.0)
        client.acquire(attempt)
        client.finish(observation)

    assert coordinator.acquired == 1
    assert coordinator.observed == observation


def test_two_listeners_serialize_one_route_then_allow_the_waiting_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hint = _hint()
    first_coordinator = _Coordinator()
    second_coordinator = _Coordinator()
    first_attempt = bytes.fromhex("03" * 16)
    second_attempt = bytes.fromhex("04" * 16)
    observation = CompletionObservation(
        attempt_nonce=first_attempt,
        request_id=None,
        kind="not_submitted",
        code=None,
        output_complete=False,
    )
    waiting = threading.Event()
    acquired = threading.Event()
    original_lock = module.acquire_route_lock

    def lock(
        route_id: bytes,
        *,
        stop: threading.Event,
        on_wait: Callable[[], None] | None = None,
    ) -> int | None:
        del on_wait
        return original_lock(
            route_id,
            stop=stop,
            on_wait=waiting.set if not waiting.is_set() else None,
        )

    monkeypatch.setattr(module, "acquire_route_lock", lock)
    with (
        PrivateControlListener(hint, first_coordinator) as first_listener,
        PrivateControlListener(hint, second_coordinator) as second_listener,
    ):
        first = ControlClient(
            replace(hint, control_socket=first_listener.path), timeout=1.0
        )
        second = ControlClient(
            replace(hint, control_socket=second_listener.path), timeout=1.0
        )
        first.acquire(first_attempt)

        def acquire_second() -> None:
            second.acquire(second_attempt)
            acquired.set()

        thread = threading.Thread(target=acquire_second)
        thread.start()
        assert waiting.wait(timeout=1.0)
        first.finish(observation)
        assert acquired.wait(timeout=1.0)
        second.finish(replace(observation, attempt_nonce=second_attempt))
        thread.join(timeout=1.0)
