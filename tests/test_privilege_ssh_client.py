"""Ordinary SSH argument recognition and fixed-helper carrier contracts."""

from __future__ import annotations

import os
import pwd
import re
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from fcntl import LOCK_UN, flock
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING

import plugged_key
import privilege_enrollment
import privilege_ssh_client as module
import pytest
from privilege_enrollment import (
    KeyEnrollment,
    MachineEnrollment,
    PrivilegeEnrollment,
    RouteEnrollment,
)
from privilege_protocol import PublicKey
from privilege_ssh_client import (
    ParsedSSHCommand,
    PrivateControlListener,
    ResolvedSession,
    SourceRouteCoordinator,
    acquire_route_lock,
    cancel_forward_argv,
    carrier_argv,
    cold_carrier_argv,
    forward_argv,
    parse_supported_ssh,
    render_remote_command,
)
from privilege_ssh_session import (
    CompletionObservation,
    ControlClient,
    SessionHint,
    SSHSessionError,
    encode_hint,
    target_control_socket,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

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


def test_existing_master_carrier_uses_the_configured_control_path() -> None:
    parsed = ParsedSSHCommand(
        host="basement",
        port=22,
        command=(),
        tty_mode="default",
    )
    argv = carrier_argv(
        parsed,
        hint=_hint(),
        control_path=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
        stdin_isatty=True,
    )

    assert argv[:5] == (
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-S",
        "/home/ntw/.ssh/cm-ntw@basement:22",
    )
    assert ("-o", "PubkeyAuthentication=no") in pairwise(argv)
    assert ("-o", "ProxyCommand=/usr/bin/false") in pairwise(argv)
    tty_index = argv.index("-tt")
    assert argv[tty_index : tty_index + 8] == (
        "-tt",
        "-p",
        "22",
        "-l",
        "ntw",
        "basement",
        "/home/ntw/.local/bin/privilege-ssh-entry",
        "login",
    )
    assert argv[-2:] == ("--session", encode_hint(_hint()))
    assert "-i" not in argv
    assert "-R" not in argv


def test_cold_carrier_uses_normal_configured_authentication_and_reverse_socket() -> (
    None
):
    parsed = ParsedSSHCommand(
        host="basement",
        port=22,
        command=(),
        tty_mode="default",
    )
    source_socket = Path("/run/user/1000/private/control.sock")

    argv = cold_carrier_argv(
        parsed,
        hint=_hint(),
        source_socket=source_socket,
        stdin_isatty=True,
    )

    assert argv[:7] == (
        "/usr/bin/ssh",
        "-o",
        "ControlMaster=auto",
        "-o",
        "ExitOnForwardFailure=yes",
        "-R",
        f"{_hint().control_socket}:{source_socket}",
    )
    assert ("-o", "ExitOnForwardFailure=yes") in pairwise(argv)
    assert "-S" not in argv
    assert "PubkeyAuthentication=no" not in argv
    assert "IdentityAgent=none" not in argv
    assert "-i" not in argv


def test_forward_and_cancellation_name_only_the_session_socket() -> None:
    source_socket = Path("/run/user/1000/private/control.sock")
    control_path = Path("/home/ntw/.ssh/cm-ntw@basement:22")

    forward = forward_argv(
        host="basement",
        hint=_hint(),
        control_path=control_path,
        source_socket=source_socket,
    )
    cancel = cancel_forward_argv(
        host="basement",
        hint=_hint(),
        control_path=control_path,
        source_socket=source_socket,
    )

    forward_spec = f"{_hint().control_socket}:{source_socket}"
    for operation, argv in (("forward", forward), ("cancel", cancel)):
        assert argv[:5] == (
            "/usr/bin/ssh",
            "-F",
            "/dev/null",
            "-S",
            str(control_path),
        )
        assert ("-o", "BatchMode=yes") in pairwise(argv)
        assert ("-o", "ProxyCommand=/usr/bin/false") in pairwise(argv)
        assert argv[-5:] == ("-O", operation, "-R", forward_spec, "basement")


def test_local_openssh_master_reuses_authenticated_connection_and_cancels_forward(
    tmp_path: Path,
) -> None:
    """A normal persistent master carries the unique forward without another login."""
    if any(shutil.which(program) is None for program in ("ssh", "sshd", "ssh-keygen")):
        pytest.skip("OpenSSH client, server, or key generator is unavailable")
    port_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    port_probe.bind(("127.0.0.1", 0))
    port = port_probe.getsockname()[1]
    port_probe.close()
    host_key = tmp_path / "host-key"
    identity = tmp_path / "identity"
    for key in (host_key, identity):
        generated = subprocess.run(
            ("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)),
            check=False,
            capture_output=True,
        )
        assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    authorized_keys = tmp_path / "authorized_keys"
    authorized_keys.write_bytes((identity.with_suffix(".pub")).read_bytes())
    username = pwd.getpwuid(os.getuid()).pw_name
    server_config = tmp_path / "sshd_config"
    server_config.write_text(
        "\n".join(
            (
                f"Port {port}",
                "ListenAddress 127.0.0.1",
                f"HostKey {host_key}",
                f"AuthorizedKeysFile {authorized_keys}",
                f"PidFile {tmp_path / 'sshd.pid'}",
                "UsePAM no",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "PermitRootLogin no",
                "AllowStreamLocalForwarding yes",
                f"AllowUsers {username}",
                "LogLevel ERROR",
                "StrictModes no",
            )
        )
        + "\n",
        encoding="ascii",
    )
    control = tmp_path / "control"
    client_config = tmp_path / "ssh_config"
    client_config.write_text(
        "\n".join(
            (
                "Host local-test",
                "  HostName 127.0.0.1",
                f"  Port {port}",
                f"  User {username}",
                f"  IdentityFile {identity}",
                "  IdentitiesOnly yes",
                "  StrictHostKeyChecking no",
                "  UserKnownHostsFile /dev/null",
                "  GlobalKnownHostsFile /dev/null",
                "  ControlMaster auto",
                "  ControlPersist 60",
                f"  ControlPath {control}",
                "  BatchMode yes",
            )
        )
        + "\n",
        encoding="ascii",
    )
    server = subprocess.Popen(
        ("/usr/bin/sshd", "-D", "-e", "-f", str(server_config)),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    remote_socket: Path | None = None
    unrelated_socket: Path | None = None
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                    break
            except OSError:
                if server.poll() is not None:
                    stderr = server.stderr
                    assert stderr is not None
                    pytest.fail(stderr.read().decode(errors="replace"))
                time.sleep(0.01)
        else:
            pytest.fail("local OpenSSH server did not start")
        started = subprocess.run(
            ("/usr/bin/ssh", "-F", str(client_config), "-MNf", "local-test"),
            check=False,
            capture_output=True,
        )
        assert started.returncode == 0, started.stderr.decode(errors="replace")
        checked = subprocess.run(
            ("/usr/bin/ssh", "-F", str(client_config), "-O", "check", "local-test"),
            check=False,
            capture_output=True,
        )
        assert checked.returncode == 0, checked.stderr.decode(errors="replace")
        first_owner = re.search(
            r"Master running \(pid=([1-9][0-9]*)\)",
            (checked.stdout + checked.stderr).decode(errors="replace"),
        )
        assert first_owner is not None
        source = tmp_path / "source.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(source))
        nonce = os.urandom(32)
        hint = replace(
            _hint(),
            session_nonce=nonce,
            control_socket=target_control_socket(nonce),
        )
        remote_socket = hint.control_socket
        forward = forward_argv(
            host="local-test",
            hint=hint,
            control_path=control,
            source_socket=source,
        )
        opened = subprocess.run(forward, check=False, capture_output=True)
        assert opened.returncode == 0, opened.stderr.decode(errors="replace")
        unrelated_nonce = os.urandom(32)
        unrelated_hint = replace(
            _hint(),
            session_nonce=unrelated_nonce,
            control_socket=target_control_socket(unrelated_nonce),
        )
        unrelated_socket = unrelated_hint.control_socket
        unrelated_opened = subprocess.run(
            forward_argv(
                host="local-test",
                hint=unrelated_hint,
                control_path=control,
                source_socket=source,
            ),
            check=False,
            capture_output=True,
        )
        assert unrelated_opened.returncode == 0, unrelated_opened.stderr.decode(
            errors="replace"
        )
        owner = subprocess.Popen(("/usr/bin/sleep", "30"))
        try:
            watcher = module.ForwardCleanupWatcher.start(
                ResolvedSession(hint, "local-test", control),
                source,
                owner_pid=owner.pid,
                owner_start=module.process_start(owner.pid),
            )
            owner.kill()
            owner.wait(timeout=3)
            os.close(watcher.writer)
            assert watcher.child.wait(timeout=16) == 0
        finally:
            if owner.poll() is None:
                owner.kill()
                owner.wait(timeout=3)
        first_probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with pytest.raises(ConnectionRefusedError):
                first_probe.connect(str(hint.control_socket))
        finally:
            first_probe.close()
        unrelated_probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            unrelated_probe.connect(str(unrelated_hint.control_socket))
        finally:
            unrelated_probe.close()
        retained = subprocess.run(
            ("/usr/bin/ssh", "-F", str(client_config), "-O", "check", "local-test"),
            check=False,
            capture_output=True,
        )
        assert retained.returncode == 0, retained.stderr.decode(errors="replace")
        retained_owner = re.search(
            r"Master running \(pid=([1-9][0-9]*)\)",
            (retained.stdout + retained.stderr).decode(errors="replace"),
        )
        assert retained_owner is not None
        assert retained_owner.group(1) == first_owner.group(1)
        cancelled = subprocess.run(
            cancel_forward_argv(
                host="local-test",
                hint=unrelated_hint,
                control_path=control,
                source_socket=source,
            ),
            check=False,
            capture_output=True,
        )
        assert cancelled.returncode == 0, cancelled.stderr.decode(errors="replace")
        listener.close()
        exited = subprocess.run(
            ("/usr/bin/ssh", "-F", str(client_config), "-O", "exit", "local-test"),
            check=False,
            capture_output=True,
        )
        assert exited.returncode == 0, exited.stderr.decode(errors="replace")
    finally:
        if remote_socket is not None and remote_socket.exists():
            remote_socket.unlink()
        if unrelated_socket is not None and unrelated_socket.exists():
            unrelated_socket.unlink()
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=3)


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
        control_path=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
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


def test_stalled_master_check_refuses_without_fresh_login(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[tuple[str, ...]] = []
    resolved = ResolvedSession(
        _hint(), host="basement",
        control_path=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
    )

    def run(argv: tuple[str, ...], **options: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        assert argv[-3:] == ("-O", "check", "basement")
        assert options["timeout"] == 5.0
        raise subprocess.TimeoutExpired(argv, 5.0)

    def resolve(_parsed: ParsedSSHCommand) -> ResolvedSession:
        return resolved

    monkeypatch.setattr(module, "resolve_session", resolve)
    monkeypatch.setattr(module.subprocess, "run", run)
    assert module.main(("basement",)) == 69
    assert "stage=master-check" in capsys.readouterr().err
    assert len(calls) == 1


def test_stalled_forward_open_cancels_only_the_requested_forward(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[tuple[str, ...]] = []
    resolved = ResolvedSession(
        _hint(), host="basement", control_path=tmp_path / "ordinary-control",
    )
    source_socket = tmp_path / "source"
    command = ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default")

    def run(argv: tuple[str, ...], **options: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        assert options["timeout"] == 5.0
        operation = argv[argv.index("-O") + 1]
        if operation == "forward":
            raise subprocess.TimeoutExpired(argv, 5.0)
        assert operation == "cancel"
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(module.subprocess, "run", run)
    assert module.run_existing_carrier(command, resolved=resolved, source_socket=source_socket) == 69
    opened, cancelled = calls
    opened_forward = opened[opened.index("-R") + 1]
    assert cancelled[cancelled.index("-R") + 1] == opened_forward
    assert cancelled[cancelled.index("-S") + 1] == str(resolved.control_path)
    assert "stage=forward-open" in capsys.readouterr().err


def test_two_forward_timeouts_hand_cleanup_to_the_exact_watcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolved = ResolvedSession(
        _hint(), host="basement", control_path=tmp_path / "ordinary-control",
    )
    source_socket = tmp_path / "source"
    command = ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default")
    operations: list[str] = []

    class Watcher:
        def finish(self, cancelled: bool) -> None:
            assert not cancelled
            operations.append("watcher")

    def start(watch_session: ResolvedSession, watch_source: Path) -> Watcher:
        assert watch_session == resolved
        assert watch_source == source_socket
        return Watcher()

    def run(argv: tuple[str, ...], **options: object) -> subprocess.CompletedProcess[bytes]:
        operations.append(argv[argv.index("-O") + 1])
        assert options["timeout"] == 5.0
        raise subprocess.TimeoutExpired(argv, 5.0)

    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.ForwardCleanupWatcher, "start", start)
    assert module.run_existing_carrier(command, resolved=resolved, source_socket=source_socket) == 69
    assert operations == ["forward", "cancel", "watcher"]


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
        return ResolvedSession(
            _hint(),
            host="basement",
            control_path=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
        )

    monkeypatch.setattr(module, "resolve_session", resolve)
    monkeypatch.setattr(module.subprocess, "run", run)

    assert module.main(("basement",)) == 0
    assert len(calls) == 4
    check, forward, carrier, cancel = calls
    assert check[-2:] == ("check", "basement")
    assert forward[-1] == "basement"
    assert "-R" in forward
    assert "-R" not in carrier
    assert ("-o", "IdentitiesOnly=yes") not in pairwise(carrier)
    assert "-i" not in carrier
    assert "/home/ntw/.local/bin/privilege-ssh-entry" in carrier
    assert cancel[-1] == "basement"
    assert "-R" in cancel


def test_existing_forward_is_cancelled_when_watcher_pipe_allocation_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolved = ResolvedSession(
        _hint(),
        host="basement",
        control_path=Path("/home/ntw/.ssh/cm-ntw@basement:22"),
    )
    command = ParsedSSHCommand("basement", None, (), "default")
    runs: list[tuple[str, ...]] = []
    cancelled: list[Path] = []

    def run(argv: tuple[str, ...], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        runs.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    def pipe2(_flags: int) -> tuple[int, int]:
        raise OSError("too many open files")

    def cancel(_resolved: ResolvedSession, source_socket: Path) -> bool:
        cancelled.append(source_socket)
        return True

    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module.os, "pipe2", pipe2)
    monkeypatch.setattr(module, "_cancel_forward", cancel)

    with pytest.raises(SSHSessionError, match="watcher"):
        module.run_existing_carrier(
            command,
            resolved=resolved,
            source_socket=Path("/run/user/1000/private/control.sock"),
        )

    assert len(runs) == 1
    assert runs[0] == forward_argv(
        host="basement",
        hint=_hint(),
        control_path=resolved.control_path,
        source_socket=Path("/run/user/1000/private/control.sock"),
    )
    assert cancelled == [Path("/run/user/1000/private/control.sock")]


@pytest.mark.parametrize(
    ("failure", "releases"),
    [
        ("rolled_back", True),
        ("uncertain", False),
    ],
)
def test_bound_session_releases_only_proved_rolled_back_open_refusals(
    failure: str, releases: bool
) -> None:
    from privilege_cli import RouteOpenRolledBack, TransportUnavailable
    from privilege_connection import ConnectionStatus

    @dataclass
    class Provider:
        released: int = 0

        def release(self) -> ConnectionStatus:
            self.released += 1
            return ConnectionStatus("disconnected", 0, None)

    provider = Provider()
    error: TransportUnavailable
    if failure == "rolled_back":
        error = RouteOpenRolledBack("refused and closed")
    else:
        error = TransportUnavailable("outcome is uncertain")

    module.release_after_refused_open(provider, error)

    assert provider.released == int(releases)


def test_refused_open_surfaces_an_incomplete_borrowed_record_release() -> None:
    from privilege_cli import RouteOpenRolledBack, TransportUnavailable
    from privilege_connection import ConnectionStatus

    @dataclass
    class Provider:
        released: int = 0

        def release(self) -> ConnectionStatus:
            self.released += 1
            return ConnectionStatus("unavailable", 0, None, "record retained")

    provider = Provider()

    with pytest.raises(TransportUnavailable, match="cleanup incomplete"):
        module.release_after_refused_open(provider, RouteOpenRolledBack("closed"))

    assert provider.released == 1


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


def _security_key(seed: int) -> tuple[str, str]:
    import base64
    import hashlib
    import struct

    kind = b"sk-ssh-ed25519@openssh.com"
    blob = b"".join(
        (struct.pack(">I", len(kind)), kind, struct.pack(">I", 32), bytes((seed,)) * 32,
         struct.pack(">I", 4), b"ssh:")
    )
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"{kind.decode()} {base64.b64encode(blob).decode()}", fingerprint


def _two_key_enrollment(main_address: str = "omarchy-main") -> PrivilegeEnrollment:
    public_0406, print_0406 = _security_key(6)
    public_0407, print_0407 = _security_key(7)

    def route(target: str, index: int) -> RouteEnrollment:
        return RouteEnrollment(
            route_id=bytes((index,)) * 16,
            requester=target,
            target=target,
            seat="laptop",
            allowed_fingerprints=(print_0406, print_0407),
            address=main_address if target == "main" else f"omarchy-{target}",
            port=22,
            host_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREKEYFORTESTINGONLY1234567890 t",
            identity_files={
                print_0406: Path("/home/ntw/.ssh/id_ed25519_sk_ntw_0406"),
                print_0407: Path("/home/ntw/.ssh/id_ed25519_sk_ntw_0407"),
            },
        )

    targets = ("main", "basement", "asus")
    return PrivilegeEnrollment(
        machines={
            name: MachineEnrollment(name, name.title(), PublicKey(name[0].encode() * 51))
            for name in ("laptop", *targets)
        },
        keys={
            print_0406: KeyEnrollment(print_0406, "0406", public_0406),
            print_0407: KeyEnrollment(print_0407, "0407", public_0407),
        },
        routes={(name, name, "laptop"): route(name, index) for index, name in enumerate(targets, 1)},
        local_machine="laptop",
        policy_generation=3,
    )


def _ssh_g(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        output = f"hostname omarchy-basement\nport 22\ncontrolpath {tmp_path}/cm-ntw@b:22\n"
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=output)

    monkeypatch.setattr(module.subprocess, "run", run)


@pytest.mark.parametrize("alias", ["main", "omarchy-main"])
@pytest.mark.parametrize("hostname", ["192.0.2.54", "omarchy-main"])
def test_ordinary_aliases_require_the_enrolled_address(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, alias: str, hostname: str,
) -> None:
    enrollment = _two_key_enrollment("192.0.2.54")
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", lambda: enrollment)
    monkeypatch.setenv("OMARCHY_PRIVILEGE_SSH_KEY", "0407")
    control = tmp_path / "shared-main-control"
    seen: list[tuple[str, ...]] = []

    def inspect(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(tuple(argv))
        output = (
            f"hostname {hostname}\nport 22\ncontrolpath {control}\n"
            "hostkeyalias omarchy-main\n"
        )
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=output)

    monkeypatch.setattr(module.subprocess, "run", inspect)
    resolved = module.resolve_session(
        ParsedSSHCommand(host=alias, port=None, command=("true",), tty_mode="default")
    )
    assert len(seen) == 1
    assert seen[0][-1] == alias
    assert "-G" in seen[0]
    assert "-i" not in seen[0]
    if hostname == "192.0.2.54":
        assert resolved is not None
        assert resolved.hint.target == "main"
        assert resolved.host == alias
        assert resolved.control_path == control
    else:
        assert resolved is None


def test_ordinary_ssh_asks_for_the_plugged_in_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A seat with only key 0406 plugged in must not be asked to sign with 0407's credential."""
    enrollment = _two_key_enrollment()
    seen: list[dict[str, Path]] = []

    def plugged_label(identity_files: Mapping[str, Path]) -> str | None:
        seen.append(dict(identity_files))
        return "0406"

    monkeypatch.delenv("OMARCHY_PRIVILEGE_SSH_KEY", raising=False)
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", lambda: enrollment)
    monkeypatch.setattr(plugged_key, "plugged_label", plugged_label)
    _ssh_g(monkeypatch, tmp_path)
    resolved = module.resolve_session(ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default"))
    assert resolved is not None
    assert resolved.hint.key_label == "0406"
    assert resolved.selected_route is not None
    assert resolved.selected_route.key.label == "0406"
    assert seen == [{
        "0406": Path("/home/ntw/.ssh/id_ed25519_sk_ntw_0406"),
        "0407": Path("/home/ntw/.ssh/id_ed25519_sk_ntw_0407"),
    }]


def test_an_unknown_plugged_key_keeps_the_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    enrollment = _two_key_enrollment()
    monkeypatch.delenv("OMARCHY_PRIVILEGE_SSH_KEY", raising=False)
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", lambda: enrollment)
    def plugged_label(_files: Mapping[str, Path]) -> str | None:
        return None

    monkeypatch.setattr(plugged_key, "plugged_label", plugged_label)
    _ssh_g(monkeypatch, tmp_path)
    resolved = module.resolve_session(ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default"))
    assert resolved is not None
    assert resolved.hint.key_label == "0407"


def test_the_key_override_wins_without_looking_at_the_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    enrollment = _two_key_enrollment()

    def plugged_label(_files: Mapping[str, Path]) -> str | None:
        raise AssertionError("the override must not read the plugged key")

    monkeypatch.setenv("OMARCHY_PRIVILEGE_SSH_KEY", "0407")
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", lambda: enrollment)
    monkeypatch.setattr(plugged_key, "plugged_label", plugged_label)
    _ssh_g(monkeypatch, tmp_path)
    resolved = module.resolve_session(ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default"))
    assert resolved is not None
    assert resolved.hint.key_label == "0407"


def test_a_failing_key_check_keeps_ordinary_ssh_working(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    enrollment = _two_key_enrollment()

    def plugged_label(_files: Mapping[str, Path]) -> str | None:
        raise RuntimeError("key check failed")

    monkeypatch.delenv("OMARCHY_PRIVILEGE_SSH_KEY", raising=False)
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", lambda: enrollment)
    monkeypatch.setattr(plugged_key, "plugged_label", plugged_label)
    _ssh_g(monkeypatch, tmp_path)
    resolved = module.resolve_session(
        ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default")
    )
    assert resolved is not None
    assert resolved.hint.key_label == "0407"


def _resolve_basement() -> ResolvedSession | None:
    return module.resolve_session(
        ParsedSSHCommand(host="basement", port=None, command=("true",), tty_mode="default")
    )


def test_override_malformed_label_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def load() -> PrivilegeEnrollment:
        raise AssertionError("a malformed label must refuse before any enrollment is read")

    monkeypatch.setenv("OMARCHY_PRIVILEGE_SSH_KEY", "bad key")
    monkeypatch.setattr(privilege_enrollment, "load_production_enrollment", load)
    _ssh_g(monkeypatch, tmp_path)

    with pytest.raises(module.SSHSessionError, match="OMARCHY_PRIVILEGE_SSH_KEY"):
        _resolve_basement()


def test_override_opens_with_only_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from privilege_cli import PrivilegeCLIResponse

    monkeypatch.setenv("OMARCHY_PRIVILEGE_SSH_KEY", "0407")
    monkeypatch.setattr(
        privilege_enrollment, "load_production_enrollment", _two_key_enrollment
    )
    _ssh_g(monkeypatch, tmp_path)
    resolved = _resolve_basement()
    assert resolved is not None
    assert resolved.only_selected_key is True

    calls: list[tuple[str, ...]] = []

    def request(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        calls.append(arguments)
        return PrivilegeCLIResponse(0)

    SourceRouteCoordinator(
        resolved.hint, runtime_request=request, only_selected_key=resolved.only_selected_key
    ).acquire()

    assert calls == [
        ("open", "--on", "basement", "--key", "0407", "--only-key", "--ttl", "300s")
    ]


def test_no_override_keeps_plugged_key_guess_without_only_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from privilege_cli import PrivilegeCLIResponse

    def plugged_label(_files: Mapping[str, Path]) -> str | None:
        return "0406"

    monkeypatch.delenv("OMARCHY_PRIVILEGE_SSH_KEY", raising=False)
    monkeypatch.setattr(
        privilege_enrollment, "load_production_enrollment", _two_key_enrollment
    )
    monkeypatch.setattr(plugged_key, "plugged_label", plugged_label)
    _ssh_g(monkeypatch, tmp_path)
    resolved = _resolve_basement()
    assert resolved is not None
    assert resolved.hint.key_label == "0406"
    assert resolved.only_selected_key is False

    calls: list[tuple[str, ...]] = []

    def request(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        calls.append(arguments)
        return PrivilegeCLIResponse(0)

    SourceRouteCoordinator(
        resolved.hint, runtime_request=request, only_selected_key=resolved.only_selected_key
    ).acquire()

    assert calls == [("open", "--on", "basement", "--key", "0406", "--ttl", "300s")]
