"""Ordinary-SSH root entry refuses uncertainty before local pkexec can run."""

from __future__ import annotations

import os
import socket
import stat
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, final

import pytest
from privilege_cli import ParsedRequest, PrivilegeCLIResponse
from privilege_queued_requester_wire import QueuedCommandStatus, QueuedCommandTerminal
from privilege_queued_runtime import QueuedExecutionResult
from privilege_root_lifecycle import RoutingDecision
from privilege_router import ClassifiedPrivilegeScope
from privilege_ssh_session import SessionHint
from privilege_terminal_proxy import InteractiveProxyResult
from test_privilege_inbox_approval_entry import inbox_test_enrollment

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_enrollment import PrivilegeEnrollment


def _session_hint() -> SessionHint:
    return SessionHint(
        seat="main",
        target="basement",
        key_label="0406",
        generation=1,
        route_id=b"r" * 16,
        session_nonce=b"s" * 32,
        control_socket=Path(
            "/run/user/1000/omarchy-privilege-ssh-" + "73" * 32 + ".sock"
        ),
    )


def _short_result_socket_path(_attempt_nonce: bytes) -> Path:
    return Path(f"/tmp/omarchy-ssh-entry-{os.getpid()}-{threading.get_ident()}.sock")


def _fixed_attempt_nonce(size: int) -> bytes:
    assert size == 16
    return b"a" * size


def test_classification_keeps_an_existing_remote_scope_even_with_a_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A scoped child keeps the old remote path; a hint cannot replace it."""
    import privilege_ssh_entry as entry

    monkeypatch.setattr(
        entry,
        "classify_scope",
        lambda: ClassifiedPrivilegeScope(RoutingDecision.REMOTE, b"r" * 16),
    )
    monkeypatch.setenv(entry.SESSION_ENVIRONMENT, "not-a-valid-hint")

    assert entry.classify_wrapper_entry() == "remote"


def test_local_process_without_hint_keeps_local_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only an explicitly present hint selects the SSH route."""
    import privilege_ssh_entry as entry

    monkeypatch.setattr(
        entry,
        "classify_scope",
        lambda: ClassifiedPrivilegeScope(RoutingDecision.LOCAL),
    )
    monkeypatch.delenv(entry.SESSION_ENVIRONMENT, raising=False)

    assert entry.classify_wrapper_entry() == "local"


def test_present_but_invalid_hint_refuses_without_entering_local_authentication(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Removing or corrupting a selected hint cannot fall through to pkexec."""
    import privilege_ssh_entry as entry

    monkeypatch.setenv(entry.SESSION_ENVIRONMENT, "malformed")

    def forbidden_enter(*_args: object, **_kwargs: object) -> object:
        pytest.fail("invalid selected SSH route must not enter local authentication")

    monkeypatch.setattr(entry, "enter", forbidden_enter)

    assert entry.run_ssh_root(("/usr/bin/id",)) == 69
    assert capsys.readouterr().err == "pkexec-queued: SSH root approval refused\n"


def test_login_uses_the_target_passwd_shell_and_preserves_ssh_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The regular SSH shell stays unscoped and receives only the session hint."""
    import pwd

    import privilege_ssh_entry as entry

    hint = _session_hint()

    def decode(value: str) -> SessionHint:
        assert value == "encoded"
        return hint

    def validate(value: SessionHint) -> bool:
        return value is hint

    monkeypatch.setattr(entry, "decode_hint", decode)
    monkeypatch.setattr(entry, "validate_login_hint", validate)
    monkeypatch.setenv("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22")

    def account(_uid: int) -> pwd.struct_passwd:
        return pwd.struct_passwd(("ntw", "x", 1000, 1000, "", "/home/ntw", "/bin/fish"))

    monkeypatch.setattr(pwd, "getpwuid", account)
    called: list[tuple[str, list[str], dict[str, str]]] = []

    class ReplacedProcess(Exception):
        pass

    def execvpe(path: str, argv: list[str], environment: dict[str, str]) -> None:
        called.append((path, argv, environment))
        raise ReplacedProcess

    monkeypatch.setattr(os, "execvpe", execvpe)

    with pytest.raises(ReplacedProcess):
        entry.main(("login", "--session", "encoded"))

    assert called == [
        (
            "/bin/fish",
            ["-fish"],
            {
                **os.environ,
                entry.SESSION_ENVIRONMENT: "encoded",
            },
        )
    ]


def test_login_passes_the_original_ssh_command_to_the_passwd_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An SSH command operand retains shell parsing instead of becoming argv words."""
    import pwd

    import privilege_ssh_entry as entry

    def decode(_value: str) -> SessionHint:
        return _session_hint()

    def validate(_hint: SessionHint) -> bool:
        return True

    def account(_uid: int) -> pwd.struct_passwd:
        return pwd.struct_passwd(("ntw", "x", 1000, 1000, "", "/home/ntw", "/bin/bash"))

    monkeypatch.setattr(entry, "decode_hint", decode)
    monkeypatch.setattr(entry, "validate_login_hint", validate)
    monkeypatch.setattr(
        pwd,
        "getpwuid",
        account,
    )

    class ReplacedProcess(Exception):
        pass

    called: list[tuple[str, list[str], dict[str, str]]] = []

    def execvpe(path: str, argv: list[str], environment: dict[str, str]) -> None:
        called.append((path, argv, environment))
        raise ReplacedProcess

    monkeypatch.setattr(os, "execvpe", execvpe)

    with pytest.raises(ReplacedProcess):
        entry.main(("login", "--session", "encoded", "--command", "6563686f20272a27"))

    assert called[0][0:2] == ("/bin/bash", ["-bash", "-c", "echo '*'"])


def test_result_endpoint_hardens_a_socket_created_under_umask_022(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A default process umask cannot make the private report endpoint fail closed."""
    import privilege_ssh_entry as entry

    monkeypatch.setattr(entry, "_result_socket_path", _short_result_socket_path)
    previous_umask = os.umask(0o022)
    try:
        endpoint = entry.ResultEndpoint.open(b"a" * 16)
    finally:
        os.umask(previous_umask)
    try:
        assert stat.S_IMODE(endpoint.path.stat().st_mode) == 0o600
    finally:
        endpoint.close()


def test_result_endpoint_refuses_a_silent_connected_peer_within_its_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A same-user peer that connects but sends nothing cannot hold route release forever."""
    import privilege_ssh_entry as entry

    monkeypatch.setattr(entry, "_result_socket_path", _short_result_socket_path)
    endpoint = entry.ResultEndpoint.open(b"a" * 16)
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    finished = threading.Event()

    def close_peer() -> None:
        finished.wait(1.2)
        peer.close()

    closer = threading.Thread(target=close_peer)
    closer.start()
    try:
        peer.connect(os.fspath(endpoint.path))
        started = time.monotonic()
        assert endpoint.receive() is None
        assert time.monotonic() - started < 0.9
    finally:
        finished.set()
        closer.join()
        endpoint.close()


def test_missing_child_report_preserves_a_known_proxy_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lost advisory report does not change the completed scoped child's exit code."""
    import privilege_ssh_entry as entry

    hint = _session_hint()
    enrollment = inbox_test_enrollment(tmp_path)
    finished: list[object] = []

    @final
    class Endpoint:
        path: Path = Path("/tmp/omarchy-ssh-report.sock")

        @classmethod
        def open(cls, _attempt_nonce: bytes) -> Endpoint:
            return cls()

        def receive(self) -> entry.ChildCompletion | None:
            return None

        def close(self) -> None:
            return

    @final
    class Control:
        def __init__(self, _hint: SessionHint, *, timeout: float = 600) -> None:
            del timeout

        def acquire(self, _attempt_nonce: bytes) -> None:
            return

        def finish(self, observation: object) -> None:
            finished.append(observation)

        def close(self) -> None:
            return

    def validated(
        _encoded: str, *, require_endpoint: bool
    ) -> tuple[SessionHint, PrivilegeEnrollment]:
        assert require_endpoint
        return hint, enrollment

    def scoped_enter(
        _request: ParsedRequest,
        _enrollment: PrivilegeEnrollment,
        *,
        stdin_fd: int = 0,
        stdout_fd: int = 1,
        stderr_fd: int = 2,
        topology: object = None,
        result_observer: Callable[[InteractiveProxyResult], None] | None = None,
    ) -> PrivilegeCLIResponse:
        del stdin_fd, stdout_fd, stderr_fd, topology
        assert result_observer is not None
        result_observer(InteractiveProxyResult(None, True, 7, None))
        return PrivilegeCLIResponse(7)

    monkeypatch.setenv(entry.SESSION_ENVIRONMENT, "session")
    monkeypatch.setattr(entry, "_validate_session_hint", validated)
    monkeypatch.setattr(entry, "ResultEndpoint", Endpoint)
    monkeypatch.setattr(entry, "ControlClient", Control)
    monkeypatch.setattr(entry, "enter", scoped_enter)
    monkeypatch.setattr(entry.secrets, "token_bytes", _fixed_attempt_nonce)

    assert entry.run_ssh_root(("/usr/bin/false",)) == 7
    assert finished == []


def test_incomplete_proxy_drain_preserves_known_root_exit_without_finish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Incomplete relay output leaves source completion unresolved but preserves its exit."""
    import privilege_ssh_entry as entry

    hint = _session_hint()
    enrollment = inbox_test_enrollment(tmp_path)
    completion = entry.ChildCompletion(
        entry.CompletionObservation(
            attempt_nonce=b"a" * 16,
            request_id=b"q" * 16,
            kind="exited",
            code=9,
            output_complete=True,
        )
    )
    finished: list[object] = []

    @final
    class Endpoint:
        path: Path = Path("/tmp/omarchy-ssh-report.sock")

        @classmethod
        def open(cls, _attempt_nonce: bytes) -> Endpoint:
            return cls()

        def receive(self) -> entry.ChildCompletion | None:
            return completion

        def close(self) -> None:
            return

    @final
    class Control:
        def __init__(self, _hint: SessionHint, *, timeout: float = 600) -> None:
            del timeout

        def acquire(self, _attempt_nonce: bytes) -> None:
            return

        def finish(self, observation: object) -> None:
            finished.append(observation)

        def close(self) -> None:
            return

    def validated(
        _encoded: str, *, require_endpoint: bool
    ) -> tuple[SessionHint, PrivilegeEnrollment]:
        assert require_endpoint
        return hint, enrollment

    def scoped_enter(
        _request: ParsedRequest,
        _enrollment: PrivilegeEnrollment,
        *,
        stdin_fd: int = 0,
        stdout_fd: int = 1,
        stderr_fd: int = 2,
        topology: object = None,
        result_observer: Callable[[InteractiveProxyResult], None] | None = None,
    ) -> PrivilegeCLIResponse:
        del stdin_fd, stdout_fd, stderr_fd, topology
        assert result_observer is not None
        result_observer(InteractiveProxyResult(None, False, 74, None))
        return PrivilegeCLIResponse(9)

    monkeypatch.setenv(entry.SESSION_ENVIRONMENT, "session")
    monkeypatch.setattr(entry, "_validate_session_hint", validated)
    monkeypatch.setattr(entry, "ResultEndpoint", Endpoint)
    monkeypatch.setattr(entry, "ControlClient", Control)
    monkeypatch.setattr(entry, "enter", scoped_enter)
    monkeypatch.setattr(entry.secrets, "token_bytes", _fixed_attempt_nonce)

    assert entry.run_ssh_root(("/usr/bin/false",)) == 9
    assert finished == []


def test_child_report_send_failure_preserves_known_queued_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local report socket failure cannot turn an observed root exit into refusal."""
    import privilege_ssh_entry as entry

    enrollment = inbox_test_enrollment(tmp_path)
    result_socket = Path("/tmp/omarchy-ssh-report.sock")

    @final
    class Runtime:
        def __init__(self, *, inspector: object) -> None:
            del inspector

        def run(
            self,
            _argv: tuple[bytes, ...],
            *,
            stdout_fd: int,
            stderr_fd: int,
            report_request_id: Callable[[bytes], None],
        ) -> QueuedExecutionResult:
            del stdout_fd, stderr_fd, report_request_id
            return QueuedExecutionResult(
                b"q" * 16,
                QueuedCommandTerminal(
                    b"q" * 16, b"r" * 16, QueuedCommandStatus.exited, 9
                ),
                9,
                9,
                True,
                None,
            )

    def validated(
        _encoded: str, *, require_endpoint: bool
    ) -> tuple[SessionHint, PrivilegeEnrollment]:
        assert require_endpoint
        return _session_hint(), enrollment

    def report_failure(_path: Path, _report: entry.ChildCompletion) -> None:
        raise OSError("report peer disconnected")

    def report_socket(_attempt: bytes) -> Path:
        return result_socket

    monkeypatch.setattr(entry, "_validate_session_hint", validated)
    monkeypatch.setattr(entry, "_result_socket_path", report_socket)
    monkeypatch.setattr(entry, "QueuedRequesterRuntime", Runtime)
    monkeypatch.setattr(entry, "_send_child_report", report_failure)

    assert (
        entry.main(
            (
                "queued-child",
                "--session",
                "session",
                "--attempt",
                "61" * 16,
                "--result-socket",
                os.fspath(result_socket),
                "--",
                "/usr/bin/false",
            )
        )
        == 9
    )
