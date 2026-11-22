"""Target-side login and per-request root entry for ordinary SSH sessions."""

from __future__ import annotations

import contextlib
import os
import pwd
import secrets
import socket
import stat
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from privilege_cli import PrivilegeCLIResponse, TransportUnavailable, parse_request
from privilege_enrollment import PrivilegeEnrollment, load_production_enrollment
from privilege_interactive_runtime import enter
from privilege_local_invocation import InstalledLocalInvocationInspector
from privilege_queued_requester_wire import QueuedCommandStatus
from privilege_queued_runtime import QueuedExecutionResult, QueuedRequesterRuntime
from privilege_root_lifecycle import RoutingDecision
from privilege_router import classify_scope
from privilege_scope_launch import InteractiveTopology
from privilege_ssh_session import (
    CompletionObservation,
    ControlClient,
    SessionHint,
    SSHSessionError,
    decode_hint,
    encode_hint,
    target_control_socket,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from privilege_cli import ParsedRequest
    from privilege_terminal_proxy import InteractiveProxyResult

SESSION_ENVIRONMENT = "OMARCHY_PRIVILEGE_SSH_SESSION"
_HELPER_PATH = "/home/ntw/.local/bin/privilege-ssh-entry"
_RUNTIME_DIRECTORY = Path("/run/user/1000")
_MAX_SESSION_TEXT = 4096
_MAX_SSH_COMMAND_BYTES = 16384
_MAX_COMMAND_ARGUMENTS = 64
_MAX_COMMAND_BYTES = 16384
_REFUSAL = "pkexec-queued: SSH root approval refused"
_CHILD_MAGIC = b"OSRC\x01"
_CHILD_KINDS = ("unknown", "not_submitted", "not_started", "exited", "signaled")
_RESULT_REPORT_TIMEOUT_SECONDS = 0.5


class SSHEntryRefused(ValueError):
    """SSH coordination was invalid; it never authorizes local fallback."""


@dataclass(frozen=True, slots=True)
class ChildCompletion:
    observation: CompletionObservation


@dataclass(slots=True)
class ResultEndpoint:
    endpoint: socket.socket
    path: Path
    device: int
    inode: int

    @classmethod
    def open(cls, attempt_nonce: bytes) -> ResultEndpoint:
        path = _result_socket_path(attempt_nonce)
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            raise SSHEntryRefused("result endpoint is unavailable")
        endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        identity: tuple[int, int] | None = None
        try:
            endpoint.bind(os.fspath(path))
            details = os.lstat(path)
            identity = (details.st_dev, details.st_ino)
            path.chmod(0o600)
            details = os.lstat(path)
            if (
                not stat.S_ISSOCK(details.st_mode)
                or details.st_uid != 1000
                or details.st_mode & 0o077
            ):
                raise SSHEntryRefused("result endpoint is unavailable")
            endpoint.listen(1)
        except OSError, SSHEntryRefused:
            endpoint.close()
            if identity is not None:
                _unlink_socket_if_owned(path, identity)
            raise
        return cls(endpoint, path, details.st_dev, details.st_ino)

    def receive(self) -> ChildCompletion | None:
        self.endpoint.settimeout(1.0)
        try:
            peer, _address = self.endpoint.accept()
        except TimeoutError:
            return None
        with peer:
            try:
                peer.settimeout(_RESULT_REPORT_TIMEOUT_SECONDS)
                _pid, uid, _gid = struct.unpack(
                    "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if uid != 1000:
                    return None
                frame = peer.recv(256)
            except OSError:
                return None
        return _decode_child_report(frame)

    def close(self) -> None:
        try:
            self.endpoint.close()
        except OSError:
            return
        _unlink_socket_if_owned(self.path, (self.device, self.inode))


def _unlink_socket_if_owned(path: Path, identity: tuple[int, int]) -> None:
    """Remove a socket only when its device and inode match this process's bind."""
    try:
        details = os.lstat(path)
    except OSError:
        return
    if not (
        stat.S_ISSOCK(details.st_mode) and (details.st_dev, details.st_ino) == identity
    ):
        return
    try:
        path.unlink()
    except OSError:
        return


def _result_socket_path(attempt_nonce: bytes) -> Path:
    if len(attempt_nonce) != 16 or not any(attempt_nonce):
        raise SSHEntryRefused("attempt is unavailable")
    return (
        _RUNTIME_DIRECTORY / f"omarchy-privilege-ssh-result-{attempt_nonce.hex()}.sock"
    )


def _validate_endpoint(path: Path) -> None:
    try:
        details = os.lstat(path)
    except OSError as error:
        raise SSHEntryRefused("session endpoint is unavailable") from error
    if (
        not stat.S_ISSOCK(details.st_mode)
        or details.st_uid != 1000
        or details.st_mode & 0o077
    ):
        raise SSHEntryRefused("session endpoint is unavailable")


def _validate_session_hint(
    encoded: str, *, require_endpoint: bool
) -> tuple[SessionHint, PrivilegeEnrollment]:
    if not 0 < len(encoded) <= _MAX_SESSION_TEXT:
        raise SSHEntryRefused("session hint is invalid")
    try:
        hint = decode_hint(encoded)
        enrollment = load_production_enrollment()
        local_machine = enrollment.local_machine
        selected = enrollment.select_by_key_label(
            requester=local_machine,
            target=local_machine,
            seat=hint.seat,
            key_label=hint.key_label,
        )
    except (OSError, SSHSessionError, ValueError) as error:
        raise SSHEntryRefused("session hint is invalid") from error
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or hint.target != local_machine
        or selected.route_id != hint.route_id
        or hint.control_socket != target_control_socket(hint.session_nonce)
    ):
        raise SSHEntryRefused("session hint is invalid")
    if require_endpoint:
        _validate_endpoint(hint.control_socket)
    return hint, enrollment


def validate_login_hint(hint: SessionHint) -> bool:
    """Validate the login helper's route nomination against root enrollment."""
    try:
        _validate_session_hint(encode_hint(hint), require_endpoint=True)
    except SSHEntryRefused, SSHSessionError:
        return False
    return True


def classify_wrapper_entry() -> Literal["local", "remote", "ssh", "refuse"]:
    """Broker classification precedes all advisory session metadata."""
    selection = classify_scope()
    if selection.decision is RoutingDecision.REMOTE:
        return "remote"
    if selection.decision is RoutingDecision.REFUSE:
        return "refuse"
    return "ssh" if SESSION_ENVIRONMENT in os.environ else "local"


def _print_refusal(stage: str) -> int:
    print(f"{_REFUSAL} (stage={stage})", file=sys.stderr)
    return 69


def _response_exit_status(response: PrivilegeCLIResponse) -> int:
    """Return the entered command status after exposing its bounded failure context."""
    if response.exit_status != 0 and response.diagnostic is not None:
        try:
            print(f"privilege-seat: {response.diagnostic}", file=sys.stderr)
        except OSError, ValueError:
            # A lost SSH stderr cannot replace the already selected root outcome.
            return response.exit_status
    return response.exit_status


def _bounded_command(argv: Sequence[str]) -> tuple[str, ...]:
    values = tuple(argv)
    if not values or len(values) > _MAX_COMMAND_ARGUMENTS:
        raise SSHEntryRefused("command is unavailable")
    encoded: list[bytes] = []
    for value in values:
        if "\0" in value:
            raise SSHEntryRefused("command is unavailable")
        try:
            encoded.append(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise SSHEntryRefused("command is unavailable") from error
    if sum(map(len, encoded)) > _MAX_COMMAND_BYTES:
        raise SSHEntryRefused("command is unavailable")
    return values


def _entry_request(
    hint: SessionHint,
    attempt_nonce: bytes,
    result_socket: Path,
    command: tuple[str, ...],
) -> ParsedRequest:
    try:
        return parse_request(
            (
                "enter",
                "--seat",
                hint.seat,
                "--key",
                hint.key_label,
                "--",
                _HELPER_PATH,
                "queued-child",
                "--session",
                encode_hint(hint),
                "--attempt",
                attempt_nonce.hex(),
                "--result-socket",
                os.fspath(result_socket),
                "--",
                *command,
            )
        )
    except ValueError as error:
        raise SSHEntryRefused("command is unavailable") from error


def _combined_observation(
    report: ChildCompletion, result: InteractiveProxyResult
) -> CompletionObservation | None:
    observation = report.observation
    if observation.kind == "unknown" or not observation.output_complete:
        return None
    if not result.output_complete:
        return None
    return CompletionObservation(
        attempt_nonce=observation.attempt_nonce,
        request_id=observation.request_id,
        kind=observation.kind,
        code=observation.code,
        output_complete=True,
    )


def run_ssh_root(argv: Sequence[str]) -> int:
    """Run one target-local scope and never fall back to local Polkit."""
    encoded = os.environ.get(SESSION_ENVIRONMENT)
    if encoded is None:
        return _print_refusal("session-hint")
    endpoint: ResultEndpoint | None = None
    client: ControlClient | None = None
    null_stdin = -1
    response: PrivilegeCLIResponse | None = None
    stage = "command"
    try:
        command = _bounded_command(argv)
        stage = "session-hint"
        hint, enrollment = _validate_session_hint(encoded, require_endpoint=True)
        stage = "result-endpoint"
        attempt_nonce = secrets.token_bytes(16)
        endpoint = ResultEndpoint.open(attempt_nonce)
        request = _entry_request(hint, attempt_nonce, endpoint.path, command)
        null_stdin = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        stage = "borrowed-control"
        client = ControlClient(hint)
        client.acquire(attempt_nonce)
        observed: list[InteractiveProxyResult] = []
        stage = "target-entry"
        response = enter(
            request,
            enrollment,
            stdin_fd=null_stdin,
            topology=InteractiveTopology.PIPES,
            result_observer=observed.append,
        )
        report = endpoint.receive()
        if len(observed) != 1 or report is None:
            return _response_exit_status(response)
        completion = _combined_observation(report, observed[0])
        if completion is None:
            return _response_exit_status(response)
        client.finish(completion)
        return _response_exit_status(response)
    except OSError, SSHEntryRefused, SSHSessionError, TransportUnavailable, ValueError:
        if response is None:
            return _print_refusal(stage)
        return _response_exit_status(response)
    finally:
        if null_stdin >= 0:
            # This is an owned descriptor; its close cannot alter native command state.
            with contextlib.suppress(OSError):
                os.close(null_stdin)
        if endpoint is not None:
            endpoint.close()
        if client is not None:
            # Closing only detaches this process from a source-owned control transport.
            with contextlib.suppress(SSHSessionError):
                client.close()


def _child_report(
    *,
    attempt_nonce: bytes,
    request_id: bytes | None,
    kind: Literal["unknown", "not_submitted", "not_started", "exited", "signaled"],
    code: int | None,
    output_complete: bool,
) -> ChildCompletion:
    return ChildCompletion(
        CompletionObservation(
            attempt_nonce=attempt_nonce,
            request_id=request_id,
            kind=kind,
            code=code,
            output_complete=output_complete,
        )
    )


def _report_for_result(
    result: QueuedExecutionResult, attempt_nonce: bytes
) -> ChildCompletion:
    terminal = result.terminal
    kind: Literal["unknown", "not_submitted", "not_started", "exited", "signaled"]
    if terminal is None:
        kind, code = "unknown", None
    elif terminal.status is QueuedCommandStatus.not_started:
        kind, code = "not_started", None
    elif terminal.status is QueuedCommandStatus.exited:
        kind, code = "exited", terminal.code
    elif terminal.status is QueuedCommandStatus.signaled:
        kind, code = "signaled", terminal.code
    else:
        kind, code = "unknown", None
    return _child_report(
        attempt_nonce=attempt_nonce,
        request_id=result.request_id,
        kind=kind,
        code=code,
        output_complete=result.output_complete,
    )


def _encode_child_report(report: ChildCompletion) -> bytes:
    observation = report.observation
    kind = _CHILD_KINDS.index(observation.kind)
    request = observation.request_id
    return b"".join(
        (
            _CHILD_MAGIC,
            observation.attempt_nonce,
            bytes((request is not None,)),
            b"" if request is None else request,
            bytes((kind, observation.code is not None)),
            b"" if observation.code is None else bytes((observation.code,)),
            bytes((observation.output_complete,)),
        )
    )


def _decode_child_report(frame: bytes) -> ChildCompletion | None:
    if not frame.startswith(_CHILD_MAGIC):
        return None
    offset = len(_CHILD_MAGIC)
    if len(frame) < offset + 18:
        return None
    attempt_nonce, offset = frame[offset : offset + 16], offset + 16
    has_request, offset = frame[offset], offset + 1
    if has_request not in {0, 1}:
        return None
    request_id: bytes | None = None
    if has_request:
        if len(frame) < offset + 16:
            return None
        request_id, offset = frame[offset : offset + 16], offset + 16
    if len(frame) < offset + 3:
        return None
    kind_index, has_code, offset = frame[offset], frame[offset + 1], offset + 2
    if kind_index >= len(_CHILD_KINDS) or has_code not in {0, 1}:
        return None
    code: int | None = None
    if has_code:
        if len(frame) < offset + 1:
            return None
        code, offset = frame[offset], offset + 1
    output_complete, offset = frame[offset], offset + 1
    if output_complete not in {0, 1} or offset != len(frame):
        return None
    try:
        return _child_report(
            attempt_nonce=attempt_nonce,
            request_id=request_id,
            kind=_CHILD_KINDS[kind_index],
            code=code,
            output_complete=bool(output_complete),
        )
    except SSHSessionError, ValueError:
        return None


def _send_child_report(path: Path, report: ChildCompletion) -> None:
    endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        endpoint.settimeout(1.0)
        endpoint.connect(os.fspath(path))
        if endpoint.send(_encode_child_report(report)) <= 0:
            raise SSHEntryRefused("child report is unavailable")
    finally:
        endpoint.close()


def _parse_attempt(value: str) -> bytes:
    if len(value) != 32 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise SSHEntryRefused("attempt is invalid")
    result = bytes.fromhex(value)
    if not any(result):
        raise SSHEntryRefused("attempt is invalid")
    return result


def _queued_child(
    session: str, attempt: str, result_socket: str, command: Sequence[str]
) -> int:
    attempt_nonce = _parse_attempt(attempt)
    _hint, enrollment = _validate_session_hint(session, require_endpoint=True)
    if Path(result_socket) != _result_socket_path(attempt_nonce):
        raise SSHEntryRefused("result endpoint is invalid")
    receipt_id: bytes | None = None

    def remember_receipt(value: bytes) -> None:
        nonlocal receipt_id
        if len(value) == 16 and any(value):
            receipt_id = value

    try:
        result = QueuedRequesterRuntime(
            inspector=InstalledLocalInvocationInspector(
                output_machine=enrollment.local_machine
            )
        ).run(
            tuple(os.fsencode(value) for value in _bounded_command(command)),
            stdout_fd=1,
            stderr_fd=2,
            report_request_id=remember_receipt,
        )
        report = _report_for_result(result, attempt_nonce)
    except KeyboardInterrupt:
        try:
            _send_child_report(
                Path(result_socket),
                _child_report(
                    attempt_nonce=attempt_nonce,
                    request_id=receipt_id,
                    kind="unknown",
                    code=None,
                    output_complete=False,
                ),
            )
        except OSError:
            # The local observer is advisory; preserve the interrupted requester exit.
            return 130
        return 130
    except OSError, ValueError:
        report = _child_report(
            attempt_nonce=attempt_nonce,
            request_id=receipt_id,
            kind="not_submitted" if receipt_id is None else "unknown",
            code=None,
            output_complete=False,
        )
        result = None
    try:
        _send_child_report(Path(result_socket), report)
    except OSError:
        # The queued runtime already has the native outcome; do not replace it.
        return 69 if result is None else result.client_exit_status
    return 69 if result is None else result.client_exit_status


def _decode_shell_command(value: str) -> str:
    if (
        not value
        or len(value) > _MAX_SSH_COMMAND_BYTES * 2
        or len(value) % 2
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise SSHEntryRefused("SSH command is invalid")
    raw = bytes.fromhex(value)
    if len(raw) > _MAX_SSH_COMMAND_BYTES or b"\0" in raw:
        raise SSHEntryRefused("SSH command is invalid")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SSHEntryRefused("SSH command is invalid") from error


def _login(session: str, command: str | None) -> int:
    if not 0 < len(session) <= _MAX_SESSION_TEXT:
        raise SSHEntryRefused("session hint is invalid")
    hint = decode_hint(session)
    if not validate_login_hint(hint):
        raise SSHEntryRefused("session hint is invalid")
    account = pwd.getpwuid(1000)
    shell = account.pw_shell
    if not shell.startswith("/") or "\0" in shell:
        raise SSHEntryRefused("account shell is invalid")
    environment = dict(os.environ)
    environment[SESSION_ENVIRONMENT] = session
    shell_argv = [f"-{Path(shell).name}"]
    if command is not None:
        shell_argv.extend(("-c", _decode_shell_command(command)))
    os.execvpe(shell, shell_argv, environment)
    return 69


def main(argv: Sequence[str] | None = None) -> int:
    """Run only fixed login and scoped-child modes."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    try:
        if len(arguments) in {3, 5} and arguments[:2] == ("login", "--session"):
            if len(arguments) == 5 and arguments[3] != "--command":
                raise SSHEntryRefused("login arguments are invalid")
            return _login(arguments[2], None if len(arguments) == 3 else arguments[4])
        if len(arguments) >= 9 and arguments[:2] == ("queued-child", "--session"):
            if (
                arguments[3] != "--attempt"
                or arguments[5] != "--result-socket"
                or arguments[7] != "--"
            ):
                raise SSHEntryRefused("child arguments are invalid")
            return _queued_child(
                arguments[2], arguments[4], arguments[6], arguments[8:]
            )
    except OSError, SSHEntryRefused, SSHSessionError, ValueError:
        print("privilege-ssh-entry: SSH session refused", file=sys.stderr)
        return 69
    print("privilege-ssh-entry: SSH session refused", file=sys.stderr)
    return 69


if __name__ == "__main__":
    raise SystemExit(main())
