"""Safely construct the ordinary SSH carrier for approval-enabled logins."""

from __future__ import annotations

import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from fcntl import LOCK_EX, LOCK_NB, LOCK_UN, flock
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from privilege_cli import PreRouteOpenRefusal, TransportError
from privilege_ssh_session import (
    CompletionObservation,
    ControlServer,
    SessionHint,
    SSHSessionError,
    encode_hint,
    target_control_socket,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import Literal

    from privilege_cli import PrivilegeCLIResponse


_MAX_COMMAND_BYTES = 4 * 1024
_REMOTE_HELPER = "/home/ntw/.local/bin/privilege-ssh-entry"


class _ControlCoordinator(Protocol):
    def acquire(self) -> None:
        """Open the exact route only after a target binds an attempt."""
        ...

    def finish(self, observation: CompletionObservation) -> bool:
        """Release only after the source independently accepts completion."""
        ...

    def ready(self) -> None:
        """Record that a target can now submit native work."""
        ...

    def abort(self) -> None:
        """Cancel this unsubmitted source-owned acquisition if it completes."""
        ...


@dataclass(frozen=True, slots=True)
class ParsedSSHCommand:
    """The deliberately small ordinary-SSH subset eligible for session routing."""

    host: str
    port: int | None
    command: tuple[str, ...]
    tty_mode: Literal["default", "force", "disable"]


@dataclass(frozen=True, slots=True)
class ResolvedSession:
    """The advisory hint plus the root-enrolled key for this local carrier only."""

    hint: SessionHint
    identity_file: Path


def parse_supported_ssh(argv: Sequence[str]) -> ParsedSSHCommand | None:
    """Parse only supported ordinary SSH forms; leave every other form untouched."""
    tokens = tuple(argv)
    port: int | None = None
    user: str | None = None
    saw_port = False
    saw_user = False
    tty_mode: Literal["default", "force", "disable"] = "default"
    index = 0
    while index < len(tokens) and tokens[index].startswith("-"):
        option = tokens[index]
        if option in {"-t", "-tt"}:
            if tty_mode == "disable":
                return None
            tty_mode = "force"
            index += 1
            continue
        if option == "-T":
            if tty_mode == "force":
                return None
            tty_mode = "disable"
            index += 1
            continue
        if option == "-l":
            if saw_user or index + 1 >= len(tokens):
                return None
            user = tokens[index + 1]
            saw_user = True
            index += 2
            continue
        if option.startswith("-l") and len(option) > 2:
            if saw_user:
                return None
            user = option[2:]
            saw_user = True
            index += 1
            continue
        if option == "-p":
            if saw_port or index + 1 >= len(tokens):
                return None
            port = _port(tokens[index + 1])
            if port is None:
                return None
            saw_port = True
            index += 2
            continue
        if option.startswith("-p") and len(option) > 2:
            if saw_port:
                return None
            port = _port(option[2:])
            if port is None:
                return None
            saw_port = True
            index += 1
            continue
        return None
    if index == len(tokens):
        return None
    host_token = tokens[index]
    host_user, separator, host = host_token.partition("@")
    if separator:
        if not host or "@" in host:
            return None
        if user is not None and user != host_user:
            return None
        user = host_user
    else:
        host = host_token
    if not host or host.startswith("-") or (user is not None and user != "ntw"):
        return None
    return ParsedSSHCommand(
        host=host,
        port=port,
        command=tokens[index + 1 :],
        tty_mode=tty_mode,
    )


def render_remote_command(command: Sequence[str]) -> str | None:
    """Match SSH's command-operand joining without letting it become helper argv."""
    if not command:
        return None
    try:
        raw = " ".join(command).encode("utf-8")
    except UnicodeEncodeError as error:
        raise SSHSessionError("ordinary SSH command is not UTF-8") from error
    if not raw or len(raw) > _MAX_COMMAND_BYTES:
        raise SSHSessionError("ordinary SSH command is too large")
    return raw.hex()


def carrier_argv(
    command: ParsedSSHCommand,
    *,
    hint: SessionHint,
    identity_file: Path,
    source_socket: Path,
    stdin_isatty: bool,
) -> tuple[str, ...]:
    """Build one independent carrier with one private reverse control forward."""
    if (
        not source_socket.is_absolute()
        or ".." in source_socket.parts
        or not identity_file.is_absolute()
        or ".." in identity_file.parts
        or hint.control_socket != target_control_socket(hint.session_nonce)
    ):
        raise SSHSessionError("ordinary SSH control endpoint is invalid")
    remote_command = render_remote_command(command.command)
    tty = command.tty_mode == "force" or (
        command.tty_mode == "default" and not command.command and stdin_isatty
    )
    argv: list[str] = [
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
        str(identity_file),
        "-R",
        f"{hint.control_socket}:{source_socket}",
    ]
    argv.append("-tt" if tty else "-T")
    if command.port is not None:
        argv.extend(("-p", str(command.port)))
    argv.extend(
        (
            "-l",
            "ntw",
            command.host,
            _REMOTE_HELPER,
            "login",
            "--session",
            encode_hint(hint),
        )
    )
    if remote_command is not None:
        argv.extend(("--command", remote_command))
    return tuple(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Route only recognized, enrolled ordinary SSH calls through the fixed helper."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    parsed = parse_supported_ssh(arguments)
    if parsed is not None:
        resolved = _resolve_session(parsed)
        if resolved is not None:
            coordinator = SourceRouteCoordinator(resolved.hint)
            with PrivateControlListener(resolved.hint, coordinator) as listener:
                completed = subprocess.run(
                    carrier_argv(
                        parsed,
                        hint=resolved.hint,
                        identity_file=resolved.identity_file,
                        source_socket=listener.path,
                        stdin_isatty=sys.stdin.isatty(),
                    ),
                    check=False,
                )
                return completed.returncode
    try:
        completed = subprocess.run(("/usr/bin/ssh", *arguments), check=False)
    except OSError:
        return 127
    return completed.returncode


@dataclass(slots=True)
class PrivateControlListener:
    """Own one 0700 source directory, 0600 socket, and bounded server thread."""

    hint: SessionHint
    coordinator: _ControlCoordinator
    _directory: Path = field(init=False)
    _listener: socket.socket = field(init=False)
    _thread: threading.Thread = field(init=False)
    _stop: threading.Event = field(init=False)
    _streams: set[socket.socket] = field(init=False, default_factory=set)
    _streams_lock: threading.Lock = field(init=False, default_factory=threading.Lock)

    def __enter__(self) -> PrivateControlListener:
        runtime = Path(f"/run/user/{os.getuid()}")
        self._directory = Path(
            tempfile.mkdtemp(prefix="omarchy-privilege-ssh-", dir=runtime)
        )
        self._directory.chmod(0o700)
        (self._directory / ".nobackup").touch(mode=0o600)
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(self.path))
        self.path.chmod(0o600)
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()
        return self

    @property
    def path(self) -> Path:
        return self._directory / "control.sock"

    def __exit__(
        self, exception_type: object, exception: object, traceback: object
    ) -> None:
        del exception_type, exception, traceback
        self._stop.set()
        self._listener.close()
        with self._streams_lock:
            streams = tuple(self._streams)
        for stream in streams:
            _close_control_stream(stream)
        self.coordinator.abort()
        self._thread.join()
        try:
            metadata = os.lstat(self.path)
            if stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid():
                self.path.unlink()
            (self._directory / ".nobackup").unlink()
            self._directory.rmdir()
        except OSError:
            return

    def _serve(self) -> None:
        server = ControlServer(
            self.hint,
            acquire=self.coordinator.acquire,
            finish=self.coordinator.finish,
            ready=self.coordinator.ready,
            abort=self.coordinator.abort,
        )
        while not self._stop.is_set():
            try:
                stream, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with stream:
                with self._streams_lock:
                    if self._stop.is_set():
                        return
                    self._streams.add(stream)
                descriptor = acquire_route_lock(self.hint.route_id, stop=self._stop)
                if descriptor is None:
                    with self._streams_lock:
                        self._streams.discard(stream)
                    continue
                try:
                    if not self._stop.is_set():
                        server.serve(stream)
                finally:
                    flock(descriptor, LOCK_UN)
                    os.close(descriptor)
                    with self._streams_lock:
                        self._streams.discard(stream)


def _close_control_stream(stream: socket.socket) -> None:
    """Wake a blocked control-server recv, tolerating a concurrently ended peer."""
    # A peer or serving thread may already have ended this one owned stream.
    with suppress(OSError):
        stream.shutdown(socket.SHUT_RDWR)
    # Closing an already-ended descriptor needs no further source cleanup.
    with suppress(OSError):
        stream.close()


@dataclass(slots=True)
class SourceRouteCoordinator:
    """Open one checked route only after target acquisition, then close only safely."""

    hint: SessionHint
    runtime_request: Callable[[tuple[str, ...]], PrivilegeCLIResponse] = field(
        default_factory=lambda: _production_runtime_request
    )
    status_matches: Callable[[SessionHint, CompletionObservation], bool] = field(
        default_factory=lambda: _completion_matches_status
    )
    _opened: bool = False
    _acquiring: bool = False
    _ready: bool = False
    _cancelled: bool = False
    _closing: bool = False
    _state_lock: threading.Lock = field(default_factory=threading.Lock)

    def acquire(self) -> None:
        """Open a fresh paired route through the existing checked runtime."""
        with self._state_lock:
            if self._opened or self._cancelled or self._closing:
                raise SSHSessionError("privilege SSH session control failed")
            self._ready = False
            self._acquiring = True
        try:
            response = self.runtime_request(
                (
                    "open",
                    "--on",
                    self.hint.target,
                    "--key",
                    self.hint.key_label,
                    "--ttl",
                    "300s",
                )
            )
        except PreRouteOpenRefusal as error:
            with self._state_lock:
                self._acquiring = False
            raise SSHSessionError("privilege SSH session control failed") from error
        except TransportError as error:
            raise SSHSessionError("privilege SSH session control failed") from error
        if response.exit_status != 0:
            raise SSHSessionError("privilege SSH session control failed")
        with self._state_lock:
            self._opened = True
            self._acquiring = False
            close_claimed = self._cancelled and self._claim_close_locked()
        if close_claimed:
            self._close_claimed_route()
            raise SSHSessionError("privilege SSH session control failed")

    def ready(self) -> None:
        """Forbid eager route close once the target could have submitted work."""
        with self._state_lock:
            if self._opened and not self._closing:
                self._ready = True

    def finish(self, observation: CompletionObservation) -> bool:
        """Close the owned route only after a typed native outcome agrees."""
        with self._state_lock:
            if not self._opened or self._closing:
                return False
            if observation.kind == "not_submitted":
                close_claimed = self._claim_close_locked()
            else:
                close_claimed = False
        if close_claimed:
            return self._close_claimed_route()
        if observation.request_id is None or not observation.output_complete:
            return False
        if not self.status_matches(self.hint, observation):
            return False
        with self._state_lock:
            if not self._claim_close_locked():
                return False
        return self._close_claimed_route()

    def _claim_close_locked(self) -> bool:
        if not self._opened or self._closing:
            return False
        self._closing = True
        return True

    def _close_claimed_route(self) -> bool:
        try:
            response = self.runtime_request(("close", "--on", self.hint.target))
        except TransportError:
            return False
        if response.exit_status != 0:
            return False
        with self._state_lock:
            self._opened = False
            self._ready = False
            self._closing = False
        return True

    def abort(self) -> None:
        """Close a fresh owned route if its control peer or carrier disappears."""
        with self._state_lock:
            if not self._opened and not self._acquiring:
                return
            self._cancelled = True
            close_claimed = not self._ready and self._claim_close_locked()
        if close_claimed:
            self._close_claimed_route()


def _port(text: str) -> int | None:
    if not text.isascii() or not text.isdecimal():
        return None
    value = int(text)
    return value if 0 < value <= 65_535 else None


def _resolve_session(command: ParsedSSHCommand) -> ResolvedSession | None:
    """Resolve only an enrolled alias through SSH config; never probe credentials."""
    from privilege_enrollment import EnrollmentError, load_production_enrollment

    try:
        query = ["/usr/bin/ssh", "-G"]
        if command.port is not None:
            query.extend(("-p", str(command.port)))
        query.extend(("-l", "ntw", command.host))
        configured = subprocess.run(
            query,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
            timeout=5.0,
        )
    except OSError, subprocess.TimeoutExpired:
        return None
    if configured.returncode != 0:
        return None
    values: dict[str, str] = {}
    for line in configured.stdout.splitlines():
        key, separator, value = line.partition(" ")
        if separator and key in {"hostname", "port"} and key not in values:
            values[key] = value
    hostname = values.get("hostname")
    port = _port(values.get("port", ""))
    if (
        hostname is None
        or port is None
        or (command.port is not None and command.port != port)
    ):
        return None
    key_label = os.environ.get("OMARCHY_PRIVILEGE_SSH_KEY", "0407")
    try:
        enrollment = load_production_enrollment()
        for target in ("main", "laptop", "basement", "asus"):
            if target == enrollment.local_machine:
                continue
            selected = enrollment.select_by_key_label(
                requester=target,
                target=target,
                seat=enrollment.local_machine,
                key_label=key_label,
            )
            if selected.host.address == hostname and selected.host.port == port:
                session_nonce = os.urandom(32)
                return ResolvedSession(
                    hint=SessionHint(
                        seat=enrollment.local_machine,
                        target=target,
                        key_label=key_label,
                        generation=enrollment.policy_generation,
                        route_id=selected.route_id,
                        session_nonce=session_nonce,
                        control_socket=target_control_socket(session_nonce),
                    ),
                    identity_file=selected.host.identity_file,
                )
    except EnrollmentError, OSError, ValueError:
        return None
    return None


def acquire_route_lock(
    route_id: bytes,
    *,
    stop: threading.Event,
    on_wait: Callable[[], None] | None = None,
) -> int | None:
    """Wait at most ten minutes for one route lock, stopping with its carrier."""
    root = Path(f"/run/user/{os.getuid()}/omarchy-privilege-ssh-locks")
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        root.chmod(0o700)
        descriptor = os.open(
            root / f"{route_id.hex()}.lock",
            os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            os.close(descriptor)
            return None
    except OSError:
        return None
    deadline = time.monotonic() + 600.0
    while not stop.is_set():
        try:
            flock(descriptor, LOCK_EX | LOCK_NB)
        except BlockingIOError:
            if on_wait is not None:
                on_wait()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                os.close(descriptor)
                return None
            stop.wait(min(0.05, remaining))
            continue
        except OSError:
            os.close(descriptor)
            return None
        return descriptor
    os.close(descriptor)
    return None


def _production_runtime_request(arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
    from privilege_cli import parse_request
    from privilege_cli_runtime import ProductionPrivilegeRuntime

    return ProductionPrivilegeRuntime().request(parse_request(arguments))


def _completion_matches_status(
    hint: SessionHint, observation: CompletionObservation
) -> bool:
    """Compare a report to a signed native record without parsing display text."""
    if observation.request_id is None:
        return False
    try:
        from privilege_cli import parse_request
        from privilege_status import RecoveryStatusKind, StatusRecoveryVerifier
        from privilege_status_client import (
            StatusRecoveryClient,
            StatusRecoveryRequest,
            StatusRecoveryRoute,
        )
        from privilege_status_native import NativeStatusRecordVerifier
        from privilege_status_runtime import ProductionStatusResolver
        from privilege_status_transport import (
            PinnedStatusExchange,
            RequesterStatusProofRpc,
        )

        parsed = parse_request(
            ("status", "--on", hint.target, "--request", observation.request_id.hex())
        )
        context = ProductionStatusResolver().resolve(parsed)
        if context.enrollment.route_id != hint.route_id:
            return False
        verifier = StatusRecoveryVerifier(
            enrollment=context.enrollment, native_verify=NativeStatusRecordVerifier()
        )
        recovered = StatusRecoveryClient(
            verifier=verifier,
            exchange=PinnedStatusExchange(relay=context.target_relay),
            signer=RequesterStatusProofRpc(relay=context.requester_relay),
        ).recover(
            StatusRecoveryRequest(
                observation.request_id,
                StatusRecoveryRoute(
                    context.enrollment.route_id, context.enrollment.target_broker
                ),
            )
        )
    except OSError, ValueError:
        return False
    expected = {
        "not_started": RecoveryStatusKind.NOT_STARTED,
        "exited": RecoveryStatusKind.EXITED,
        "signaled": RecoveryStatusKind.SIGNALED,
    }.get(observation.kind)
    return (
        expected is not None
        and recovered.authenticated
        and recovered.kind is expected
        and recovered.code == observation.code
    )
