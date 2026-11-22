"""Safely construct the ordinary SSH carrier for approval-enabled logins."""

from __future__ import annotations

import os
import re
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

    from privilege_borrowed_ssh import BorrowedMasterProvider
    from privilege_cli import PrivilegeCLIResponse
    from privilege_cli_runtime import ProductionPrivilegeRuntime
    from privilege_connection import ConnectionStatus
    from privilege_enrollment import PrivilegeEnrollment, SelectedRoute


_MAX_COMMAND_BYTES = 4 * 1024
_CONTROL_TIMEOUT_SECONDS = 5.0
_KEY_LABEL = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")
_REMOTE_HELPER = "/home/ntw/.local/bin/privilege-ssh-entry"
_FORWARD_WATCHER = (
    "import os,subprocess,sys,time\n"
    "fd=int(sys.argv[1]); status=sys.argv[2]; pid=int(sys.argv[3]); start=int(sys.argv[4]); command=sys.argv[5:]\n"
    "signal=os.read(fd,1); os.close(fd)\n"
    "def live():\n"
    "  try: values=open('/proc/%d/stat'%pid,encoding='ascii').read().rsplit(')',1)[1].split(); return len(values)>19 and values[0] not in ('Z','X') and values[19].isdigit() and int(values[19])==start\n"
    "  except (OSError,IndexError): return False\n"
    "if signal==b'':\n"
    "  for _ in range(160):\n"
    "    if not live(): break\n"
    "    time.sleep(.1)\n"
    "  else: fd=os.open(status,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600); os.write(fd,b'forward owner remained live\\n'); os.close(fd); raise SystemExit(1)\n"
    "clean=signal==b'0'\n"
    "if clean: raise SystemExit(0)\n"
    "for _ in range(3):\n"
    "  try: result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5,check=False)\n"
    "  except (OSError,subprocess.TimeoutExpired): result=None\n"
    "  if result is not None and result.returncode==0: raise SystemExit(0)\n"
    "  time.sleep(.1)\n"
    "fd=os.open(status,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600); os.write(fd,b'forward cleanup failed\\n'); os.close(fd)\n"
)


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


class _StatusMaster(Protocol):
    def status(self) -> ConnectionStatus:
        """Return a checked existing master without opening one."""
        ...


class _ReleasableMaster(Protocol):
    def release(self) -> ConnectionStatus:
        """Remove only this session's private runtime record."""
        ...


def release_after_refused_open(
    provider: _ReleasableMaster, error: TransportError
) -> None:
    """Release only when open is proved not to leave a route behind."""
    from privilege_cli import PreRouteOpenRefusal, RouteOpenRolledBack

    if isinstance(error, (PreRouteOpenRefusal, RouteOpenRolledBack)):
        release_borrowed_record(provider)


def release_borrowed_record(provider: _ReleasableMaster) -> None:
    """Require confirmed borrowed-record cleanup before another open is safe."""
    from privilege_cli import TransportUnavailable

    try:
        status = provider.release()
    except (OSError, ValueError) as error:
        raise TransportUnavailable(
            "borrowed SSH runtime cleanup incomplete; inspect before opening again"
        ) from error
    if status.state != "disconnected":
        raise TransportUnavailable(
            "borrowed SSH runtime cleanup incomplete; inspect before opening again"
        )


def _sterile_control_argv(control_path: Path) -> tuple[str, ...]:
    """Use a known no-auth control client after ordinary config chose the socket."""
    return (
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-S",
        str(control_path),
        "-o",
        "BatchMode=yes",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "HostbasedAuthentication=no",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "IdentityAgent=none",
        "-o",
        "ProxyCommand=/usr/bin/false",
        "-o",
        "ProxyJump=none",
    )


@dataclass(frozen=True, slots=True)
class ParsedSSHCommand:
    """The deliberately small ordinary-SSH subset eligible for session routing."""

    host: str
    port: int | None
    command: tuple[str, ...]
    tty_mode: Literal["default", "force", "disable"]


@dataclass(frozen=True, slots=True)
class ResolvedSession:
    """The advisory hint and configured ordinary SSH master for one login."""

    hint: SessionHint
    host: str
    control_path: Path
    selected_route: SelectedRoute | None = None
    only_selected_key: bool = False

    def __post_init__(self) -> None:
        if not self.host or self.host.startswith("-"):
            raise SSHSessionError("ordinary SSH control endpoint is invalid")
        if (
            not self.control_path.is_absolute()
            or ".." in self.control_path.parts
            or "\0" in str(self.control_path)
        ):
            raise SSHSessionError("ordinary SSH control endpoint is invalid")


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
    control_path: Path,
    stdin_isatty: bool,
) -> tuple[str, ...]:
    """Build one no-auth passenger through an existing ordinary master."""
    if (
        not control_path.is_absolute()
        or ".." in control_path.parts
        or hint.control_socket != target_control_socket(hint.session_nonce)
    ):
        raise SSHSessionError("ordinary SSH control endpoint is invalid")
    remote_command = render_remote_command(command.command)
    tty = command.tty_mode == "force" or (
        command.tty_mode == "default" and not command.command and stdin_isatty
    )
    argv: list[str] = [
        *_sterile_control_argv(control_path),
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=no",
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


def cold_carrier_argv(
    command: ParsedSSHCommand,
    *,
    hint: SessionHint,
    source_socket: Path,
    stdin_isatty: bool,
) -> tuple[str, ...]:
    """Build the first ordinary login, preserving its configured authentication."""
    if (
        not source_socket.is_absolute()
        or ".." in source_socket.parts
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
        "ControlMaster=auto",
        "-o",
        "ExitOnForwardFailure=yes",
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


def forward_argv(
    *, host: str, hint: SessionHint, control_path: Path, source_socket: Path
) -> tuple[str, ...]:
    """Add this login's one reverse endpoint to a checked ordinary master."""
    return _forward_control_argv(
        operation="forward",
        host=host,
        hint=hint,
        control_path=control_path,
        source_socket=source_socket,
    )


def cancel_forward_argv(
    *, host: str, hint: SessionHint, control_path: Path, source_socket: Path
) -> tuple[str, ...]:
    """Cancel only this login's reverse endpoint on an ordinary master."""
    return _forward_control_argv(
        operation="cancel",
        host=host,
        hint=hint,
        control_path=control_path,
        source_socket=source_socket,
    )


def _forward_control_argv(
    *,
    operation: Literal["forward", "cancel"],
    host: str,
    hint: SessionHint,
    control_path: Path,
    source_socket: Path,
) -> tuple[str, ...]:
    if (
        not host
        or host.startswith("-")
        or not control_path.is_absolute()
        or ".." in control_path.parts
        or not source_socket.is_absolute()
        or ".." in source_socket.parts
        or hint.control_socket != target_control_socket(hint.session_nonce)
    ):
        raise SSHSessionError("ordinary SSH control endpoint is invalid")
    return (
        *_sterile_control_argv(control_path),
        "-O",
        operation,
        "-R",
        f"{hint.control_socket}:{source_socket}",
        host,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Route only recognized, enrolled ordinary SSH calls through the fixed helper."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    parsed = parse_supported_ssh(arguments)
    if parsed is not None:
        try:
            resolved = resolve_session(parsed)
        except SSHSessionError as error:
            print(f"ssh: {error}", file=sys.stderr)
            return 2
        if resolved is not None:
            try:
                master_available = _control_master_available(resolved)
            except subprocess.TimeoutExpired:
                print("ssh: privilege SSH control timed out (stage=master-check)", file=sys.stderr)
                return 69
            session_runtime = _BoundOrdinarySession(resolved)
            coordinator = SourceRouteCoordinator(
                resolved.hint,
                runtime_request=session_runtime.request,
                status_matches=session_runtime.completion_matches,
                only_selected_key=resolved.only_selected_key,
            )
            with PrivateControlListener(resolved.hint, coordinator) as listener:
                if master_available:
                    return run_existing_carrier(
                        parsed, resolved=resolved, source_socket=listener.path
                    )
                return _run_cold_carrier(
                    parsed, resolved=resolved, source_socket=listener.path
                )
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
    only_selected_key: bool = False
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
                    *(("--only-key",) if self.only_selected_key else ()),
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


@dataclass(slots=True)
class _BoundOrdinarySession:
    """Keep all source-side route operations on one exact ordinary master."""

    resolved: ResolvedSession
    _provider: BorrowedMasterProvider | None = field(init=False, default=None)
    _runtime: ProductionPrivilegeRuntime | None = field(init=False, default=None)

    def request(self, arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        from privilege_cli import (
            PreRouteOpenRefusal,
            RouteOpenRolledBack,
            parse_request,
        )

        runtime = self._runtime_for_session()
        try:
            response = runtime.request(parse_request(arguments))
        except (PreRouteOpenRefusal, RouteOpenRolledBack) as error:
            release_after_refused_open(self._provider_for_selected(), error)
            raise
        if arguments[0] == "close" and response.exit_status == 0:
            release_borrowed_record(self._provider_for_selected())
        return response

    def completion_matches(
        self, hint: SessionHint, observation: CompletionObservation
    ) -> bool:
        return _completion_matches_status(
            hint,
            observation,
            provider_factory=self._provider_for,
        )

    def _runtime_for_session(self) -> ProductionPrivilegeRuntime:
        if self._runtime is None:
            from privilege_cli_runtime import ProductionPrivilegeRuntime

            self._runtime = ProductionPrivilegeRuntime(
                master_provider_factory=self._provider_for
            )
        return self._runtime

    def _provider_for_selected(self) -> BorrowedMasterProvider:
        if self._provider is None:
            if self.resolved.selected_route is None:
                raise TransportError("ordinary SSH route is unavailable")
            from privilege_borrowed_ssh import BorrowedMasterProvider

            self._provider = BorrowedMasterProvider(
                selected_route=self.resolved.selected_route,
                control_path=self.resolved.control_path,
            )
        return self._provider

    def _provider_for(self, selected: SelectedRoute) -> BorrowedMasterProvider:
        from privilege_transport import PrivateRoutePlan

        expected = self.resolved.selected_route
        if (
            expected is None
            or PrivateRoutePlan.from_selected_route(selected)
            != PrivateRoutePlan.from_selected_route(expected)
        ):
            raise TransportError("ordinary SSH route differs from enrolled session")
        return self._provider_for_selected()


def _port(text: str) -> int | None:
    if not text.isascii() or not text.isdecimal():
        return None
    value = int(text)
    return value if 0 < value <= 65_535 else None


def resolve_session(command: ParsedSSHCommand) -> ResolvedSession | None:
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
        if (
            separator
            and key in {"hostname", "port", "controlpath"}
            and key not in values
        ):
            values[key] = value
    hostname = values.get("hostname")
    port = _port(values.get("port", ""))
    control_path = _control_path(values.get("controlpath"))
    if (
        hostname is None
        or port is None
        or control_path is None
        or (command.port is not None and command.port != port)
    ):
        return None
    override = os.environ.get("OMARCHY_PRIVILEGE_SSH_KEY") or None
    if override is not None and _KEY_LABEL.fullmatch(override) is None:
        raise SSHSessionError("OMARCHY_PRIVILEGE_SSH_KEY must name an enrolled key label")
    try:
        enrollment = load_production_enrollment()
        for target in ("main", "laptop", "basement", "asus"):
            if target == enrollment.local_machine:
                continue
            key_label = override or DEFAULT_KEY_LABEL
            selected = enrollment.select_by_key_label(
                requester=target,
                target=target,
                seat=enrollment.local_machine,
                key_label=key_label,
            )
            if selected.host.address == hostname and selected.host.port == port:
                if override is None:
                    key_label, selected = _plugged_key_route(
                        enrollment, target, key_label, selected
                    )
                session_nonce = os.urandom(32)
                return ResolvedSession(
                    SessionHint(
                        seat=enrollment.local_machine,
                        target=target,
                        key_label=key_label,
                        generation=enrollment.policy_generation,
                        route_id=selected.route_id,
                        session_nonce=session_nonce,
                        control_socket=target_control_socket(session_nonce),
                    ),
                    host=command.host,
                    control_path=control_path,
                    selected_route=selected,
                    only_selected_key=override is not None,
                )
    except EnrollmentError, OSError, ValueError:
        return None
    return None


DEFAULT_KEY_LABEL = "0407"


def _plugged_key_route(
    enrollment: PrivilegeEnrollment,
    target: str,
    key_label: str,
    selected: SelectedRoute,
) -> tuple[str, SelectedRoute]:
    """Prefer the enrolled key that is plugged in; keep `selected` when that is unknown."""
    from privilege_enrollment import EnrollmentError

    routes: dict[str, SelectedRoute] = {}
    for label in enrollment.enrolled_key_labels():
        with suppress(EnrollmentError):
            routes[label] = enrollment.select_by_key_label(
                requester=target,
                target=target,
                seat=enrollment.local_machine,
                key_label=label,
            )
    try:
        from plugged_key import plugged_label

        chosen = plugged_label(
            {label: route.host.identity_file for label, route in routes.items()}
        )
    except Exception:  # the key choice is best effort: never let it break ordinary ssh
        return key_label, selected
    if chosen is None or chosen not in routes:
        return key_label, selected
    return chosen, routes[chosen]


def _control_path(value: str | None) -> Path | None:
    if value is None or value == "none":
        return None
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or "\0" in value:
        return None
    return path


def _control_master_available(resolved: ResolvedSession) -> bool:
    try:
        return (
            subprocess.run(
                (
                    *_sterile_control_argv(resolved.control_path),
                    "-O",
                    "check",
                    resolved.host,
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=_CONTROL_TIMEOUT_SECONDS,
            ).returncode
            == 0
        )
    except OSError:
        return False


def run_existing_carrier(
    command: ParsedSSHCommand, *, resolved: ResolvedSession, source_socket: Path
) -> int:
    forward = forward_argv(
        host=resolved.host,
        hint=resolved.hint,
        control_path=resolved.control_path,
        source_socket=source_socket,
    )
    try:
        opened = subprocess.run(forward, check=False, timeout=_CONTROL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        print("ssh: privilege SSH control timed out (stage=forward-open)", file=sys.stderr)
        if not _cancel_forward(resolved, source_socket):
            try:
                watcher = ForwardCleanupWatcher.start(resolved, source_socket)
            except SSHSessionError:
                print("ssh: privilege SSH forward cleanup could not be confirmed", file=sys.stderr)
            else:
                watcher.finish(cancelled=False)
        return 69
    except OSError:
        return 127
    if opened.returncode != 0:
        return opened.returncode
    try:
        watcher = ForwardCleanupWatcher.start(resolved, source_socket)
    except SSHSessionError:
        if not _cancel_forward(resolved, source_socket):
            sys.stderr.write("privilege SSH forward cleanup failed after watcher startup\n")
        raise
    try:
        return subprocess.run(
            carrier_argv(
                command,
                hint=resolved.hint,
                control_path=resolved.control_path,
                stdin_isatty=sys.stdin.isatty(),
            ),
            check=False,
        ).returncode
    except OSError:
        return 127
    finally:
        watcher.finish(_cancel_forward(resolved, source_socket))


def _run_cold_carrier(
    command: ParsedSSHCommand, *, resolved: ResolvedSession, source_socket: Path
) -> int:
    argv = cold_carrier_argv(
        command,
        hint=resolved.hint,
        source_socket=source_socket,
        stdin_isatty=sys.stdin.isatty(),
    )
    watcher = ForwardCleanupWatcher.start(resolved, source_socket)
    try:
        return subprocess.run(argv, check=False).returncode
    except OSError:
        return 127
    finally:
        watcher.finish(_cancel_forward(resolved, source_socket))


def _cancel_forward(resolved: ResolvedSession, source_socket: Path) -> bool:
    try:
        result = subprocess.run(
            cancel_forward_argv(
                host=resolved.host,
                hint=resolved.hint,
                control_path=resolved.control_path,
                source_socket=source_socket,
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=_CONTROL_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


@dataclass(slots=True)
class ForwardCleanupWatcher:
    """Cancel only one nonce-bound forward when the carrier owner disappears."""

    writer: int
    child: subprocess.Popen[bytes]

    @classmethod
    def start(
        cls,
        resolved: ResolvedSession,
        source_socket: Path,
        *,
        owner_pid: int | None = None,
        owner_start: int | None = None,
    ) -> ForwardCleanupWatcher:
        owner = os.getpid() if owner_pid is None else owner_pid
        start = process_start(owner) if owner_start is None else owner_start
        if owner <= 0 or start <= 0:
            raise SSHSessionError("privilege SSH watcher owner is unavailable")
        try:
            reader, writer = os.pipe2(os.O_CLOEXEC)
        except OSError as error:
            raise SSHSessionError("privilege SSH forward watcher is unavailable") from error
        status = source_socket.parent / "forward-cleanup-status"
        try:
            child = subprocess.Popen(
                (
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    _FORWARD_WATCHER,
                    str(reader),
                    str(status),
                    str(owner),
                    str(start),
                    *cancel_forward_argv(
                        host=resolved.host,
                        hint=resolved.hint,
                        control_path=resolved.control_path,
                        source_socket=source_socket,
                    ),
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(reader,),
                start_new_session=True,
            )
        except (OSError, ValueError) as error:
            try:
                os.close(writer)
            except OSError as cleanup_error:
                error.add_note(f"watcher pipe cleanup failed: {cleanup_error}")
            raise SSHSessionError("privilege SSH forward watcher is unavailable") from error
        finally:
            os.close(reader)
        return cls(writer, child)

    def finish(self, cancelled: bool) -> None:
        try:
            if cancelled:
                os.write(self.writer, b"0")
            else:
                os.write(self.writer, b"1")
                sys.stderr.write("privilege SSH forward cleanup is being retried\n")
        except OSError:
            if not cancelled:
                sys.stderr.write("privilege SSH forward watcher could not be signalled\n")
        finally:
            try:
                os.close(self.writer)
            except OSError:
                if not cancelled:
                    sys.stderr.write("privilege SSH forward watcher pipe could not close\n")
        try:
            self.child.wait(timeout=16)
        except subprocess.TimeoutExpired:
            sys.stderr.write("privilege SSH forward cleanup is still pending\n")


def process_start(pid: int) -> int:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(
            ")", maxsplit=1
        )
    except (OSError, UnicodeDecodeError) as error:
        raise SSHSessionError("privilege SSH watcher owner is unavailable") from error
    if len(fields) != 2:
        raise SSHSessionError("privilege SSH watcher owner is unavailable")
    values = fields[1].split()
    if len(values) < 20 or not values[19].isdigit() or int(values[19]) <= 0:
        raise SSHSessionError("privilege SSH watcher owner is unavailable")
    return int(values[19])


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
    hint: SessionHint,
    observation: CompletionObservation,
    *,
    provider_factory: Callable[[SelectedRoute], _StatusMaster] | None = None,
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
        resolver = (
            ProductionStatusResolver()
            if provider_factory is None
            else ProductionStatusResolver(provider_factory=provider_factory)
        )
        context = resolver.resolve(parsed)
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
