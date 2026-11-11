"""Per-job Unix forwards over one owned session and its public-only remote helpers."""

from __future__ import annotations

import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING

import procs
import settings
from diagnostics import DiagnosticRelay, emit
from seat_agent_wire import EXEC_BARRIER
from seat_policy import Json, quote_command
from seat_profiles import (
    RemoteProfile,
    private_file,
    remote_argv,
    require_socket,
    unique_object,
)
from seat_request_details import (
    RemoteRequestDetails,
    invocation,
    report,
    submission,
    submission_agent,
)
from seat_request_details import (
    decode as decode_request_details,
)
from seat_session import SessionLease, SessionManager
from seat_session_protocol import MAX_BOOTSTRAP, mux_argv, session_frame
from seat_session_protocol import capability as session_capability
from seat_supervisor import OwnedProcess

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType

    from agent_context import AgentContext
    from seat_policy import JobPolicy


def capability() -> str:
    """Compatibility entry point for the shared remote protocol identity."""
    return session_capability()


def frame(payload: bytes) -> bytes:
    if not 0 < len(payload) <= MAX_BOOTSTRAP:
        raise ValueError("invalid bootstrap size")
    return struct.pack(">I", len(payload)) + payload


def readiness(token: str) -> bytes:
    return frame(
        json.dumps(
            {"v": 2, "capability": capability(), "ready": token}, separators=(",", ":")
        ).encode()
    )


def bootstrap_request(
    profile: RemoteProfile,
    command: list[str],
    token: str,
    *,
    setup: bool,
    expected_capability: str | None = None,
    request_details: str = "",
) -> bytes:
    quote_command(command)
    command_json: list[Json] = []
    command_json.extend(command)
    request: dict[str, Json] = {
        "v": 2,
        "capability": expected_capability
        if expected_capability is not None
        else capability(),
        "token": token,
        "setup": setup,
        "profile": profile.encode().decode(),
        "command": command_json,
    }
    if request_details:
        request["request_details"] = request_details
    return frame(json.dumps(request, separators=(",", ":")).encode())


def _read(fd: int, size: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], min(0.1, remaining))[0]:
            if remaining <= 0:
                raise TimeoutError("remote bootstrap timed out")
            continue
        data = os.read(fd, size - len(result))
        if not data:
            raise EOFError("remote bootstrap disconnected")
        result.extend(data)
    return bytes(result)


def _stop_child(child: subprocess.Popen[bytes]) -> int:
    # Keep the leader unreaped until its complete process group is signalled.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
    return child.wait(timeout=2)


def _message(fd: int, deadline: float) -> dict[str, Json]:
    size = struct.unpack(">I", _read(fd, 4, deadline))[0]
    if not 0 < size <= MAX_BOOTSTRAP:
        raise ValueError("invalid bootstrap frame size")
    value: Json = json.loads(_read(fd, size, deadline), object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError("invalid bootstrap object")
    return value


def session_bootstrap() -> int:
    deadline = time.monotonic() + 10
    hello = _message(0, deadline)
    token = hello.get("token")
    if (
        not isinstance(token, str)
        or re.fullmatch("[0-9a-f]{32}", token) is None
        or hello
        != {"v": 1, "capability": capability(), "phase": "hello", "token": token}
    ):
        raise ValueError("session capability mismatch")
    with socket.socket(socket.AF_UNIX) as agent:
        agent.settimeout(2)
        agent.connect(os.environ.get("SSH_AUTH_SOCK", ""))
        agent.sendall(b"\0\0\0\1\x0b")
        if _read(agent.fileno(), 9, deadline) != b"\0\0\0\5\x0c\0\0\0\0":
            raise ValueError("session capture agent must return empty identities")
    os.write(1, session_frame("ready", token))
    if _read(0, len(session_frame("accept", token)), deadline) != session_frame(
        "accept", token
    ):
        raise ValueError("session acceptance mismatch")
    os.write(1, session_frame("ready", token))
    while os.read(0, 1):
        raise ValueError("unexpected persistent session input")
    return 0


def job_readiness(token: str, directory: Path, request_details: str = "") -> bytes:
    value: dict[str, Json] = {
        "v": 2,
        "capability": capability(),
        "ready": token,
        "directory": str(directory),
        "socket": str(directory / "agent"),
    }
    if request_details:
        value["request_details"] = request_details
    return frame(json.dumps(value, separators=(",", ":")).encode())


def bootstrap(*, job: bool = False) -> int:
    deadline = time.monotonic() + 10
    size = struct.unpack(">I", _read(0, 4, deadline))[0]
    if not 0 < size <= MAX_BOOTSTRAP:
        raise ValueError("invalid bootstrap frame size")
    data: Json = json.loads(_read(0, size, deadline), object_pairs_hook=unique_object)
    required = {"v", "capability", "token", "setup", "profile", "command"}
    if (
        not isinstance(data, dict)
        or set(data) not in (required, required | {"request_details"})
        or type(data["v"]) is not int
        or data["v"] != 2
        or data["capability"] != capability()
    ):
        raise ValueError("remote helper capability mismatch")
    token, setup, raw_profile, words = (
        data[name] for name in ("token", "setup", "profile", "command")
    )
    if (
        not isinstance(token, str)
        or re.fullmatch("[0-9a-f]{32}", token) is None
        or type(setup) is not bool
        or not isinstance(raw_profile, str)
        or not isinstance(words, list)
        or not all(isinstance(word, str) for word in words)
    ):
        raise ValueError("invalid bootstrap arguments")
    command = [word for word in words if isinstance(word, str)]
    quote_command(command)
    details = data.get("request_details")
    reported_agent = submission_agent(details) if isinstance(details, str) else None
    profile = RemoteProfile.decode(raw_profile.encode())
    with tempfile.TemporaryDirectory(
        prefix=f"ssh-seat-job-{token}-" if job else "ssh-seat-", dir="/tmp"
    ) as temporary:
        runtime = Path(temporary)
        runtime.chmod(0o700)
        (runtime / ".nobackup").touch()
        profile.write(runtime)
        child: subprocess.Popen[bytes] | None = None
        command_barrier = -1
        try:
            if job:
                if setup:
                    raise ValueError("job helper cannot perform legacy setup")
                env = _command_environment(runtime, job=True)
                executable = shutil.which(command[0], path=env["PATH"])
                if executable is None:
                    raise ValueError("remote job command is unavailable on its controlled PATH")
                held_command = [executable, *command[1:]]
                barrier_read, command_barrier = os.pipe()
                try:
                    child = subprocess.Popen(
                        [
                            "/usr/bin/python3",
                            "-I",
                            "-c",
                            EXEC_BARRIER,
                            str(barrier_read),
                            json.dumps(held_command),
                        ],
                        env=env,
                        pass_fds=(barrier_read,),
                        start_new_session=True,
                        stdin=subprocess.DEVNULL,
                    )
                finally:
                    os.close(barrier_read)
                child_identity = procs.stat(child.pid)
                if child_identity is None:
                    raise RuntimeError("remote job child disappeared before readiness")
                details = report(
                    child_identity.pid,
                    child_identity.start,
                    invocation(command),
                    reported_agent,
                )
                os.write(1, job_readiness(token, runtime, details))
            else:
                if not setup:
                    require_socket(os.environ.get("SSH_AUTH_SOCK", ""))
                os.write(1, readiness(token))
            deadline = time.monotonic() + profile.lifetime
            if job:
                if _read(0, 1, deadline) != b"F":
                    raise ValueError("invalid forwarding barrier")
                require_socket(str(runtime / "agent"))
                os.write(1, readiness(token))
            if _read(0, 1, deadline) != b"1":
                raise ValueError("invalid command barrier")
            if child is not None:
                os.write(command_barrier, b"1")
                os.close(command_barrier)
                command_barrier = -1
            if setup:
                return 0
            if child is None:
                child = subprocess.Popen(
                    command,
                    env=_command_environment(runtime, job=False),
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                )
            while True:
                state = os.waitid(
                    os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                if state is not None:
                    return (
                        state.si_status
                        if state.si_code == os.CLD_EXITED
                        else 128 + state.si_status
                    )
                if time.monotonic() >= deadline:
                    return 124
                if select.select([0], [], [], 0.05)[0] and os.read(0, 1) == b"":
                    return 125
        finally:
            if command_barrier != -1:
                os.close(command_barrier)
            if child is not None:
                _stop_child(child)


def _command_environment(runtime: Path, *, job: bool) -> dict[str, str]:
    env = dict(os.environ)
    if job:
        env["SSH_AUTH_SOCK"] = str(runtime / "agent")
    for name in (
        "SSH_SEAT_REQUEST",
        "SSH_SEAT_CONTEXT",
        "SSH_AGENT_PID",
        "SSH_SK_PROVIDER",
        "SSH_SK_HELPER",
        "SSH_ASKPASS",
        "DISPLAY",
    ):
        env.pop(name, None)
    env.pop("RSYNC_OLD_ARGS", None)
    env.update(
        SSH_SEAT_PROFILE=str(runtime / "profile"),
        SSH_ASKPASS_REQUIRE="never",
        RSYNC_PROTECT_ARGS="1",
    )
    env["PATH"] = str(Path(__file__).resolve().parent.parent / "bin") + ":/usr/bin:/bin"
    return env


def main(args: list[str]) -> int:
    try:
        if args in (["--seat-bootstrap"], ["--seat-job"], ["--seat-session"]):

            def disconnected(number: int, current: FrameType | None) -> None:
                raise InterruptedError("remote job disconnected")

            previous = {
                sig: signal.getsignal(sig)
                for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
            }
            try:
                for sig in previous:
                    signal.signal(sig, disconnected)
                return (
                    session_bootstrap()
                    if args == ["--seat-session"]
                    else bootstrap(job=args == ["--seat-job"])
                )
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        path = os.environ.get("SSH_SEAT_PROFILE", "")
        if not path.startswith("/"):
            raise ValueError("private job profile is required")
        runtime = Path(path).parent
        profile = RemoteProfile.decode(private_file(Path(path)))
        argv = remote_argv(profile, runtime, os.environ.get("SSH_AUTH_SOCK", ""), args)
        env = dict(os.environ)
        for name in (
            "SSH_SEAT_REQUEST",
            "SSH_SEAT_CONTEXT",
            "SSH_AGENT_PID",
            "SSH_SK_PROVIDER",
            "SSH_SK_HELPER",
            "SSH_ASKPASS",
            "DISPLAY",
        ):
            env.pop(name, None)
        env["SSH_ASKPASS_REQUIRE"] = "never"
        env["SSH_SK_HELPER"] = "/usr/bin/false"
        os.execve(argv[0], argv, env)
    except (
        OSError,
        EOFError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        emit(f"ssh-seat-remote: {error}")
        return 1


def _exchange(
    child: subprocess.Popen[bytes],
    outgoing: bytes,
    expected: bytes,
    interrupted: Callable[[], bool],
) -> None:
    writer, reader = child.stdin, child.stdout
    if writer is None or reader is None:
        raise RuntimeError("outer bootstrap pipes are missing")
    write_fd, read_fd = writer.fileno(), reader.fileno()
    os.set_blocking(write_fd, False)
    os.set_blocking(read_fd, False)
    sent = 0
    received = bytearray()
    while sent < len(outgoing) or len(received) < len(expected):
        if interrupted():
            raise InterruptedError("outer authentication cancelled")
        reads, writes, _ = select.select(
            [read_fd] if len(received) < len(expected) else [],
            [write_fd] if sent < len(outgoing) else [],
            [],
            0.02,
        )
        if writes:
            sent += os.write(write_fd, outgoing[sent:])
        if reads:
            raw = os.read(read_fd, len(expected) - len(received))
            if not raw:
                raise RuntimeError(
                    "remote helper disconnected before authenticated readiness"
                )
            received.extend(raw)
            if not expected.startswith(received):
                raise RuntimeError("remote helper readiness/capability mismatch")
    os.set_blocking(write_fd, True)
    os.set_blocking(read_fd, True)


class SeatTransport:
    def __init__(
        self,
        lease: SessionLease | None = None,
        manager: SessionManager | None = None,
        request_agent_context: AgentContext | None = None,
    ) -> None:
        self.diagnostics: DiagnosticRelay | None = None
        self.lease: SessionLease | None = lease
        self.manager: SessionManager = (
            manager if manager is not None else SessionManager()
        )
        self.job_id: str | None = None
        self.request_agent_context: AgentContext | None = request_agent_context
        self.request_details: RemoteRequestDetails | None = None

    def session_alive(self) -> bool:
        lease = self.lease
        return (
            lease is not None
            and time.monotonic() < lease.deadline
            and procs.alive(lease.master_pid, lease.master_start)
        )

    def check(self) -> None:
        if self.diagnostics is not None:
            self.diagnostics.check()
        if self.lease is not None and self.job_id is not None:
            self.manager.check_job(self.lease, self.job_id)

    def close(self) -> None:
        try:
            if self.lease is not None and self.job_id is not None:
                self.manager.cancel_job(self.lease, self.job_id)
        finally:
            self.job_id = None
            self.request_details = None
            if self.diagnostics is not None:
                self.diagnostics.close()
                self.diagnostics = None

    def start(
        self,
        policy: JobPolicy,
        command: list[str],
        agent_socket: Path,
        runtime: Path,
        env: Mapping[str, str],
        cancelled: Callable[[], bool],
    ) -> subprocess.Popen[bytes]:
        self.request_details = None
        lease = self.lease
        if lease is None:
            raise RuntimeError(
                "a ready reusable session is required before starting the job signer"
            )
        if policy.deadline > lease.deadline:
            raise ValueError(
                "job deadline must be capped to its session before starting the signer"
            )
        ssh, helper = settings.tool("seat-ssh"), settings.tool("seat-remote")
        if ssh is None or helper is None:
            raise RuntimeError("isolated SSH and remote helper tools are required")
        owner = procs.stat(os.getpid())
        if owner is None:
            raise RuntimeError("job owner identity disappeared")
        self.job_id = self.manager.register_job(
            lease, policy, agent_socket, owner.pid, owner.start
        )
        token = self.job_id
        process: subprocess.Popen[bytes] | None = None
        owned: OwnedProcess | None = None
        barrier_read, barrier_write = -1, -1
        handed_off = False
        try:
            barrier_read, barrier_write = os.pipe()
            argv = [
                *mux_argv(ssh, lease.control_path, policy.requester.id),
                "--",
                policy.requester.id,
                quote_command([helper, "--seat-job"]),
            ]
            outer_env = dict(env)
            for name in (
                "SSH_SEAT_REQUEST",
                "SSH_SEAT_CONTEXT",
                "SSH_AUTH_SOCK",
                "SSH_AGENT_PID",
            ):
                outer_env.pop(name, None)
            process = subprocess.Popen(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    EXEC_BARRIER,
                    str(barrier_read),
                    json.dumps(argv),
                ],
                env=outer_env,
                pass_fds=(barrier_read,),
                start_new_session=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            owned = OwnedProcess.record(process)
            self.manager.attach_job(lease, token, process.pid, owned.start)
            if (
                process.stderr is None
                or process.stdin is None
                or process.stdout is None
            ):
                raise RuntimeError("job bootstrap pipes are missing")
            self.diagnostics = DiagnosticRelay(process.stderr.fileno())
            process.stderr.close()
            os.write(barrier_write, b"1")

            def interrupted() -> bool:
                self.check()
                return cancelled() or time.monotonic() >= policy.deadline

            request = bootstrap_request(
                RemoteProfile.for_job(policy),
                command,
                token,
                setup=False,
                request_details=submission(self.request_agent_context),
            )
            _exchange(process, request, b"", interrupted)
            try:
                response = receive_job_socket(
                    process.stdout.fileno(),
                    token,
                    policy.deadline,
                    interrupted,
                    details_sink=lambda value: setattr(self, "request_details", value),
                )
            except TypeError as error:
                if "details_sink" not in str(error):
                    raise
                response = receive_job_socket(
                    process.stdout.fileno(), token, policy.deadline, interrupted
                )
            self.manager.forward_job(lease, token, response)
            _exchange(process, b"F", readiness(token), interrupted)
            if interrupted():
                raise InterruptedError("job cancelled at readiness")
            process.stdin.write(b"1")
            process.stdin.flush()
            handed_off = True  # Supervisor receives the unreaped command process group.
            return process
        finally:
            with ExitStack() as cleanup:
                if barrier_read != -1:
                    cleanup.callback(os.close, barrier_read)
                if barrier_write != -1:
                    cleanup.callback(os.close, barrier_write)
                if not handed_off:
                    if process is not None:
                        for stream in (process.stdin, process.stdout, process.stderr):
                            if stream is not None:
                                cleanup.callback(stream.close)
                    cleanup.callback(self.close)
                    if owned is not None:
                        cleanup.callback(owned.stop)
                    elif process is not None:
                        cleanup.callback(_stop_child, process)


def receive_job_socket(
    fd: int,
    token: str,
    deadline: float,
    cancelled: Callable[[], bool],
    *,
    details_sink: Callable[[RemoteRequestDetails | None], None] | None = None,
) -> Path:
    """Validate the exact versioned helper acknowledgement before forwarding."""
    data = bytearray()
    size = 4
    while len(data) < size:
        if cancelled() or time.monotonic() >= deadline:
            raise InterruptedError("job readiness cancelled")
        if not select.select([fd], [], [], 0.02)[0]:
            continue
        raw = os.read(fd, size - len(data))
        if not raw:
            raise RuntimeError("job helper disconnected before readiness")
        data.extend(raw)
        if len(data) == 4 and size == 4:
            size = struct.unpack(">I", data)[0] + 4
            if not 4 < size <= MAX_BOOTSTRAP + 4:
                raise ValueError("invalid job readiness size")
    value: Json = json.loads(bytes(data[4:]), object_pairs_hook=unique_object)
    required = {"v", "capability", "ready", "directory", "socket"}
    if not isinstance(value, dict) or set(value) not in (
        required,
        required | {"request_details"},
    ):
        raise ValueError("invalid job readiness object")
    directory = value.get("directory")
    if not isinstance(directory, str):
        raise ValueError("missing remote job directory")
    path = Path(directory)
    if (
        path.parent != Path("/tmp")
        or re.fullmatch("ssh-seat-job-" + token + "-[a-z0-9_]{8}", path.name) is None
    ):
        raise ValueError("unsafe remote job directory")
    raw_details = value.get("request_details", "")
    payload = bytes(data[4:])
    if isinstance(raw_details, str):
        canonical = bytes(data) == job_readiness(token, path, raw_details)
        details = decode_request_details(raw_details)
    else:
        core = job_readiness(token, path)[4:]
        optional_prefix = core.removesuffix(b"}") + b',"request_details":'
        canonical = payload.startswith(optional_prefix) and payload.endswith(b"}")
        details = None
    if not canonical:
        raise ValueError("job helper readiness/capability mismatch")
    if details_sink is not None:
        details_sink(details)
    return path / "agent"
