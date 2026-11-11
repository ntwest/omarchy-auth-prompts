"""Disposable localhost proof for SSH session binding replay and job isolation."""

from __future__ import annotations

import base64
import contextlib
import getpass
import hashlib
import json
import os
import select
import shlex
import socket
import struct
import subprocess
import threading
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, final

import pytest
from seat_agent_lab import (
    Json,
    exact,
    free_port,
    packet,
    public_blob,
    read_string,
    run,
    ssh_string,
)

if TYPE_CHECKING:
    from collections.abc import Generator
    from typing import BinaryIO

REPO = Path(__file__).resolve().parent.parent
BUILD = REPO / ".seat-agent-build/agent"
SOURCE = BUILD / "source"


def _read_packet(sock: socket.socket) -> bytes:
    return exact(sock, struct.unpack(">I", exact(sock, 4))[0])


def _send_packet(sock: socket.socket, message: bytes) -> None:
    packet(sock, message)


def _remove(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        path.unlink()


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=5)
    if process.poll() is None:
        process.kill()
        process.wait(timeout=5)


def _close_socket(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.close()


def _wait_for_socket(path: Path, process: subprocess.Popen[bytes], log: Path) -> None:
    deadline = time.monotonic() + 5
    while not path.exists() and process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert process.poll() is None, log.read_text()
    assert path.exists(), log.read_text()


def _session_binding(
    host: Path, label: bytes, *, forwarded: bool
) -> tuple[bytes, bytes]:
    """Make a signed downstream binding; the requester binding is always captured."""
    signed = host.with_name(f"{host.name}-{label.decode()}")
    signed.write_bytes(label)
    result = subprocess.run(
        [
            "/usr/bin/ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(host),
            "-n",
            "seat-session-proof",
            str(signed),
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    lines = Path(f"{signed}.sig").read_text().splitlines()
    parsed = base64.b64decode("".join(lines[1:-1]))
    assert parsed[:10] == b"SSHSIG\0\0\0\1"
    _, fields = read_string(parsed[10:])
    namespace, fields = read_string(fields)
    reserved, fields = read_string(fields)
    algorithm, fields = read_string(fields)
    signature, fields = read_string(fields)
    assert not fields
    assert algorithm == b"sha512"
    session = (
        b"SSHSIG"
        + ssh_string(namespace)
        + ssh_string(reserved)
        + ssh_string(algorithm)
        + ssh_string(hashlib.sha512(label).digest())
    )
    return (
        b"\x1b"
        + ssh_string(b"session-bind@openssh.com")
        + ssh_string(public_blob(host.with_suffix(".pub")))
        + ssh_string(session)
        + ssh_string(signature)
        + bytes([forwarded])
    ), session


def _sign_request(path: Path, user: str, session: bytes, host: Path) -> bytes:
    identity = public_blob(path / "sk.pub")
    algorithm = (path / "sk.pub").read_text().split()[0].encode()
    return (
        b"\x0d"
        + ssh_string(identity)
        + ssh_string(
            ssh_string(session)
            + b"\x32"
            + ssh_string(user.encode())
            + ssh_string(b"ssh-connection")
            + ssh_string(b"publickey-hostbound-v00@openssh.com")
            + b"\x01"
            + ssh_string(algorithm)
            + ssh_string(identity)
            + ssh_string(public_blob(host.with_suffix(".pub")))
        )
        + struct.pack(">I", 0)
    )


@final
class CaptureAgent:
    """A no-identity endpoint that captures a real master-forwarded binding."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.binding: bytes | None = None
        self._listener = socket.socket(socket.AF_UNIX)
        self._listener.bind(str(path))
        self._listener.listen()
        self._listener.settimeout(0.1)
        self._closed = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._closed:
            try:
                peer, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._handle, args=(peer,), daemon=True)
            thread.start()

    def _handle(self, peer: socket.socket) -> None:
        with peer:
            while not self._closed:
                try:
                    message = _read_packet(peer)
                except EOFError, OSError:
                    return
                if message.startswith(b"\x1b"):
                    try:
                        name, _ = read_string(message[1:])
                    except AssertionError, struct.error:
                        _send_packet(peer, b"\x05")
                        continue
                    if name == b"session-bind@openssh.com" and self.binding is None:
                        self.binding = message
                        _send_packet(peer, b"\x06")
                        continue
                if message == b"\x0b":
                    _send_packet(peer, b"\x0c\0\0\0\0")
                else:
                    _send_packet(peer, b"\x05")

    def close(self) -> None:
        self._closed = True
        self._listener.close()
        self._thread.join(timeout=2)
        _remove(self.path)


@final
class AgentRelay:
    """Replay one validated requester binding before piping each new agent connection."""

    def __init__(
        self,
        path: Path,
        target: Path,
        binding: bytes | None,
        *,
        fail_after_bind: bool = False,
    ) -> None:
        self.path = path
        self.target = target
        self.binding = binding
        self._listener = socket.socket(socket.AF_UNIX)
        self._closed = False
        self._threads: list[threading.Thread] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        try:
            self._listener.bind(str(path))
            self._listener.listen()
            self._listener.settimeout(0.1)
            if fail_after_bind:
                raise RuntimeError("injected relay failure")
            self._thread.start()
        except BaseException:
            self._listener.close()
            _remove(path)
            raise

    def _serve(self) -> None:
        while not self._closed:
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._handle, args=(client,), daemon=True)
            self._threads.append(thread)
            thread.start()

    def _handle(self, client: socket.socket) -> None:
        with client, socket.socket(socket.AF_UNIX) as target:
            try:
                target.connect(str(self.target))
                if self.binding is not None:
                    _send_packet(target, self.binding)
                    if _read_packet(target) != b"\x06":
                        return
                while not self._closed:
                    readable, _, _ = select.select((client, target), (), (), 0.1)
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        destination = target if source is client else client
                        destination.sendall(data)
            except EOFError, OSError:
                return

    def close(self) -> None:
        self._closed = True
        self._listener.close()
        self._thread.join(timeout=2)
        for thread in self._threads:
            thread.join(timeout=2)
        _remove(self.path)

    @property
    def stopped(self) -> bool:
        return not self._thread.is_alive() and not any(
            thread.is_alive() for thread in self._threads
        )


@dataclass
class JobAgent:
    name: str
    socket_path: Path
    relay_path: Path
    remote_path: Path
    provider_log: Path
    parent: socket.socket
    process: subprocess.Popen[bytes]
    relay: AgentRelay
    log: BinaryIO
    deadline_ms: int
    remaining_budget: int
    messages: list[dict[str, Json]] = field(default_factory=list)
    admitted_requests: set[str] = field(default_factory=set)
    thread: threading.Thread | None = None


@dataclass
class SessionLab:
    path: Path
    env: dict[str, str]
    processes: list[subprocess.Popen[bytes]]
    capture: CaptureAgent
    master_socket: Path
    jobs: dict[str, JobAgent] = field(default_factory=dict)
    configured_budgets: dict[str, int] = field(default_factory=dict)
    closed_jobs: set[str] = field(default_factory=set)
    closed_relay_paths: dict[str, Path] = field(default_factory=dict)
    _job_paths: dict[str, tuple[Path, Path, Path]] = field(default_factory=dict)
    _job_processes: dict[str, subprocess.Popen[bytes]] = field(default_factory=dict)
    _job_threads: dict[str, threading.Thread] = field(default_factory=dict)
    _job_relays: dict[str, AgentRelay] = field(default_factory=dict)
    _relay_failures: set[str] = field(default_factory=set)
    concurrent_jobs: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _intervals: dict[str, tuple[float, float]] = field(default_factory=dict)

    @property
    def outer_authentications(self) -> int:
        return (self.path / "sshd-r.log").read_text().count("Accepted publickey")

    @property
    def expected_context(self) -> dict[str, Json]:
        return {
            "user_hex": "6e7477",
            "key": self._fingerprint(self.path / "sk.pub"),
            "hosts": [
                self._fingerprint(self.path / "host-r.pub"),
                self._fingerprint(self.path / "host-d.pub"),
            ],
        }

    def configure_budget(self, job: str, budget: int) -> None:
        assert budget > 0
        assert job not in self.jobs
        self.configured_budgets[job] = budget

    def inject_relay_failure(self, job: str) -> None:
        assert job not in self.jobs
        self._relay_failures.add(job)

    def remaining_budget(self, job: str) -> int:
        found = self.jobs.get(job)
        if found is not None:
            return found.remaining_budget
        return self.configured_budgets.get(job, 1)

    def job_resources_stopped(self, job: str) -> bool:
        paths = self._job_paths.get(job)
        process = self._job_processes.get(job)
        thread = self._job_threads.get(job)
        relay = self._job_relays.get(job)
        return (
            paths is not None
            and all(not path.exists() for path in paths)
            and (process is None or process.poll() is not None)
            and (thread is None or not thread.is_alive())
            and (relay is None or relay.stopped)
        )

    def _fingerprint(self, path: Path) -> str:
        result = run(["/usr/bin/ssh-keygen", "-lf", str(path)], self.env)
        assert result.returncode == 0, result.stderr
        fields = result.stdout.split()
        assert len(fields) >= 2
        return fields[1]

    def job(self, name: str) -> JobAgent:
        """Return one isolated proof agent, creating its private relay when needed."""
        return self._job(name)

    def _job(
        self, name: str, *, binding: bytes | None = None, use_capture: bool = True
    ) -> JobAgent:
        with self._lock:
            found = self.jobs.get(name)
            if found is not None:
                return found
            assert self.capture.binding is not None
            agent_path = self.path / f"agent-{name}"
            relay_path = self.path / f"relay-{name}"
            remote_path = self.path / f"remote-{name}"
            parent, child = socket.socketpair()
            log = (self.path / f"agent-{name}.log").open("wb")
            self._job_paths[name] = (agent_path, relay_path, remote_path)
            agent_env = {
                **self.env,
                "SSH_AUTH_SOCK": str(agent_path),
                "SEAT_DUMMY_LOG": str(self.path / f"provider-{name}"),
            }
            command = [
                str(BUILD / "omarchy-seat-agent"),
                "-D",
                "-a",
                str(agent_path),
                "-P",
                str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so"),
                "-O",
                f"seat-fd={child.fileno()}",
            ]
            process: subprocess.Popen[bytes] | None = None
            relay: AgentRelay | None = None
            thread: threading.Thread | None = None
            try:
                process = subprocess.Popen(
                    command,
                    env=agent_env,
                    pass_fds=(child.fileno(),),
                    stdout=log,
                    stderr=log,
                )
                self.processes.append(process)
                self._job_processes[name] = process
                _close_socket(child)
                _wait_for_socket(agent_path, process, self.path / f"agent-{name}.log")
                selected = self.capture.binding if use_capture else binding
                relay = AgentRelay(
                    relay_path,
                    agent_path,
                    selected,
                    fail_after_bind=name in self._relay_failures,
                )
                self._job_relays[name] = relay
                job = JobAgent(
                    name,
                    agent_path,
                    relay_path,
                    remote_path,
                    Path(agent_env["SEAT_DUMMY_LOG"]),
                    parent,
                    process,
                    relay,
                    log,
                    int((time.monotonic() + 60) * 1000),
                    self.configured_budgets.get(name, 1),
                )
                thread = threading.Thread(
                    target=self._supervise, args=(job,), daemon=True
                )
                job.thread = thread
                self._job_threads[name] = thread
                thread.start()
                self.jobs[name] = job
                loaded = run(
                    [
                        "/usr/bin/ssh-add",
                        "-c",
                        "-t",
                        "600",
                        "-H",
                        str(self.path / "pins"),
                        "-h",
                        "r",
                        "-h",
                        f"r>{getpass.getuser()}@d",
                        "-S",
                        str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so"),
                        str(self.path / "sk"),
                    ],
                    agent_env,
                )
                assert loaded.returncode == 0, loaded.stderr
                registered = run(
                    [
                        "/usr/bin/ssh",
                        "-F",
                        str(self.path / "client"),
                        "-S",
                        str(self.master_socket),
                        "-O",
                        "forward",
                        "-R",
                        f"{remote_path}:{relay_path}",
                        "r",
                    ],
                    self.env,
                )
                assert registered.returncode == 0, registered.stderr
                return job
            except BaseException:
                self.jobs.pop(name, None)
                self._release_job_resources(
                    name, parent, child, process, relay, thread, log
                )
                raise

    def _release_job_resources(
        self,
        name: str,
        parent: socket.socket,
        child: socket.socket | None,
        process: subprocess.Popen[bytes] | None,
        relay: AgentRelay | None,
        thread: threading.Thread | None,
        log: BinaryIO,
    ) -> None:
        paths = self._job_paths[name]
        with ExitStack() as stack:
            stack.callback(_remove, paths[2])
            stack.callback(_remove, paths[1])
            stack.callback(_remove, paths[0])
            stack.callback(log.close)
            if thread is not None:
                stack.callback(thread.join, 2)
            if process is not None:
                stack.callback(_stop, process)
            stack.callback(_close_socket, parent)
            if relay is not None:
                stack.callback(relay.close)
            if child is not None:
                stack.callback(_close_socket, child)

    def _supervise(self, job: JobAgent) -> None:
        try:
            while True:
                message: dict[str, Json] = json.loads(_read_packet(job.parent))
                job.messages.append(message)
                request = message.get("request")
                assert isinstance(request, str)
                phase = message.get("phase")
                assert isinstance(phase, str)
                if phase == "failed":
                    continue
                if phase == "prepare" and request not in job.admitted_requests:
                    permitted = job.remaining_budget > 0
                    if permitted:
                        job.remaining_budget -= 1
                        job.admitted_requests.add(request)
                else:
                    permitted = request in job.admitted_requests
                reply: dict[str, Json] = {
                    "v": 1,
                    "request": request,
                    "decision": "allow" if permitted else "deny",
                    "deadline_ms": min(job.deadline_ms, int((time.monotonic() + 5) * 1000)) if phase == "pin" else job.deadline_ms,
                }
                _send_packet(
                    job.parent, json.dumps(reply, separators=(",", ":")).encode()
                )
        except AssertionError, EOFError, OSError, TypeError, ValueError:
            return

    def login(
        self, job: str, destination: str = "d", user: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        state = self._job(job)
        destination_user = getpass.getuser() if user is None else user
        inner = [
            "/usr/bin/ssh",
            "-F",
            str(self.path / "client"),
            "-o",
            "ForwardAgent=yes",
            "-o",
            f"IdentityAgent={state.remote_path}",
            "-i",
            str(self.path / "sk.pub"),
            "-l",
            destination_user,
            destination,
            "true",
        ]
        start = time.monotonic()
        result = run(
            [
                "/usr/bin/ssh",
                "-F",
                str(self.path / "client"),
                "-S",
                str(self.master_socket),
                "r",
                shlex.join(["env", f"SSH_AUTH_SOCK={state.remote_path}", *inner]),
            ],
            self.env,
        )
        end = time.monotonic()
        with self._lock:
            self._intervals[job] = (start, end)
            if len(self._intervals) > 1:
                first, second = tuple(self._intervals.values())[-2:]
                self.concurrent_jobs = first[0] < second[1] and second[0] < first[1]
        return result

    def provider_calls(self, job: str) -> int:
        found = self.jobs.get(job)
        if found is None or not found.provider_log.exists():
            return 0
        return len(found.provider_log.read_text().splitlines())

    def messages(self, job: str) -> list[dict[str, Json]]:
        found = self.jobs.get(job)
        return [] if found is None else list(found.messages)

    def probe(self, job: str, *, path: str = "positive") -> bytes:
        if job in self.closed_jobs:
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(1)
                try:
                    peer.connect(str(self.closed_relay_paths[job]))
                except OSError:
                    return b"\x05"
            return b"\x00"
        binding = self.capture.binding
        assert binding is not None
        state = self._job(
            job,
            binding=None if path == "missing" else binding,
            use_capture=path != "missing",
        )
        if path == "altered":
            state.relay.binding = binding[:-2] + bytes([binding[-1] ^ 1, binding[-2]])
        try:
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(5)
                peer.connect(str(state.relay_path))
                if path == "wrong-destination":
                    binding, session = _session_binding(
                        self.path / "host-r", b"wrong", forwarded=False
                    )
                    host = self.path / "host-r"
                    _send_packet(peer, binding)
                else:
                    binding, session = _session_binding(
                        self.path / "host-d",
                        b"destination",
                        forwarded=path == "extra-hop",
                    )
                    host = self.path / "host-d"
                    _send_packet(peer, binding)
                if _read_packet(peer) != b"\x06":
                    return b"\x05"
                if path == "extra-hop":
                    binding, session = _session_binding(
                        self.path / "host-r", b"extra", forwarded=False
                    )
                    _send_packet(peer, binding)
                    if _read_packet(peer) != b"\x06":
                        return b"\x05"
                    host = self.path / "host-r"
                _send_packet(peer, b"\x0b")
                _read_packet(peer)
                _send_packet(
                    peer,
                    _sign_request(
                        self.path,
                        "root" if path == "root" else getpass.getuser(),
                        session,
                        host,
                    ),
                )
                return _read_packet(peer)
        except EOFError, OSError:
            return b"\x05"

    def close_job(self, job: str) -> None:
        with self._lock:
            state = self.jobs.pop(job, None)
            self.closed_jobs.add(job)
        if state is None:
            return
        self.closed_relay_paths[job] = state.relay_path
        try:
            run(
                [
                    "/usr/bin/ssh",
                    "-F",
                    str(self.path / "client"),
                    "-S",
                    str(self.master_socket),
                    "-O",
                    "cancel",
                    "-R",
                    f"{state.remote_path}:{state.relay_path}",
                    "r",
                ],
                self.env,
            )
        except subprocess.TimeoutExpired:
            pass
        finally:
            self._release_job_resources(
                job,
                state.parent,
                None,
                state.process,
                state.relay,
                state.thread,
                state.log,
            )


@contextmanager
def create_session_lab(path: Path) -> Generator[SessionLab]:
    if os.environ.get("OMARCHY_SEAT_AGENT_LAB") != "1":
        pytest.skip("private agent integration runs with make test-seat-agent")
    assert (BUILD / "omarchy-seat-agent").is_file(), "build private agent first"
    path.mkdir(exist_ok=True)
    (path / ".nobackup").touch()
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(path),
        "USER": getpass.getuser(),
        "DISPLAY": "session-proof",
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_ASKPASS": str(path / "askpass"),
        "SSH_SK_HELPER": str(SOURCE / "ssh-sk-helper"),
        "SEAT_DUMMY_DELAY_US": "250000",
    }
    askpass = path / "askpass"
    askpass.write_text(
        '#!/bin/sh\ncase "$SSH_ASKPASS_PROMPT" in confirm) printf "yes\\n" ;; *) printf "1234\\n" ;; esac\n'
    )
    askpass.chmod(0o700)
    for name in ("host-r", "host-d", "outer"):
        made = run(
            [
                "/usr/bin/ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(path / name),
            ],
            env,
        )
        assert made.returncode == 0, made.stderr
    dummy = SOURCE / "regress/misc/sk-dummy/sk-dummy.so"
    made = run(
        [
            str(SOURCE / "ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            "-O",
            "verify-required",
            "-N",
            "",
            "-f",
            str(path / "sk"),
        ],
        env,
    )
    assert made.returncode == 0, made.stderr
    pins = ""
    config = (
        "Host *\n  LogLevel ERROR\n  BatchMode yes\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n  UserKnownHostsFile "
        + str(path / "pins")
        + "\n  GlobalKnownHostsFile /dev/null\n  ControlMaster no\n  ControlPath none\n  User "
        + getpass.getuser()
        + "\n  HostName 127.0.0.1\n"
    )
    processes: list[subprocess.Popen[bytes]] = []
    logs: list[BinaryIO] = []
    capture = CaptureAgent(path / "capture")
    master_socket = path / "master"
    lab: SessionLab | None = None
    try:
        for role, keys in (("r", ("outer",)), ("d", ("sk",))):
            port = free_port()
            (path / f"authorized-{role}").write_text(
                "".join((path / f"{key}.pub").read_text() for key in keys)
            )
            configuration = path / f"sshd-{role}.conf"
            configuration.write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {path / f'host-{role}'}\nAuthorizedKeysFile {path / f'authorized-{role}'}\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowAgentForwarding yes\nAllowStreamLocalForwarding yes\nStreamLocalBindUnlink yes\nPermitUserRC no\nLogLevel VERBOSE\n"
                + ("ForceCommand /bin/sleep 0.35\n" if role == "d" else "")
            )
            log_path = path / f"sshd-{role}.log"
            log = log_path.open("wb")
            logs.append(log)
            server = subprocess.Popen(
                ["/usr/bin/sshd", "-D", "-e", "-f", str(configuration)],
                env=env,
                stdout=log,
                stderr=log,
            )
            processes.append(server)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    pytest.fail(log_path.read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.01)
            pins += f"{role} {(path / f'host-{role}.pub').read_text()}"
            config += f"Host {role}\n  Port {port}\n  HostKeyAlias {role}\n"
        (path / "pins").write_text(pins)
        (path / "client").write_text(config)
        empty_log = (path / "empty.log").open("wb")
        logs.append(empty_log)
        empty = subprocess.Popen(
            ["/usr/bin/ssh-agent", "-D", "-a", str(path / "empty")],
            env=env,
            stdout=empty_log,
            stderr=empty_log,
        )
        processes.append(empty)
        _wait_for_socket(path / "empty", empty, path / "empty.log")
        master_log = (path / "master.log").open("wb")
        logs.append(master_log)
        master = subprocess.Popen(
            [
                "/usr/bin/ssh",
                "-F",
                str(path / "client"),
                "-M",
                "-N",
                "-S",
                str(master_socket),
                "-o",
                f"IdentityAgent={path / 'empty'}",
                "-o",
                f"ForwardAgent={capture.path}",
                "-i",
                str(path / "outer"),
                "r",
            ],
            env=env,
            stdout=master_log,
            stderr=master_log,
        )
        processes.append(master)
        _wait_for_socket(master_socket, master, path / "master.log")
        bootstrap = run(
            [
                "/usr/bin/ssh",
                "-F",
                str(path / "client"),
                "-S",
                str(master_socket),
                "-A",
                "r",
                "/usr/bin/ssh-add -l >/dev/null 2>&1 || true",
            ],
            env,
        )
        assert bootstrap.returncode == 0, bootstrap.stderr
        deadline = time.monotonic() + 5
        while capture.binding is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert capture.binding is not None, (path / "master.log").read_text()
        binding = capture.binding
        assert binding is not None
        fields = binding[1:]
        name, fields = read_string(fields)
        key, fields = read_string(fields)
        assert name == b"session-bind@openssh.com"
        assert key == public_blob(path / "host-r.pub")
        assert fields[-1:] == b"\x01"
        validator_log = (path / "validator.log").open("wb")
        logs.append(validator_log)
        validator = subprocess.Popen(
            ["/usr/bin/ssh-agent", "-D", "-a", str(path / "validator")],
            env=env,
            stdout=validator_log,
            stderr=validator_log,
        )
        processes.append(validator)
        _wait_for_socket(path / "validator", validator, path / "validator.log")
        with socket.socket(socket.AF_UNIX) as validator_socket:
            validator_socket.connect(str(path / "validator"))
            _send_packet(validator_socket, binding)
            assert _read_packet(validator_socket) == b"\x06"
        _stop(validator)
        _remove(path / "validator")
        lab = SessionLab(path, env, processes, capture, master_socket)
        yield lab
    finally:
        if lab is not None:
            for name in tuple(lab.jobs):
                lab.close_job(name)
        capture.close()
        for process in reversed(processes):
            _stop(process)
        for log in logs:
            log.close()
        assert all(process.poll() is not None for process in processes)
        assert not any(child.is_socket() for child in path.iterdir())
        assert not master_socket.exists()
