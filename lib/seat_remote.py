"""Pinned two-connection transport and the matching public-only remote job helper."""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

import settings
from diagnostics import DiagnosticRelay, emit
from seat_policy import Json, quote_command
from seat_profiles import (
    RemoteProfile,
    config_path,
    private_file,
    remote_argv,
    require_socket,
    unique_object,
)
from seat_supervisor import OuterTurn, OwnedProcess

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType

    from seat_policy import JobPolicy

PROTOCOL = "ssh-seat-remote/1"
MAX_BOOTSTRAP = 262144
# This process becomes SSH without changing PID/start. Nothing can authenticate before admission.
EXEC_BARRIER = "import os,sys,json; fd=int(sys.argv[1]); ok=os.read(fd,1); os.close(fd); ok == b'1' or sys.exit(125); argv=json.loads(sys.argv[2]); os.execve(argv[0],argv,os.environ)"


def capability() -> str:
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256(PROTOCOL.encode())
    for name in ("seat_remote.py", "seat_profiles.py", "seat_policy.py", "settings.py", "diagnostics.py", "seat_supervisor.py", "waiting.py"):
        digest.update(name.encode() + b"\0" + (root / name).read_bytes())
    digest.update((root.parent / "bin/ssh-seat-remote").read_bytes())
    return PROTOCOL + ":" + digest.hexdigest()


def frame(payload: bytes) -> bytes:
    if not 0 < len(payload) <= MAX_BOOTSTRAP:
        raise ValueError("invalid bootstrap size")
    return struct.pack(">I", len(payload)) + payload


def readiness(token: str) -> bytes:
    return frame(json.dumps({"v": 1, "capability": capability(), "ready": token}, separators=(",", ":")).encode())


def bootstrap_request(profile: RemoteProfile, command: list[str], token: str, *, setup: bool, expected_capability: str | None = None) -> bytes:
    quote_command(command)
    return frame(json.dumps({"v": 1, "capability": expected_capability if expected_capability is not None else capability(), "token": token, "setup": setup, "profile": profile.encode().decode(), "command": command}, separators=(",", ":")).encode())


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


def bootstrap() -> int:
    deadline = time.monotonic() + 10
    size = struct.unpack(">I", _read(0, 4, deadline))[0]
    if not 0 < size <= MAX_BOOTSTRAP:
        raise ValueError("invalid bootstrap frame size")
    data: Json = json.loads(_read(0, size, deadline), object_pairs_hook=unique_object)
    if not isinstance(data, dict) or set(data) != {"v", "capability", "token", "setup", "profile", "command"} or type(data["v"]) is not int or data["v"] != 1 or data["capability"] != capability():
        raise ValueError("remote helper capability mismatch")
    token, setup, raw_profile, words = (data[name] for name in ("token", "setup", "profile", "command"))
    if not isinstance(token, str) or re.fullmatch("[0-9a-f]{32}", token) is None or type(setup) is not bool or not isinstance(raw_profile, str) or not isinstance(words, list) or not all(isinstance(word, str) for word in words):
        raise ValueError("invalid bootstrap arguments")
    command = [word for word in words if isinstance(word, str)]
    quote_command(command)
    profile = RemoteProfile.decode(raw_profile.encode())
    with tempfile.TemporaryDirectory(prefix="ssh-seat-") as temporary:
        runtime = Path(temporary)
        runtime.chmod(0o700)
        (runtime / ".nobackup").touch()
        profile.write(runtime)
        if not setup:
            require_socket(os.environ.get("SSH_AUTH_SOCK", ""))
        os.write(1, readiness(token))
        deadline = time.monotonic() + profile.lifetime
        if _read(0, 1, deadline) != b"1":
            raise ValueError("invalid command barrier")
        if setup:
            return 0
        env = dict(os.environ)
        for name in ("SSH_SEAT_REQUEST", "SSH_SEAT_CONTEXT", "SSH_AGENT_PID", "SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_ASKPASS", "DISPLAY"):
            env.pop(name, None)
        env.pop("RSYNC_OLD_ARGS", None)
        env.update(SSH_SEAT_PROFILE=str(runtime / "profile"), SSH_ASKPASS_REQUIRE="never", RSYNC_PROTECT_ARGS="1")
        env["PATH"] = str(Path(__file__).resolve().parent.parent / "bin") + ":/usr/bin:/bin"
        child = subprocess.Popen(command, env=env, start_new_session=True, stdin=subprocess.DEVNULL)
        try:
            while True:
                state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if state is not None:
                    return state.si_status if state.si_code == os.CLD_EXITED else 128 + state.si_status
                if time.monotonic() >= deadline:
                    return 124
                if select.select([0], [], [], 0.05)[0] and os.read(0, 1) == b"":
                    return 125
        finally:
            _stop_child(child)


def main(args: list[str]) -> int:
    try:
        if args == ["--seat-bootstrap"]:
            def disconnected(number: int, current: FrameType | None) -> None:
                raise InterruptedError("remote job disconnected")

            previous = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
            try:
                for sig in previous:
                    signal.signal(sig, disconnected)
                return bootstrap()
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
        for name in ("SSH_SEAT_REQUEST", "SSH_SEAT_CONTEXT", "SSH_AGENT_PID", "SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_ASKPASS", "DISPLAY"):
            env.pop(name, None)
        env["SSH_ASKPASS_REQUIRE"] = "never"
        env["SSH_SK_HELPER"] = "/usr/bin/false"
        os.execve(argv[0], argv, env)
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        emit(f"ssh-seat-remote: {error}")
        return 1


class EmptyAgent:
    """A private agent endpoint that can never offer or sign an identity."""

    def __init__(self, path: Path) -> None:
        self.path: Path = path
        self.listener: socket.socket = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        path.chmod(0o600)
        self.listener.listen(4)
        self.listener.settimeout(0.05)
        self.done: threading.Event = threading.Event()
        self.thread: threading.Thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.done.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(0.1)
                try:
                    while not self.done.is_set():
                        header = connection.recv(4, socket.MSG_WAITALL)
                        if len(header) != 4:
                            break
                        size = struct.unpack(">I", header)[0]
                        if not 0 < size <= 16384:
                            break
                        packet = connection.recv(size, socket.MSG_WAITALL)
                        if len(packet) != size:
                            break
                        reply = b"\x0c\0\0\0\0" if packet == b"\x0b" else b"\x05"
                        connection.sendall(frame(reply))
                except (OSError, ValueError):
                    continue

    def close(self) -> None:
        self.done.set()
        self.listener.close()
        self.thread.join(timeout=0.3)
        self.path.unlink(missing_ok=True)


def _exchange(child: subprocess.Popen[bytes], outgoing: bytes, expected: bytes, interrupted: Callable[[], bool]) -> None:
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
        reads, writes, _ = select.select([read_fd] if len(received) < len(expected) else [], [write_fd] if sent < len(outgoing) else [], [], 0.02)
        if writes:
            sent += os.write(write_fd, outgoing[sent:])
        if reads:
            raw = os.read(read_fd, len(expected) - len(received))
            if not raw:
                raise RuntimeError("remote helper disconnected before authenticated readiness")
            received.extend(raw)
            if not expected.startswith(received):
                raise RuntimeError("remote helper readiness/capability mismatch")
    os.set_blocking(write_fd, True)
    os.set_blocking(read_fd, True)



class SeatTransport:
    def __init__(self) -> None:
        self.diagnostics: DiagnosticRelay | None = None

    def check(self) -> None:
        if self.diagnostics is not None:
            self.diagnostics.check()

    def close(self) -> None:
        if self.diagnostics is not None:
            self.diagnostics.close()
            self.diagnostics = None

    def start(self, policy: JobPolicy, command: list[str], agent_socket: Path, runtime: Path,
              env: Mapping[str, str], cancelled: Callable[[], bool]) -> subprocess.Popen[bytes]:
        ssh, helper = settings.tool("seat-ssh"), settings.tool("seat-remote")
        if ssh is None or helper is None:
            raise RuntimeError("isolated SSH and remote helper tools are required")
        empty = EmptyAgent(runtime / "outer-empty")
        try:
            pins = runtime / "outer-hosts"
            pins.write_text(f"{policy.requester.id} {policy.requester.public_key}\n")
            pins.chmod(0o600)
            config = runtime / "outer-config"
            config.write_text(f"Host *\n  HostName {policy.requester.address}\n  Port {policy.requester.port}\n  HostKeyAlias {policy.requester.id}\n  User ntw\n  IdentityFile {config_path(runtime / 'key-handle')}\n  IdentityAgent {config_path(empty.path)}\n  IdentitiesOnly yes\n  PreferredAuthentications publickey\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  ControlMaster no\n  ControlPath none\n  ControlPersist no\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {config_path(pins)}\n  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n  VerifyHostKeyDNS no\n  RequestTTY no\n  PermitLocalCommand no\n  ProxyCommand none\n  ProxyJump none\n  ConnectTimeout 10\n")
            config.chmod(0o600)
            outer_env = dict(env)
            for name in ("SSH_SEAT_REQUEST", "SSH_SEAT_CONTEXT", "SSH_AUTH_SOCK", "SSH_AGENT_PID"):
                outer_env.pop(name, None)
            for setup in (True, False):
                if cancelled() or time.monotonic() >= policy.deadline:
                    raise InterruptedError("job cancelled before outer authentication")
                argv = [ssh, "-F", str(config), "-o", "ForwardAgent=no" if setup else f"ForwardAgent={agent_socket}", "--", policy.requester.id, quote_command([helper, "--seat-bootstrap"])]
                process = self._connection(policy, argv, outer_env, RemoteProfile.for_job(policy), command, setup=setup, cancelled=cancelled)
                if not setup:
                    return process
            raise RuntimeError("missing job transport")
        finally:
            empty.close()

    def _connection(self, policy: JobPolicy, argv: list[str], env: Mapping[str, str], profile: RemoteProfile,
                    command: list[str], *, setup: bool, cancelled: Callable[[], bool]) -> subprocess.Popen[bytes]:
        read_fd, write_fd = os.pipe()
        process: subprocess.Popen[bytes] | None = None
        owned: OwnedProcess | None = None
        outer: OuterTurn | None = None
        relay: DiagnosticRelay | None = None
        try:
            process = subprocess.Popen(["/usr/bin/python3", "-I", "-c", EXEC_BARRIER, str(read_fd), json.dumps(argv)], env=env, pass_fds=(read_fd,), start_new_session=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            owned = OwnedProcess.record(process)
            if process.stderr is None:
                raise RuntimeError("outer diagnostic pipe is missing")
            relay = DiagnosticRelay(process.stderr.fileno())
            process.stderr.close()
            diagnostic = relay

            def interrupted() -> bool:
                diagnostic.check()
                return cancelled()

            outer = OuterTurn(policy, process.pid, owned.start)
            if not outer.admit(interrupted):
                raise InterruptedError("outer queue admission refused")
            os.write(write_fd, b"1")
            os.close(write_fd)
            write_fd = -1
            admitted_turn = outer
            token = os.urandom(16).hex()
            _exchange(process, bootstrap_request(profile, command, token, setup=setup), readiness(token), lambda: admitted_turn.interrupted(interrupted) or time.monotonic() >= policy.deadline)
            # The remote cannot run onward work until the outer turn has been released.
            outer.close()
            outer = None
            if cancelled() or time.monotonic() >= policy.deadline:
                raise InterruptedError("job cancelled at authenticated readiness")
            if process.stdin is None:
                raise RuntimeError("outer command barrier is missing")
            process.stdin.write(b"1")
            process.stdin.flush()
            if setup:
                while not owned.exited():
                    if interrupted() or time.monotonic() >= policy.deadline:
                        raise InterruptedError("setup cancelled")
                    time.sleep(0.01)
                result = owned.stop()
                process.stdin.close()
                if process.stdout is not None:
                    process.stdout.close()
                owned = None
                if result != 0:
                    raise RuntimeError("remote helper setup failed")
            else:
                if process.stdout is None:
                    raise RuntimeError("outer output pipe is missing")
                relay.check()
                self.diagnostics = relay
                relay = None
                owned = None  # Supervisor now owns the still-unreaped process group.
            return process
        finally:
            os.close(read_fd)
            if write_fd != -1:
                os.close(write_fd)
            if owned is not None:
                owned.stop()
                if process is not None:
                    for stream in (process.stdin, process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
            if relay is not None:
                relay.close()
            if outer is not None:
                outer.close()
