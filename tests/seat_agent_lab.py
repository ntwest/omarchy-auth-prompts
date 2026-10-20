"""Disposable localhost lab. No inherited desktop, key provider, or SSH config."""
from __future__ import annotations

import contextlib
import getpass
import json
import os
import shlex
import socket
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator

REPO = Path(__file__).resolve().parent.parent
BUILD = REPO / ".seat-agent-build/agent"
SOURCE = BUILD / "source"

type Json = str | int | float | bool | list[Json] | dict[str, Json] | None


def run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=15, check=False)


def exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def packet(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = sock.getsockname()
        return int(address[1])


@dataclass
class Lab:
    path: Path
    env: dict[str, str]
    parent: socket.socket
    processes: list[subprocess.Popen[bytes]] = field(default_factory=list)
    messages: list[dict[str, Json]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    deny_phase: str = ""
    wrong_id: bool = False
    lifetime: float = 600.0
    budget: int = 1
    phase_delay: float = 0.0
    send_delay: float = 0.0
    stall_phase: str = ""
    raw_reply: bytes | None = None
    reject_login: bool = False
    deadline: float = field(default_factory=lambda: time.monotonic() + 600.0)
    agent_start: str = ""
    agent_pid: int = 0
    thread: threading.Thread | None = None

    def supervise(self) -> None:
        try:
            while True:
                size = struct.unpack(">I", exact(self.parent, 4))[0]
                if size > 16384:
                    raise ValueError("oversize agent event")
                message: dict[str, Json] = json.loads(exact(self.parent, size))
                self.messages.append(message)
                phase = message["phase"]
                request = message["request"]
                if phase == "prepare" and len(self.messages) == 1 and self.lifetime != 600.0:
                    self.deadline = time.monotonic() + self.lifetime
                if phase == "finish" and self.phase_delay:
                    time.sleep(self.phase_delay)
                if phase == self.stall_phase:
                    time.sleep(2.5)
                permitted = (phase != self.deny_phase and time.monotonic() < self.deadline
                             and self.budget > 0 and message["agent_start"] == self.agent_start
                             and message["agent_pid"] == self.agent_pid)
                if phase == "finish" and permitted:
                    self.budget -= 1
                    if self.reject_login:
                        (self.path / "authorized-d").write_text("")
                reply = {"v": 1, "request": "wrong" if self.wrong_id else request,
                         "decision": "allow" if permitted else "deny", "deadline_ms": int(self.deadline * 1000)}
                with (self.path / "events").open("a") as events:
                    events.write(json.dumps({"event": message, "reply": reply, "expected_start": self.agent_start}) + "\n")
                if phase == "finish" and self.send_delay:
                    time.sleep(self.send_delay)
                packet(self.parent, self.raw_reply if self.raw_reply is not None else json.dumps(reply, separators=(",", ":")).encode())
        except (EOFError, ConnectionError, OSError):
            return
        except (KeyError, ValueError, TypeError) as exc:
            self.errors.append(str(exc))

    def login(self, *, destination: str = "d", user: str | None = None,
              key: str = "software", via: bool = True, extra_hop: bool = False) -> subprocess.CompletedProcess[str]:
        config = self.path / "client"
        identity = self.path / f"{key}.pub"
        command = ["/usr/bin/ssh", "-F", str(config), "-o", "ForwardAgent=no",
                   "-i", str(identity)]
        if user is not None:
            command += ["-l", user]
        command += [destination, "true"]
        if extra_hop:
            command = ["/usr/bin/ssh", "-F", str(config), "-o", "ForwardAgent=yes", "r", shlex.join(command)]
        if via:
            command = ["/usr/bin/ssh", "-F", str(config), "-o",
                       f"ForwardAgent={self.path / 'agent'}", "r", shlex.join(command)]
        return run(command, self.env)

    def load(self, key: str = "software", *, targets: tuple[str, ...] = ("d", "seat", "back")) -> None:
        args = ["/usr/bin/ssh-add", "-c", "-t", "600", "-H", str(self.path / "pins"), "-h", "r"]
        for target in targets:
            args += ["-h", f"r>{getpass.getuser()}@{target}"]
        if key == "sk":
            args += ["-S", str(SOURCE / "regress/misc/sk-dummy/sk-dummy.so")]
        args += [str(self.path / key)]
        done = run(args, self.env)
        assert done.returncode == 0, done.stderr


@contextlib.contextmanager
def create_lab(path: Path, *, dummy_delay: float = 0.0, dummy_no_pin: bool = False,
               notifier_delay: float = 0.0, confirm_delay: float = 0.0) -> Generator[Lab]:
    if os.environ.get("OMARCHY_SEAT_AGENT_LAB") != "1":
        pytest.skip("private agent integration runs with make test-seat-agent")
    assert (BUILD / "omarchy-seat-agent").is_file(), "build private agent first"
    path.mkdir(exist_ok=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(path), "USER": getpass.getuser(),
           "SSH_AUTH_SOCK": str(path / "agent"), "SSH_ASKPASS_REQUIRE": "force",
           "SSH_ASKPASS": str(path / "askpass"), "SSH_SK_HELPER": str(SOURCE / "ssh-sk-helper"),
           "SEAT_DUMMY_LOG": str(path / "sk-calls"), "SEAT_PROMPT_LOG": str(path / "prompts"),
           "SEAT_DUMMY_DELAY_US": str(int(dummy_delay * 1000000)),
           "SEAT_NOTIFIER_DELAY": str(notifier_delay), "SEAT_CONFIRM_DELAY": str(confirm_delay)}
    if dummy_no_pin:
        env["SEAT_DUMMY_NO_PIN"] = "1"
    askpass = path / "askpass"
    askpass.write_text('#!/bin/sh\nprintf "%s %s\\n" "$SSH_SEAT_REQUEST" "$SSH_ASKPASS_PROMPT" >> "$SEAT_PROMPT_LOG"\ncase "$SSH_ASKPASS_PROMPT" in confirm) sleep "$SEAT_CONFIRM_DELAY"; printf "yes\\n" ;; none) trap "" TERM; sleep "$SEAT_NOTIFIER_DELAY" ;; *) printf "1234\\n" ;; esac\n')
    askpass.chmod(0o700)
    for name in ("host-r", "host-d", "outer", "software"):
        done = run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path / name)], env)
        assert done.returncode == 0, done.stderr
    dummy = SOURCE / "regress/misc/sk-dummy/sk-dummy.so"
    done = run([str(SOURCE / "ssh-keygen"), "-q", "-t", "ed25519-sk", "-w", str(dummy),
                "-O", "verify-required", "-N", "", "-f", str(path / "sk")], env)
    assert done.returncode == 0, done.stderr
    parent, child = socket.socketpair()
    lab = Lab(path, env, parent)
    forwarded = tempfile.TemporaryDirectory(prefix="seat-forward-")
    log = (path / "agent.log").open("wb")
    try:
        agent = subprocess.Popen([str(BUILD / "omarchy-seat-agent"), "-D", "-a", str(path / "agent"),
                                  "-P", str(dummy), "-O", f"seat-fd={child.fileno()}"],
                                 env=env, pass_fds=(child.fileno(),), stdout=log, stderr=log)
        lab.processes.append(agent)
        lab.agent_pid = agent.pid
        # Linux starttime is field 22 after the process's parenthesized comm.
        lab.agent_start = Path(f"/proc/{agent.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        child.close()
        lab.thread = threading.Thread(target=lab.supervise, daemon=True)
        lab.thread.start()
        deadline = time.monotonic() + 5
        while not (path / "agent").exists() and agent.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert agent.poll() is None, (path / "agent.log").read_text()
        pins = ""
        config = "Host *\n  LogLevel DEBUG3\n  BatchMode yes\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n"
        config += f"  UserKnownHostsFile {path / 'pins'}\n  GlobalKnownHostsFile /dev/null\n  ControlMaster no\n  ControlPath none\n"
        config += f"  User {getpass.getuser()}\n  HostName 127.0.0.1\n"
        for role in ("r", "d"):
            port = free_port()
            auth = path / f"authorized-{role}"
            names = ("outer", "software", "sk") if role == "r" else ("software", "sk")
            auth.write_text("".join((path / f"{name}.pub").read_text() for name in names))
            server = path / f"sshd-{role}.conf"
            server.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {path / f'host-{role}'}\n"
                              f"AuthorizedKeysFile {auth}\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
                              f"KbdInteractiveAuthentication no\nAllowAgentForwarding yes\nAgentSocketPath shared:{forwarded.name}\nPermitUserRC no\nLogLevel DEBUG1\n")
            server_log = (path / f"sshd-{role}.log").open("wb")
            process = subprocess.Popen(["/usr/bin/sshd", "-D", "-e", "-f", str(server)],
                                       env=env, stdout=server_log, stderr=server_log)
            lab.processes.append(process)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    pytest.fail((path / f"sshd-{role}.log").read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.01)
            alias = "r" if role == "r" else "d seat"
            pins += f"{','.join((alias + (' back' if role == 'r' else '')).split())} {(path / f'host-{role}.pub').read_text()}"
            config += f"Host {alias}\n  Port {port}\n  HostKeyAlias {role}\n"
            if role == "r":
                config += f"  IdentityFile {path / 'outer'}\n"
                config += f"Host back\n  Port {port}\n  HostKeyAlias r\n"
            server_log.close()
        (path / "pins").write_text(pins)
        (path / "client").write_text(config)
        yield lab
        assert not lab.errors, lab.errors
    finally:
        child.close()
        for process in reversed(lab.processes):
            if process.poll() is None:
                process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
            if process.poll() is None:
                process.kill()
                process.wait()
        parent.close()
        if lab.thread is not None:
            lab.thread.join(timeout=2)
        log.close()
        forwarded.cleanup()
