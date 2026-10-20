"""One private agent and transport per finite job, with a strictly validated callback channel."""

from __future__ import annotations

import json
import os
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import procs
import settings
from seat_context import ContextStore, PromptContext
from seat_policy import JobPolicy, Json, quote_command

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType

MAX_FRAME = 16384
PHASES = frozenset(
    ("prepare", "confirm", "touch", "pin", "finish", "completed", "failed")
)


@dataclass(frozen=True)
class AgentEvent:
    job: str
    request: str
    agent_pid: int
    agent_start: int
    phase: str
    user_hex: str
    key: str
    hosts: tuple[str, str]

    def encode(self) -> bytes:
        return json.dumps(
            {
                "v": 1,
                "job": self.job,
                "request": self.request,
                "agent_pid": self.agent_pid,
                "agent_start": str(self.agent_start),
                "phase": self.phase,
                "context": {
                    "user_hex": self.user_hex,
                    "key": self.key,
                    "hosts": list(self.hosts),
                },
            },
            separators=(",", ":"),
        ).encode()


def decode_event(raw: bytes) -> AgentEvent:
    if not 0 < len(raw) <= MAX_FRAME or b"\0" in raw:
        raise ValueError("invalid callback size or NUL")
    value: Json = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {
        "v",
        "job",
        "request",
        "agent_pid",
        "agent_start",
        "phase",
        "context",
    }:
        raise ValueError("invalid callback fields")
    if type(value["v"]) is not int or value["v"] != 1:
        raise ValueError("unsupported callback version")
    job, request, pid, start, phase, context = (
        value[k]
        for k in ("job", "request", "agent_pid", "agent_start", "phase", "context")
    )
    if (
        not isinstance(job, str)
        or not re.fullmatch("[0-9a-f]{32}", job)
        or not isinstance(request, str)
        or not re.fullmatch("[0-9a-f]{32}", request)
    ):
        raise ValueError("invalid callback identifiers")
    if (
        type(pid) is not int
        or not 0 < pid <= 2**31 - 1
        or not isinstance(start, str)
        or not re.fullmatch("[1-9][0-9]{0,19}", start)
    ):
        raise ValueError("invalid callback process identity")
    if (
        not isinstance(phase, str)
        or phase not in PHASES
        or not isinstance(context, dict)
        or set(context) != {"user_hex", "key", "hosts"}
    ):
        raise ValueError("invalid callback phase or context")
    user, key, hosts = context["user_hex"], context["key"], context["hosts"]
    if (
        not isinstance(user, str)
        or re.fullmatch("(?:[0-9a-f]{2}){1,256}", user) is None
        or not isinstance(key, str)
        or len(key) > 128
        or not isinstance(hosts, list)
        or len(hosts) != 2
        or not isinstance(hosts[0], str)
        or not isinstance(hosts[1], str)
    ):
        raise ValueError("invalid callback authentication context")
    event = AgentEvent(
        job, request, pid, int(start), phase, user, key, (hosts[0], hosts[1])
    )
    if event.encode() != raw:
        raise ValueError("callback is not one complete canonical frame")
    return event


def _callback_lost(channel: socket.socket) -> bool:
    try:
        return channel.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


class AdmissionHooks(Protocol):
    def phase(self, context: PromptContext, phase: str) -> bool: ...
    def terminal(self, context: PromptContext, success: bool) -> None: ...
    def cancel(self) -> None: ...


class DenyHooks:
    """Until the shared turn and lock adapter is installed, no key access is admitted."""

    def phase(self, context: PromptContext, phase: str) -> bool:
        return False

    def terminal(self, context: PromptContext, success: bool) -> None:
        return None

    def cancel(self) -> None:
        return None


class HookSession:
    def __init__(
        self,
        policy: JobPolicy,
        agent_pid: int,
        agent_start: int,
        store: ContextStore,
        hooks: AdmissionHooks | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self.policy: JobPolicy = policy
        self.agent_pid: int = agent_pid
        self.agent_start: int = agent_start
        self.store: ContextStore = store
        self.hooks: AdmissionHooks = hooks or DenyHooks()
        self.cancelled: Callable[[], bool] = cancelled or (lambda: False)
        self.token: str | None = None
        self.active: AgentEvent | None = None
        self.context: PromptContext | None = None
        self.seen: set[str] = set()
        self.remaining: int = policy.signatures
        self.denied: bool = False

    def receive(self, raw: bytes, *, now: float | None = None) -> bytes | None:
        event = decode_event(raw)
        if event.agent_pid != self.agent_pid or event.agent_start != self.agent_start:
            raise ValueError("callback process does not match spawned agent")
        if self.token is not None and self.token != event.job:
            raise ValueError("callback changed agent job token")
        if (
            event.key != self.policy.key.fingerprint
            or event.user_hex != "6e7477"
            or event.hosts[0] != self.policy.requester.fingerprint
        ):
            raise ValueError("callback authentication context is outside policy")
        destination = next(
            (
                pin
                for pin in self.policy.destinations
                if pin.user == "ntw" and pin.host.fingerprint == event.hosts[1]
            ),
            None,
        )
        if destination is None:
            raise ValueError("callback destination is outside policy")
        if self.active is None:
            if event.phase != "prepare" or event.request in self.seen:
                raise ValueError("callback replay or missing prepare")
            self.token = event.job
            self.seen.add(event.request)
            self.active = event
            self.denied = False
            self.context = PromptContext(
                self.policy.job_id,
                event.request,
                self.agent_pid,
                self.agent_start,
                self.policy.seat.name,
                self.policy.requester.name,
                destination.user,
                destination.host.name,
                self.policy.key.label,
                self.policy.description,
                self.policy.deadline,
                self.remaining,
            )
            self.store.set(self.context)
        else:
            previous = self.active
            if (
                event.request != previous.request
                or event.job != previous.job
                or event.hosts != previous.hosts
                or event.key != previous.key
                or event.user_hex != previous.user_hex
            ):
                raise ValueError("callback changed immutable request context")
            if event.phase in ("completed", "failed"):
                if event.phase == "completed" and (
                    previous.phase != "finish" or self.denied
                ):
                    raise ValueError("completion without candidate-signature admission")
                context = self.context
                if context is None:
                    raise ValueError("missing terminal context")
                self.hooks.terminal(context, event.phase == "completed")
                self.store.clear()
                self.context = None
                self.active = None
                return None
            transitions: dict[str, set[str]] = {
                "prepare": {"confirm"},
                "confirm": {"touch", "finish"},
                "touch": {"pin", "finish"},
                "pin": {"touch"},
                "finish": set(),
            }
            if event.phase not in transitions[previous.phase] or self.denied:
                raise ValueError("callback replay or invalid phase transition")
            self.active = event
        context = self.context
        if context is None:
            raise ValueError("missing request context")
        started = time.monotonic()
        current = started if now is None else now
        allowed = (
            current < self.policy.deadline
            and self.remaining > 0
            and not self.cancelled()
        )
        if allowed:
            allowed = self.hooks.phase(context, event.phase)
            allowed = (
                allowed
                and not self.cancelled()
                and current + time.monotonic() - started < self.policy.deadline
            )
        if allowed and event.phase == "finish":
            self.remaining -= 1
        self.denied = not allowed
        return json.dumps(
            {
                "v": 1,
                "request": event.request,
                "decision": "allow" if allowed else "deny",
                "deadline_ms": int(self.policy.deadline * 1000),
            },
            separators=(",", ":"),
        ).encode()

    def close(self) -> None:
        """Call only after agent cleanup/death, or after its post-cleanup callback EOF."""
        self.hooks.cancel()
        self.store.clear()
        self.active = None
        self.context = None


class Transport(Protocol):
    def start(
        self,
        policy: JobPolicy,
        command: list[str],
        agent_socket: Path,
        runtime: Path,
        env: Mapping[str, str],
    ) -> subprocess.Popen[bytes]: ...


@dataclass(frozen=True)
class OwnedProcess:
    process: subprocess.Popen[bytes]
    start: int

    @classmethod
    def record(cls, process: subprocess.Popen[bytes]) -> OwnedProcess:
        entry = procs.stat(process.pid)
        if entry is None or os.getpgid(process.pid) != process.pid:
            raise RuntimeError("child must start a private process group")
        return cls(process, entry.start)

    def exited(self) -> bool:
        # WNOWAIT keeps the leader reserved until its entire owned group is cancelled.
        return (
            os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is not None
        )

    def signal(self, sig: int) -> None:
        entry = procs.stat(self.process.pid)
        if entry is not None and entry.start == self.start:
            try:
                if os.getpgid(entry.pid) == entry.pid:
                    os.killpg(entry.pid, sig)
            except ProcessLookupError:
                return

    def stop(self) -> int:
        self.signal(signal.SIGTERM)
        until = time.monotonic() + 0.2
        while time.monotonic() < until and not self.exited():
            time.sleep(0.01)
        # Never reap the leader before group cleanup: a zombie reserves its PID/group identity.
        self.signal(signal.SIGKILL)
        return self.process.wait(timeout=2)


class SeatSupervisor:
    def __init__(
        self, transport: Transport | None = None, hooks: AdmissionHooks | None = None
    ) -> None:
        self.transport: Transport | None = transport
        self.hooks: AdmissionHooks = hooks or DenyHooks()
        self.cancelled: bool = False

    def cancel(self) -> None:
        self.cancelled = True

    def run(self, policy: JobPolicy, command: list[str]) -> int:
        if threading.current_thread() is not threading.main_thread():
            return self._run(policy, command)

        def signalled(number: int, frame: FrameType | None) -> None:
            self.cancel()

        previous = {
            sig: signal.getsignal(sig)
            for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        }
        try:
            for sig in previous:
                signal.signal(sig, signalled)
            return self._run(policy, command)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    def _run(self, policy: JobPolicy, command: list[str]) -> int:
        quote_command(command)
        transport = self.transport
        if transport is None:
            raise RuntimeError(
                "delegated SSH transport is unavailable; no agent or key was started"
            )
        agent_tool, add_tool, askpass = (
            settings.tool("seat-agent"),
            settings.tool("seat-ssh-add"),
            settings.tool("seat-askpass"),
        )
        if agent_tool is None or add_tool is None or askpass is None:
            raise RuntimeError(
                "isolated seat agent, key loader and askpass tools are required"
            )
        if time.monotonic() >= policy.deadline or self.cancelled:
            return 124
        handle = policy.key.validate_handle()
        root = settings.runtime_dir()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = root.lstat()
        if (
            not stat.S_ISDIR(mode.st_mode)
            or mode.st_uid != os.getuid()
            or mode.st_mode & 0o077
        ):
            raise RuntimeError(
                "seat runtime directory must be private and owned by this user"
            )
        (root / ".nobackup").touch()
        with tempfile.TemporaryDirectory(prefix="seat-", dir=root) as temporary:
            runtime = Path(temporary)
            (runtime / ".nobackup").touch()
            return self._run_private(
                policy,
                command,
                transport,
                runtime,
                agent_tool,
                add_tool,
                askpass,
                handle,
            )

    def _run_private(
        self,
        policy: JobPolicy,
        command: list[str],
        transport: Transport,
        runtime: Path,
        agent_tool: str,
        add_tool: str,
        askpass: str,
        handle: bytes,
    ) -> int:
        store = ContextStore(Path(askpass))
        agent_socket = runtime / "agent"
        context_socket = runtime / "context"
        env = dict(os.environ)
        for name in (
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "SSH_SK_PROVIDER",
            "SSH_SK_HELPER",
            "SSH_SEAT_REQUEST",
        ):
            env.pop(name, None)
        env.update(
            SSH_AUTH_SOCK=str(agent_socket),
            SSH_ASKPASS=askpass,
            SSH_ASKPASS_REQUIRE="force",
            SSH_SEAT_CONTEXT=str(context_socket),
            DISPLAY="seat",
        )
        handle_path = runtime / "key-handle"
        handle_path.write_bytes(handle)
        handle_path.chmod(0o600)
        pins = runtime / "known_hosts"
        pins.write_text(
            "".join(
                f"{host.id} {host.public_key}\n"
                for host in dict.fromkeys(
                    (policy.requester, *(pin.host for pin in policy.destinations))
                )
            )
        )
        pins.chmod(0o600)
        owned: list[OwnedProcess] = []
        session: HookSession | None = None
        parent, child = socket.socketpair()
        listener = socket.socket(socket.AF_UNIX)
        selector = selectors.DefaultSelector()
        try:
            listener.bind(str(context_socket))
            context_socket.chmod(0o600)
            listener.listen(4)
            agent = subprocess.Popen(
                [
                    agent_tool,
                    "-D",
                    "-a",
                    str(agent_socket),
                    "-P",
                    "",
                    "-O",
                    f"seat-fd={child.fileno()}",
                ],
                env=env,
                pass_fds=(child.fileno(),),
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            identity = OwnedProcess.record(agent)
            owned.append(identity)
            child.close()
            session = HookSession(
                policy,
                agent.pid,
                identity.start,
                store,
                self.hooks,
                lambda: self.cancelled,
            )
            startup_deadline = min(policy.deadline, time.monotonic() + 5)
            while not agent_socket.exists():
                if (
                    identity.exited()
                    or self.cancelled
                    or time.monotonic() >= startup_deadline
                ):
                    raise RuntimeError("private seat agent failed to become ready")
                if _callback_lost(parent):
                    raise RuntimeError(
                        "private seat agent callback disconnected at startup"
                    )
                time.sleep(0.01)
            constraints = ["-h", policy.requester.id]
            for pin in policy.destinations:
                constraints += ["-h", f"{policy.requester.id}>{pin.user}@{pin.host.id}"]
            loader = subprocess.Popen(
                [
                    add_tool,
                    "-c",
                    "-t",
                    str(max(1, int(policy.deadline - time.monotonic()))),
                    "-H",
                    str(pins),
                    *constraints,
                    str(handle_path),
                ],
                env=env,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            loading = OwnedProcess.record(loader)
            owned.append(loading)
            while True:
                if _callback_lost(parent):
                    raise RuntimeError(
                        "private seat agent callback disconnected while loading key"
                    )
                if (
                    self.cancelled
                    or time.monotonic() >= policy.deadline
                    or identity.exited()
                ):
                    return 124
                if loading.exited():
                    break
                time.sleep(0.01)
            # Reap a short-lived loader only after cancelling its group.
            loading.signal(signal.SIGKILL)
            if loader.wait() != 0:
                raise RuntimeError(
                    "configured SK handle could not be loaded into private agent"
                )
            owned.remove(loading)
            remote = OwnedProcess.record(
                transport.start(policy, command, agent_socket, runtime, env)
            )
            owned.append(remote)
            selector.register(parent, selectors.EVENT_READ, "hook")
            selector.register(listener, selectors.EVENT_READ, "context")
            parent.setblocking(False)
            buffered = bytearray()
            frame_deadline: float | None = None
            while True:
                if self.cancelled or time.monotonic() >= policy.deadline:
                    return 124
                if frame_deadline is not None and time.monotonic() >= frame_deadline:
                    raise RuntimeError("private seat agent callback stalled")
                if identity.exited():
                    raise RuntimeError("private seat agent exited")
                if remote.exited():
                    result = os.waitid(
                        os.P_PID,
                        remote.process.pid,
                        os.WEXITED | os.WNOHANG | os.WNOWAIT,
                    )
                    if result is None:
                        return 1
                    return (
                        result.si_status
                        if result.si_code == os.CLD_EXITED
                        else 128 + result.si_status
                    )
                for selected, _ in selector.select(
                    min(0.05, max(0, policy.deadline - time.monotonic()))
                ):
                    if selected.data == "context":
                        connection, _ = listener.accept()
                        with connection:
                            store.serve(
                                connection,
                                deadline=policy.deadline,
                                cancelled=lambda: (
                                    self.cancelled or _callback_lost(parent)
                                ),
                            )
                        continue
                    data = parent.recv(MAX_FRAME + 4)
                    if not data:
                        raise RuntimeError("private seat agent callback disconnected")
                    if not buffered:
                        frame_deadline = time.monotonic() + 2.0
                    buffered.extend(data)
                    while len(buffered) >= 4:
                        size = struct.unpack(">I", buffered[:4])[0]
                        if not 0 < size <= MAX_FRAME:
                            raise ValueError("invalid callback frame length")
                        if len(buffered) < size + 4:
                            break
                        raw = bytes(buffered[4 : 4 + size])
                        del buffered[: size + 4]
                        frame_deadline = time.monotonic() + 2.0 if buffered else None
                        reply = session.receive(raw)
                        if reply is not None:
                            parent.settimeout(0.2)
                            parent.sendall(struct.pack(">I", len(reply)) + reply)
                            parent.setblocking(False)
        finally:
            # Stop job/key loader first; kill agent and notifier descendants before releasing turn.
            for process in reversed(owned):
                process.stop()
            if session is not None:
                session.close()
            else:
                self.hooks.cancel()
            selector.close()
            parent.close()
            child.close()
            listener.close()
