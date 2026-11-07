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
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import events
import notices
import procs
import settings
import waiting
from seat_context import (
    ContextStore,
    OuterContext,
    PromptContext,
    delegated_identity,
    outer_identity,
    prompt_ui_ready,
    reply_fifo,
)
from seat_policy import JobPolicy, Json, quote_command
from seat_request_details import RemoteRequestDetails
from turns import LockTimeout, TurnList, ready, wait_turn

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType

MAX_FRAME = 16384
OUTPUT_RELAY = """import os, sys
source = int(sys.argv[1])
try:
    while data := os.read(source, 65536):
        offset = 0
        while offset < len(data):
            offset += os.write(1, data[offset:])
except OSError:
    sys.exit(1)
"""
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


LOCK_FLAGS = ("locked", "requested", "pending", "sessionLocked", "secure")


def seat_unlocked() -> bool:
    """Installed lock IPC contract: unknown state is a refusal, never an unlocked seat."""
    tool = settings.tool("omarchy-shell")
    if tool is None:
        return False
    try:
        result = subprocess.run(
            [tool, "lock", "status"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=0.2,
            check=False,
        )
        if result.returncode != 0 or len(result.stdout) > 16384:
            return False

        def unique(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
            fields: dict[str, Json] = {}
            for key, item in pairs:
                if key in fields:
                    raise ValueError("duplicate lock status field")
                fields[key] = item
            return fields

        value: Json = json.loads(result.stdout, object_pairs_hook=unique)
        return isinstance(value, dict) and all(
            value.get(flag) is False for flag in LOCK_FLAGS
        )
    except OSError, ValueError, subprocess.TimeoutExpired:
        return False


def close_prompt(identity: str) -> None:
    """Called after notifier/agent cleanup, while still holding the shared turn."""
    fifo = reply_fifo(identity)
    try:
        mode = fifo.lstat()
    except FileNotFoundError:
        mode = None
    if (
        mode is not None
        and stat.S_ISFIFO(mode.st_mode)
        and mode.st_uid == os.getuid()
        and not mode.st_mode & 0o077
    ):
        fifo.unlink()
    tool = settings.tool("omarchy-shell")
    if tool is not None:
        try:
            subprocess.run(
                [
                    tool,
                    "shell",
                    "summon",
                    "ntw.ssh-askpass",
                    json.dumps(
                        {
                            "action": "close",
                            "requestKey": reply_fifo(identity).name.removeprefix("r."),
                        }
                    ),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=0.2,
                check=False,
            )
        except OSError, subprocess.TimeoutExpired:
            # IPC loss is already cancellation; a disconnected shell cannot acknowledge hiding.
            return


class SeatHooks:
    """A v1 SSH turn whose live owner is the private agent, through terminal cleanup."""

    def __init__(self) -> None:
        self.turns: TurnList = TurnList(lock_wait=0.1)
        self.context: PromptContext | None = None
        self.seq: int | None = None
        self.stopped: bool = False
        self.external_cancel: Callable[[], bool] = lambda: False
        self.pin_seen: bool = False
        self.cleanup_runtime: Path | None = None

    def bind(self, cancelled: Callable[[], bool]) -> None:
        self.external_cancel = cancelled

    def interrupted(self) -> bool:
        context = self.context
        if (
            self.stopped
            or not seat_unlocked()
            or (
                context is not None
                and (
                    time.monotonic() >= context.deadline
                    or not procs.alive(context.agent_pid, context.agent_start)
                )
            )
        ):
            self.stopped = True
        if self.seq is not None:
            entry = self.turns.get(self.seq)
            if entry is None or entry.get("cancel_requested", False):
                self.stopped = True
        return self.stopped or self.external_cancel()

    def phase(self, context: PromptContext, phase: str) -> bool:
        try:
            if (
                self.interrupted()
                or time.monotonic() >= context.deadline
                or not procs.alive(context.agent_pid, context.agent_start)
            ):
                return False
            if phase != "prepare":
                if phase == "pin":
                    self.pin_seen = True
                return self.context == context and self.seq is not None
            if (
                self.context is not None
                or self.seq is not None
                or not prompt_ui_ready()
            ):
                return False
            owner = procs.stat(os.getpid())
            if owner is None:
                return False
            self.context = context
            if self.cleanup_runtime is not None:
                # Publish before admission: the independent guardian can close the
                # exact card even if another queue reader prunes a dead owner.
                marker = self.cleanup_runtime / ("request-" + context.request_id)
                descriptor = os.open(
                    marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
                )
                os.close(descriptor)
            context_record = asdict(context)
            context_record.pop("remote_details", None)
            entry = self.turns.register(
                "ssh",
                context.agent_pid,
                context.label(),
                context.requester,
                requesting_machine=context.requester,
                seat_context=json.dumps(context_record, separators=(",", ":")),
                expected_start=context.agent_start,
                cleanup_owner=(owner.pid, owner.start),
            )
            self.seq = entry["seq"]
            token = notices.new_token()
            if not self.turns.update(self.seq, token=token):
                return False
            outcome, _ = waiting.wait_for_turn(
                self.turns,
                self.seq,
                token=token,
                click=[
                    str(Path(__file__).resolve().parent.parent / "bin/auth-turn"),
                    "cancel",
                    "--seq",
                    str(self.seq),
                    "--start",
                    str(context.agent_start),
                ],
                timeout=min(
                    120.0,
                    settings.seconds("turn_timeout"),
                    max(0.0, context.deadline - time.monotonic()),
                ),
                line=lambda verdict: notices.gate_line(context.label(), verdict),
                ready=ready,
                wait_turn=wait_turn,
                cancelled=self.interrupted,
            )
            if outcome != "turn":
                self.stopped = True
            return outcome == "turn" and not self.interrupted()
        except OSError, LockTimeout, ValueError:
            self.stopped = True
            return False

    def terminal(self, context: PromptContext, success: bool) -> None:
        if self.context is None and self.seq is None:
            return
        if self.context != context:
            raise ValueError("terminal context does not own the turn")
        if not success and self.pin_seen and not self.interrupted():
            events.event(
                "ssh-seat-failed",
                "SSH signing failed after PIN entry",
                context.label(),
                context.requester,
                detail="Retry requires a new confirmation. Check the PIN before trying again.",
                context_max=1800,
            )
        self._release()

    def _release(self) -> None:
        if self.context is not None:
            close_prompt(delegated_identity(self.context))
        if self.seq is not None:
            self.turns.remove(self.seq)
        self.seq = None
        if self.context is not None and self.cleanup_runtime is not None:
            (self.cleanup_runtime / ("request-" + self.context.request_id)).unlink(
                missing_ok=True
            )
        self.context = None
        self.pin_seen = False

    def cancel(self) -> None:
        self.stopped = True
        self._release()


class OuterTurn:
    """Admit a blocked outer SSH process; caller releases after authenticated readiness.

    Caller MUST keep the process behind its exec barrier until admit returns True, and
    kill its owned process group before close on failure. No watchdog owns this turn.
    """

    def __init__(self, policy: JobPolicy, pid: int, start: int) -> None:
        self.context: OuterContext = OuterContext(
            pid,
            start,
            policy.seat.name,
            "ntw",
            policy.requester.name,
            policy.key.label,
            policy.seat.name,
            policy.job_id,
            policy.deadline,
            policy.description,
        )
        self.turns: TurnList = TurnList(lock_wait=0.1)
        self.seq: int | None = None
        self.stopped: bool = False

    def interrupted(self, cancelled: Callable[[], bool]) -> bool:
        ctx = self.context
        if (
            self.stopped
            or cancelled()
            or time.monotonic() >= ctx.deadline
            or not procs.alive(ctx.pid, ctx.start)
            or not seat_unlocked()
        ):
            self.stopped = True
        if self.seq is not None:
            entry = self.turns.get(self.seq)
            if entry is None or entry.get("cancel_requested", False):
                self.stopped = True
        return self.stopped

    def admit(self, cancelled: Callable[[], bool]) -> bool:
        ctx = self.context
        try:
            if (
                self.seq is not None
                or self.interrupted(cancelled)
                or not prompt_ui_ready()
            ):
                return False
            owner = procs.stat(os.getpid())
            if owner is None:
                return False
            entry = self.turns.register(
                "ssh",
                ctx.pid,
                ctx.label(),
                ctx.requester,
                requesting_machine=ctx.requester,
                outer_context=json.dumps(asdict(ctx), separators=(",", ":")),
                outer_job=ctx.job_id,
                destination=f"{ctx.user}@{ctx.destination}",
                expected_start=ctx.start,
                cleanup_owner=(owner.pid, owner.start),
            )
            self.seq = entry["seq"]
            outcome, _ = waiting.wait_for_turn(
                self.turns,
                self.seq,
                token=notices.new_token(),
                click=[
                    str(Path(__file__).resolve().parent.parent / "bin/auth-turn"),
                    "cancel",
                    "--seq",
                    str(self.seq),
                    "--start",
                    str(ctx.start),
                ],
                timeout=min(120.0, max(0.0, ctx.deadline - time.monotonic())),
                line=lambda verdict: notices.gate_line(ctx.label(), verdict),
                ready=ready,
                wait_turn=wait_turn,
                cancelled=lambda: self.interrupted(cancelled),
            )
            return outcome == "turn" and not self.interrupted(cancelled)
        except OSError, LockTimeout, ValueError:
            self.stopped = True
            return False

    def close(self) -> None:
        if self.seq is not None:
            close_prompt(
                outer_identity(
                    self.context.job_id, self.context.pid, self.context.start
                )
            )
        if self.seq is not None:
            self.turns.remove(self.seq)
        self.seq = None
        self.stopped = True


class HookSession:
    def __init__(
        self,
        policy: JobPolicy,
        agent_pid: int,
        agent_start: int,
        store: ContextStore,
        hooks: AdmissionHooks | None = None,
        cancelled: Callable[[], bool] | None = None,
        request_details: Callable[[], RemoteRequestDetails | None] | None = None,
    ) -> None:
        self.policy: JobPolicy = policy
        self.agent_pid: int = agent_pid
        self.agent_start: int = agent_start
        self.store: ContextStore = store
        self.hooks: AdmissionHooks = hooks or DenyHooks()
        self.cancelled: Callable[[], bool] = cancelled or (lambda: False)
        self.request_details: Callable[[], RemoteRequestDetails | None] | None = (
            request_details
        )
        self.token: str | None = None
        self.active: AgentEvent | None = None
        self.context: PromptContext | None = None
        self.seen: set[str] = set()
        self.remaining: int = policy.signatures
        self.denied: bool = False
        self.pending_terminal: tuple[PromptContext, bool] | None = None

    def receive(self, raw: bytes, *, now: float | None = None) -> bytes | None:
        if self.pending_terminal is not None:
            raise ValueError("terminal acknowledgement is pending")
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
            details = self._request_details()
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
                details,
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
                terminal_allowed = (
                    event.phase == "completed"
                    and not self.cancelled()
                    and time.monotonic() < context.deadline
                    and self.store.admission("completed")
                    and self.hooks.phase(context, "completed")
                    and not self.cancelled()
                    and time.monotonic() < context.deadline
                    and self.store.admission("completed")
                )
                if event.phase == "completed":
                    self.pending_terminal = (context, terminal_allowed)
                    return json.dumps(
                        {
                            "v": 1,
                            "request": event.request,
                            "decision": "allow" if terminal_allowed else "deny",
                            "deadline_ms": int(context.deadline * 1000),
                        },
                        separators=(",", ":"),
                    ).encode()
                self.hooks.terminal(context, False)
                self.store.clear()
                self.context = None
                self.active = None
                return None
            transitions: dict[str, set[str]] = {
                "prepare": {"confirm"},
                "confirm": {"pin", "touch", "finish"},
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
        self.store.phase = event.phase
        if allowed:
            allowed = self.store.admission(event.phase)
        if allowed:
            allowed = self.hooks.phase(context, event.phase)
            allowed = (
                allowed
                and self.store.admission(event.phase)
                and not self.cancelled()
                and current + time.monotonic() - started < self.policy.deadline
            )
        if (
            allowed
            and event.phase == "prepare"
            and self.policy.key.public_key.startswith("sk-")
        ):
            seq = self.hooks.seq if isinstance(self.hooks, SeatHooks) else 1
            if seq is None:
                allowed = False
            else:
                self.store.begin_pin(seq)
        if not allowed and self.store.handoff is not None:
            self.store.handoff.cancel()
        reply_deadline = self.policy.deadline
        if event.phase == "pin" and self.store.handoff is not None:
            reply_deadline = self.store.handoff.deadline
        if allowed and event.phase == "finish":
            self.remaining -= 1
        self.denied = not allowed
        return json.dumps(
            {
                "v": 1,
                "request": event.request,
                "decision": "allow" if allowed else "deny",
                "deadline_ms": int(reply_deadline * 1000),
            },
            separators=(",", ":"),
        ).encode()

    def _request_details(self) -> str:
        provider = self.request_details
        if provider is None:
            return ""
        try:
            details = provider()
        except OSError, RuntimeError, ValueError:
            return ""
        return "" if details is None else details.encode()

    def acknowledged(self) -> None:
        """Release the turn only after the terminal reply has reached the agent pipe."""
        if self.pending_terminal is None:
            return
        context, allowed = self.pending_terminal
        self.hooks.terminal(context, allowed)
        self.store.clear()
        self.context = None
        self.active = None
        self.pending_terminal = None

    def close(self) -> None:
        """Call only after agent cleanup/death, or after its post-cleanup callback EOF."""
        self.hooks.cancel()
        self.store.clear()
        self.active = None
        self.context = None


class Transport(Protocol):
    def check(self) -> None: ...
    def close(self) -> None: ...

    def start(
        self,
        policy: JobPolicy,
        command: list[str],
        agent_socket: Path,
        runtime: Path,
        env: Mapping[str, str],
        cancelled: Callable[[], bool],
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

    def _interrupted(self) -> bool:
        return self.cancelled or (
            isinstance(self.hooks, SeatHooks) and self.hooks.interrupted()
        )

    def cancel(self) -> None:
        self.cancelled = True

    def run(self, policy: JobPolicy, command: list[str]) -> int:
        # Import locally: the transport uses OwnedProcess, while the guardian uses
        # the prompt cleanup API. Unit-only transports keep their direct test seam.
        from seat_job_runtime import run_guarded
        from seat_remote import SeatTransport

        if isinstance(self.transport, SeatTransport):
            if threading.current_thread() is not threading.main_thread():
                raise RuntimeError("guarded jobs must start on the main thread")
            return run_guarded(
                policy,
                lambda runtime: self._run(policy, command, runtime),
                self.transport.session_alive,
                self._interrupted,
            )
        return self._run_signalled(policy, command)

    def _run_signalled(self, policy: JobPolicy, command: list[str]) -> int:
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

    def _run(
        self, policy: JobPolicy, command: list[str], guarded_runtime: Path | None = None
    ) -> int:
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
        if time.monotonic() >= policy.deadline or self._interrupted():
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
        if guarded_runtime is not None:
            return self._run_private(
                policy,
                command,
                transport,
                guarded_runtime,
                agent_tool,
                add_tool,
                askpass,
                handle,
            )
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
        remote_owner: OwnedProcess | None = None
        output_owner: OwnedProcess | None = None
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

            def unavailable() -> bool:
                transport.check()
                return (
                    self.cancelled
                    or _callback_lost(parent)
                    or identity.exited()
                    or (remote_owner is not None and remote_owner.exited())
                )

            if isinstance(self.hooks, SeatHooks):
                self.hooks.cleanup_runtime = runtime
                self.hooks.bind(unavailable)

            def reported_details() -> RemoteRequestDetails | None:
                value = getattr(transport, "request_details", None)
                return value if isinstance(value, RemoteRequestDetails) else None

            session = HookSession(
                policy,
                agent.pid,
                identity.start,
                store,
                self.hooks,
                self._interrupted,
                reported_details,
            )
            startup_deadline = min(policy.deadline, time.monotonic() + 5)
            while not agent_socket.exists():
                if (
                    identity.exited()
                    or self._interrupted()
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
                    self._interrupted()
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
            try:
                started = transport.start(
                    policy,
                    command,
                    agent_socket,
                    runtime,
                    env,
                    lambda: (
                        self._interrupted()
                        or _callback_lost(parent)
                        or identity.exited()
                        or time.monotonic() >= policy.deadline
                    ),
                )
            except InterruptedError:
                if _callback_lost(parent):
                    raise RuntimeError(
                        "private seat agent callback disconnected during transport startup"
                    ) from None
                if identity.exited():
                    raise RuntimeError(
                        "private seat agent exited during transport startup"
                    ) from None
                return 124
            remote = OwnedProcess.record(started)
            owned.append(remote)
            remote_owner = remote
            if remote.process.stdout is not None:
                output_fd = remote.process.stdout.fileno()
                relay = subprocess.Popen(
                    ["/usr/bin/python3", "-I", "-c", OUTPUT_RELAY, str(output_fd)],
                    env=env,
                    pass_fds=(output_fd,),
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                )
                output_owner = OwnedProcess.record(relay)
                owned.append(output_owner)
                remote.process.stdout.close()
            selector.register(parent, selectors.EVENT_READ, "hook")
            selector.register(listener, selectors.EVENT_READ, "context")
            parent.setblocking(False)
            buffered = bytearray()
            frame_deadline: float | None = None
            while True:
                transport.check()
                if store.handoff is not None:
                    store.handoff.admitted()  # Expire and wipe unconsumed bytes even without a reader.
                # Sample interruption before exit status: the remote may finish during a check.
                interrupted = self._interrupted()
                if self.cancelled or time.monotonic() >= policy.deadline:
                    return 124
                if frame_deadline is not None and time.monotonic() >= frame_deadline:
                    raise RuntimeError("private seat agent callback stalled")
                if identity.exited():
                    raise RuntimeError("private seat agent exited")
                if _callback_lost(parent):
                    raise RuntimeError("private seat agent callback disconnected")
                # A hook poll can latch agent death as interruption. Report that loss
                # above before treating an independent hook refusal as cancellation.
                if isinstance(self.hooks, SeatHooks) and self.hooks.stopped:
                    return 124
                remote_done = remote.exited()
                output_done = output_owner is None or output_owner.exited()
                if output_owner is not None and output_done:
                    output_result = os.waitid(
                        os.P_PID,
                        output_owner.process.pid,
                        os.WEXITED | os.WNOHANG | os.WNOWAIT,
                    )
                    if output_result is not None and (
                        output_result.si_code != os.CLD_EXITED
                        or output_result.si_status != 0
                    ):
                        raise RuntimeError("job output relay failed")
                if remote_done and output_done:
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
                # A completed remote interrupts pending prompt admission, but its remaining
                # output still belongs to the job. Keep other cancellation/deadline checks live.
                if interrupted and not remote_done:
                    return 124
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
                                    self._interrupted() or _callback_lost(parent)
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
                            try:
                                parent.sendall(struct.pack(">I", len(reply)) + reply)
                            except OSError as error:
                                raise RuntimeError(
                                    "private seat agent callback disconnected during reply"
                                ) from error
                            parent.setblocking(False)
                            session.acknowledged()
        finally:
            # Every cleanup runs even if a dead session refuses its final RPC.
            # Kill all process groups before closing cards and releasing the turn.
            with ExitStack() as cleanup:
                cleanup.callback(listener.close)
                cleanup.callback(child.close)
                cleanup.callback(parent.close)
                cleanup.callback(selector.close)
                if remote_owner is not None:
                    for stream in (
                        remote_owner.process.stdin,
                        remote_owner.process.stdout,
                    ):
                        if stream is not None:
                            cleanup.callback(stream.close)
                cleanup.callback(
                    session.close if session is not None else self.hooks.cancel
                )
                cleanup.callback(transport.close)
                for process in owned:
                    cleanup.callback(process.stop)
