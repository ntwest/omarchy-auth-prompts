"""Immutable prompt context exposed only to the agent's live direct askpass children."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import select
import socket
import stat
import struct
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import procs
import settings
from seat_pin import MAX_PIN, PinHandoff, PinState, wipe
from textutil import clean

PIN_IO_TIMEOUT = 1.0

if TYPE_CHECKING:
    from collections.abc import Callable

    from seat_policy import Json


@dataclass(frozen=True)
class PromptContext:
    job_id: str
    request_id: str
    agent_pid: int
    agent_start: int
    seat: str
    requester: str
    user: str
    destination: str
    key: str
    description: str
    deadline: float
    signatures_remaining: int
    remote_details: str = ""

    def label(self) -> str:
        expires = time.strftime(
            "%Y-%m-%d %H:%M:%S %Z",
            time.localtime(time.time() + self.deadline - time.monotonic()),
        )
        return (
            f"{self.requester} → {self.user}@{self.destination} · Key: {self.key} · "
            f"Seat: {self.seat} · Job: {self.job_id} · Expires: {expires} · "
            f"Submitted description: {self.description}"
        )


@dataclass(frozen=True)
class OuterContext:
    """Local launch association, distinct from delegated agent request identifiers."""

    pid: int
    start: int
    requester: str
    user: str
    destination: str
    key: str
    seat: str
    job_id: str
    deadline: float
    description: str

    def label(self) -> str:
        expires = time.strftime(
            "%Y-%m-%d %H:%M:%S %Z",
            time.localtime(time.time() + self.deadline - time.monotonic()),
        )
        return (
            f"{self.requester} → {self.user}@{self.destination} · Key: {self.key} · "
            f"Seat: {self.seat} · Job: {self.job_id} · Expires: {expires} · "
            f"Submitted description: {self.description}"
        )


def reply_fifo(identity: str) -> Path:
    """Request-owned answer FIFO; only askpass reads its bytes, cleanup only unlinks it."""
    token = hashlib.sha256(identity.encode()).hexdigest()[:12]
    return settings.runtime_dir() / "ssh-askpass" / f"r.{token}"


def outer_identity(job_id: str, pid: int, start: int) -> str:
    return f"outer:{job_id}:{pid}:{start}"


def delegated_identity(context: PromptContext) -> str:
    return f"seat:{context.job_id}:{context.request_id}"


def prompt_ui_ready() -> bool:
    tool = settings.tool("omarchy-shell")
    if tool is None:
        return False
    try:
        result = subprocess.run(
            [tool, "ssh-askpass-seat", "status"],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=0.2,
            check=False,
        )
        return (
            result.returncode == 0
            and result.stdout.strip()
            == '{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}'
        )
    except OSError, ValueError, subprocess.TimeoutExpired:
        return False


def lookup_context(request: str, path: str) -> PromptContext | None:
    """Authenticate the supervisor socket and consume only complete, bounded context."""
    if not re.fullmatch("[0-9a-f]{32}", request) or not path.startswith("/"):
        return None
    me = procs.stat(os.getpid())
    agent = procs.stat(me.ppid) if me is not None else None
    if agent is None:
        return None
    until = time.monotonic() + 0.2
    try:
        mode = Path(path).lstat()
        if (
            not stat.S_ISSOCK(mode.st_mode)
            or mode.st_uid != os.getuid()
            or mode.st_mode & 0o077
        ):
            return None
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(0.2)
            connection.connect(path)
            peer, uid, _ = struct.unpack(
                "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if peer != agent.ppid or uid != os.getuid():
                return None
            connection.setblocking(False)
            raw = json.dumps(
                {"v": 1, "request": request}, separators=(",", ":")
            ).encode()
            _send(connection, struct.pack(">I", len(raw)) + raw, until, lambda: False)
            size = struct.unpack(">I", _exact(connection, 4, until, lambda: False))[0]
            if not 1 <= size <= 8192:
                return None
            value: Json = json.loads(_exact(connection, size, until, lambda: False))
        required = set(PromptContext.__dataclass_fields__) - {"remote_details"}
        if not isinstance(value, dict) or set(value) not in (
            required,
            required | {"remote_details"},
        ):
            return None
        strings: list[str] = []
        for field in (
            "job_id",
            "request_id",
            "seat",
            "requester",
            "user",
            "destination",
            "key",
            "description",
        ):
            item = value[field]
            if not isinstance(item, str) or not item or item != clean(item, 4096):
                return None
            strings.append(item)
        pid, start, deadline, remaining = (
            value[field]
            for field in (
                "agent_pid",
                "agent_start",
                "deadline",
                "signatures_remaining",
            )
        )
        if (
            type(pid) is not int
            or type(start) is not int
            or type(remaining) is not int
            or type(deadline) not in (float, int)
            or not isinstance(deadline, (float, int))
            or not math.isfinite(deadline)
            or deadline <= time.monotonic()
            or pid != agent.pid
            or start != agent.start
            or remaining <= 0
            or strings[1] != request
            or strings[4] != "ntw"
            or re.fullmatch("[0-9a-f]{32}", strings[0]) is None
        ):
            return None
        details = value.get("remote_details", "")
        return PromptContext(
            strings[0],
            strings[1],
            pid,
            start,
            strings[2],
            strings[3],
            strings[4],
            strings[5],
            strings[6],
            strings[7],
            float(deadline),
            remaining,
            details if isinstance(details, str) else "",
        )
    except OSError, ValueError, EOFError, struct.error:
        return None


class ContextStore:
    def __init__(self, askpass: Path | None = None) -> None:
        self.askpass: Path = (
            askpass
            or Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"
        )
        self._current: PromptContext | None = None
        self.handoff: PinHandoff | None = None
        self.phase: str = ""

    def set(self, context: PromptContext) -> None:
        self.clear()
        self._current = context

    def begin_pin(self, seq: int) -> None:
        if self._current is None or self.handoff is not None:
            raise ValueError("missing or repeated PIN request")
        self.handoff = PinHandoff(self._current, seq)

    def admission(self, phase: str) -> bool:
        bank = self.handoff
        if bank is None:
            return True
        if phase == "pin":
            return bank.state is PinState.READY and time.monotonic() < bank.deadline
        if phase in ("touch", "finish", "completed"):
            return bank.admitted()
        return bank.state is PinState.EMPTY

    def clear(self) -> None:
        if self.handoff is not None:
            self.handoff.cancel()
        self.handoff = None
        self.phase = ""
        self._current = None

    def lookup(
        self, peer_pid: int, peer_start: int, request_id: str
    ) -> PromptContext | None:
        context = self._current
        if (
            context is None
            or request_id != context.request_id
            or time.monotonic() >= context.deadline
        ):
            return None
        child = procs.stat(peer_pid)
        parent = procs.stat(context.agent_pid)
        if (
            child is None
            or parent is None
            or child.state == "Z"
            or parent.state == "Z"
            or child.start != peer_start
            or parent.start != context.agent_start
            or child.ppid != parent.pid
            or procs.uid(peer_pid) != os.getuid()
            or procs.uid(parent.pid) != os.getuid()
        ):
            return None
        # A live direct child must run the configured askpass and carry this agent's request.
        argv = procs.cmdline(peer_pid)
        if (
            str(self.askpass) not in argv[:4]
            or procs.environ_value(peer_pid, "SSH_SEAT_REQUEST") != request_id
        ):
            return None
        return context

    def serve(
        self,
        connection: socket.socket,
        *,
        deadline: float | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        """Identity comes only from kernel peer credentials; clients send a request ID only."""
        started = time.monotonic()
        until = min(started + 0.2, deadline) if deadline is not None else started + 0.2
        stopped = cancelled or (lambda: False)
        connection.setblocking(False)
        try:
            peer_pid, peer_uid, _ = struct.unpack(
                "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if peer_uid != os.getuid():
                return
            size = struct.unpack(">I", _exact(connection, 4, until, stopped))[0]
            if not 1 <= size <= 256:
                return
            raw = _exact(connection, size, until, stopped)
            value: Json = json.loads(raw)
            if not isinstance(value, dict):
                return
            if set(value) == {"v", "request", "operation", "seq"}:
                if (
                    raw
                    != json.dumps(
                        {
                            name: value[name]
                            for name in ("v", "request", "operation", "seq")
                        },
                        separators=(",", ":"),
                    ).encode()
                ):
                    return
                pin_until = (
                    min(started + PIN_IO_TIMEOUT, deadline)
                    if deadline is not None
                    else started + PIN_IO_TIMEOUT
                )
                self._pin_operation(connection, value, peer_pid, pin_until, stopped)
                return
            if set(value) != {"v", "request"}:
                return
            request = value.get("request")
            if (
                type(value.get("v")) is not int
                or value.get("v") != 1
                or not isinstance(request, str)
                or not re.fullmatch("[0-9a-f]{32}", request)
            ):
                return
            if (
                raw
                != json.dumps(
                    {"v": 1, "request": request}, separators=(",", ":")
                ).encode()
            ):
                return
            peer = procs.stat(peer_pid)
            context = (
                None if peer is None else self.lookup(peer_pid, peer.start, request)
            )
            response_value: object = None if context is None else asdict(context)
            response = json.dumps(response_value, separators=(",", ":")).encode()
            if len(response) > 8192 and isinstance(response_value, dict):
                response_value.pop("remote_details", None)
                response = json.dumps(response_value, separators=(",", ":")).encode()
            if len(response) > 8192:
                return
            _send(
                connection, struct.pack(">I", len(response)) + response, until, stopped
            )
        except OSError, EOFError, ValueError, struct.error:
            return

    def _canonical_peer(self, pid: int) -> bool:
        """Match the kernel executable and exact script invocation, never an argv substring."""
        try:
            executable = (Path(procs.PROC) / str(pid) / "exe").resolve(strict=True)
            configured = self.askpass.resolve(strict=True)
            argv = procs.cmdline(pid)
            with configured.open("rb") as stream:
                first = stream.readline(256)
            if first.startswith(b"#!"):
                interpreter = first[2:].decode("ascii").strip().split()
                if not interpreter or not interpreter[0].startswith("/"):
                    return False
                expected = [*interpreter, str(self.askpass)]
                return (
                    executable == Path(interpreter[0]).resolve(strict=True)
                    and argv[: len(expected)] == expected
                )
            return (
                executable == configured and bool(argv) and argv[0] == str(self.askpass)
            )
        except OSError, ValueError:
            return False

    def _pin_operation(
        self,
        connection: socket.socket,
        value: dict[str, Json],
        pid: int,
        until: float,
        stopped: Callable[[], bool],
    ) -> None:
        request, operation, seq = (
            value.get("request"),
            value.get("operation"),
            value.get("seq"),
        )
        bank = self.handoff
        peer = procs.stat(pid)
        if (
            type(value.get("v")) is not int
            or value.get("v") != 1
            or not isinstance(request, str)
            or type(seq) is not int
            or bank is None
            or seq != bank.seq
            or peer is None
            or self.lookup(pid, peer.start, request) is None
            or not self._canonical_peer(pid)
        ):
            return
        # Authenticate every operation before touching the bank, including cancellation.
        until = min(until, bank.deadline)
        if stopped():
            bank.cancel()
            return
        if operation == "offer" and self.phase == "confirm":
            size = struct.unpack(">I", _exact(connection, 4, until, stopped))[0]
            if not 0 < size <= MAX_PIN:
                bank.cancel()
                return
            pin = _secret_exact(connection, size, until, stopped)
            try:
                if stopped() or self.lookup(pid, peer.start, request) is None:
                    bank.cancel()
                    return
                bank.offer(pin, pid, peer.start)
                _send(connection, b"1", until, stopped)
            finally:
                wipe(pin)
        elif operation == "claim" and self.phase == "pin":
            pin = bank.claim(pid, peer.start)
            try:
                until = min(until, bank.deadline)
                _send(connection, struct.pack(">I", len(pin)), until, stopped)
                _send(connection, pin, until, stopped)
                if _exact(connection, 1, until, stopped) != b"1" or stopped():
                    raise ValueError("PIN delivery cancelled")
                bank.delivered()
                _send(connection, b"1", until, stopped)
            except OSError, EOFError, ValueError:
                bank.cancel()
                raise
            finally:
                wipe(pin)
        elif operation == "cancel":
            bank.cancel()


def pin_exchange(
    context: PromptContext, path: str, seq: int, pin: bytearray | None = None
) -> bytearray | None:
    """Raw PIN frames on the authenticated context socket; metadata contains no secret."""
    result = bytearray()
    until = min(context.deadline, time.monotonic() + PIN_IO_TIMEOUT)
    try:
        mode = Path(path).lstat()
        agent = procs.stat(context.agent_pid)
        if (
            agent is None
            or agent.start != context.agent_start
            or not stat.S_ISSOCK(mode.st_mode)
            or mode.st_uid != os.getuid()
            or mode.st_mode & 0o077
        ):
            return None
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(PIN_IO_TIMEOUT)
            connection.connect(path)
            peer, uid, _ = struct.unpack(
                "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if peer != agent.ppid or uid != os.getuid():
                return None
            connection.setblocking(False)
            raw = json.dumps(
                {
                    "v": 1,
                    "request": context.request_id,
                    "operation": "claim" if pin is None else "offer",
                    "seq": seq,
                },
                separators=(",", ":"),
            ).encode()
            _send(connection, struct.pack(">I", len(raw)) + raw, until, lambda: False)
            if pin is not None:
                if not 0 < len(pin) <= MAX_PIN or 0 in pin:
                    return None
                _send(connection, struct.pack(">I", len(pin)), until, lambda: False)
                _send(connection, pin, until, lambda: False)
            else:
                size = struct.unpack(">I", _exact(connection, 4, until, lambda: False))[
                    0
                ]
                if not 0 < size <= MAX_PIN:
                    return None
                result = _secret_exact(connection, size, until, lambda: False)
                if 0 in result:
                    wipe(result)
                    return None
                _send(connection, b"1", until, lambda: False)
            if _exact(connection, 1, until, lambda: False) != b"1":
                wipe(result)
                return None
            return result
    except OSError, EOFError, ValueError, struct.error:
        wipe(result)
        return None
    finally:
        if pin is not None:
            wipe(pin)


def _secret_exact(
    connection: socket.socket, size: int, deadline: float, cancelled: Callable[[], bool]
) -> bytearray:
    data = bytearray(size)
    offset = 0
    try:
        while offset < size:
            _ready(connection, deadline, cancelled)
            count = connection.recv_into(memoryview(data)[offset:])
            if not count:
                raise EOFError("PIN peer disconnected")
            offset += count
        return data
    except BaseException:
        wipe(data)
        raise


def _ready(
    connection: socket.socket,
    deadline: float,
    cancelled: Callable[[], bool],
    *,
    writing: bool = False,
) -> None:
    while True:
        if cancelled():
            raise TimeoutError("context request cancelled or expired")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("context request cancelled or expired")
        readable, writable, _ = select.select(
            [] if writing else [connection],
            [connection] if writing else [],
            [],
            min(0.02, remaining),
        )
        if readable or writable:
            if time.monotonic() >= deadline:
                raise TimeoutError("context request expired during readiness wait")
            return


def _exact(
    connection: socket.socket, size: int, deadline: float, cancelled: Callable[[], bool]
) -> bytes:
    data = bytearray()
    while len(data) < size:
        _ready(connection, deadline, cancelled)
        part = connection.recv(size - len(data))
        if not part:
            raise EOFError("context client disconnected")
        data.extend(part)
    return bytes(data)


def _send(
    connection: socket.socket,
    data: bytes | bytearray,
    deadline: float,
    cancelled: Callable[[], bool],
) -> None:
    sent = 0
    while sent < len(data):
        _ready(connection, deadline, cancelled, writing=True)
        size = connection.send(memoryview(data)[sent:])
        if not size:
            raise EOFError("context client disconnected")
        sent += size
