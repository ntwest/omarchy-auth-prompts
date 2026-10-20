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
from textutil import clean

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


    def label(self) -> str:
        expires = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(time.time() + self.deadline - time.monotonic()))
        return (f"{self.requester} → {self.user}@{self.destination} · Key: {self.key} · "
                f"Seat: {self.seat} · Job: {self.job_id} · Expires: {expires} · "
                f"Submitted description: {self.description}")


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
        expires = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(time.time() + self.deadline - time.monotonic()))
        return (f"{self.requester} → {self.user}@{self.destination} · Key: {self.key} · "
                f"Seat: {self.seat} · Job: {self.job_id} · Expires: {expires} · "
                f"Submitted description: {self.description}")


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
        result = subprocess.run([tool, "ssh-askpass-seat", "status"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=0.2, check=False)
        return result.returncode == 0 and result.stdout.strip() == '{"version":2,"completeContext":true,"requestCleanup":true}'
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
        if not stat.S_ISSOCK(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
            return None
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(0.2)
            connection.connect(path)
            peer, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer != agent.ppid or uid != os.getuid():
                return None
            connection.setblocking(False)
            raw = json.dumps({"v": 1, "request": request}, separators=(",", ":")).encode()
            _send(connection, struct.pack(">I", len(raw)) + raw, until, lambda: False)
            size = struct.unpack(">I", _exact(connection, 4, until, lambda: False))[0]
            if not 1 <= size <= 8192:
                return None
            value: Json = json.loads(_exact(connection, size, until, lambda: False))
        if not isinstance(value, dict) or set(value) != set(PromptContext.__dataclass_fields__):
            return None
        strings: list[str] = []
        for field in ("job_id", "request_id", "seat", "requester", "user", "destination", "key", "description"):
            item = value[field]
            if not isinstance(item, str) or not item or item != clean(item, 4096):
                return None
            strings.append(item)
        pid, start, deadline, remaining = (value[field] for field in ("agent_pid", "agent_start", "deadline", "signatures_remaining"))
        if (type(pid) is not int or type(start) is not int or type(remaining) is not int
                or type(deadline) not in (float, int) or not isinstance(deadline, (float, int))
                or not math.isfinite(deadline) or deadline <= time.monotonic()
                or pid != agent.pid or start != agent.start or remaining <= 0
                or strings[1] != request or strings[4] != "ntw"
                or re.fullmatch("[0-9a-f]{32}", strings[0]) is None):
            return None
        return PromptContext(strings[0], strings[1], pid, start, strings[2], strings[3], strings[4], strings[5], strings[6], strings[7], float(deadline), remaining)
    except OSError, ValueError, EOFError, struct.error:
        return None


class ContextStore:
    def __init__(self, askpass: Path | None = None) -> None:
        self.askpass: Path = (
            askpass
            or Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"
        )
        self._current: PromptContext | None = None

    def set(self, context: PromptContext) -> None:
        self._current = context

    def clear(self) -> None:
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
        until = (
            min(time.monotonic() + 0.2, deadline)
            if deadline is not None
            else time.monotonic() + 0.2
        )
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
            if not isinstance(value, dict) or set(value) != {"v", "request"}:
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
            response = json.dumps(
                None if context is None else asdict(context), separators=(",", ":")
            ).encode()
            _send(
                connection, struct.pack(">I", len(response)) + response, until, stopped
            )
        except OSError, EOFError, ValueError, struct.error:
            return


def _ready(
    connection: socket.socket,
    deadline: float,
    cancelled: Callable[[], bool],
    *,
    writing: bool = False,
) -> None:
    while True:
        remaining = deadline - time.monotonic()
        if cancelled() or remaining <= 0:
            raise TimeoutError("context request cancelled or expired")
        readable, writable, _ = select.select(
            [] if writing else [connection],
            [connection] if writing else [],
            [],
            min(0.02, remaining),
        )
        if readable or writable:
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
    data: bytes,
    deadline: float,
    cancelled: Callable[[], bool],
) -> None:
    sent = 0
    while sent < len(data):
        _ready(connection, deadline, cancelled, writing=True)
        size = connection.send(data[sent:])
        if not size:
            raise EOFError("context client disconnected")
        sent += size
