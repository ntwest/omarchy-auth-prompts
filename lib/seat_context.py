"""Immutable prompt context exposed only to the agent's live direct askpass children."""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import procs

if TYPE_CHECKING:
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

    def serve(self, connection: socket.socket) -> None:
        """Identity comes only from kernel peer credentials; clients send a request ID only."""
        connection.settimeout(0.2)
        try:
            peer_pid, peer_uid, _ = struct.unpack(
                "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if peer_uid != os.getuid():
                return
            size = struct.unpack(">I", _exact(connection, 4))[0]
            if not 1 <= size <= 256:
                return
            raw = _exact(connection, size)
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
            connection.sendall(struct.pack(">I", len(response)) + response)
        except OSError, EOFError, ValueError, struct.error:
            return


def _exact(connection: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise EOFError("context client disconnected")
        data.extend(part)
    return bytes(data)
