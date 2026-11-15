"""One bound socket bridge from verified seat context to the privilege card."""

from __future__ import annotations

import json
import os
import secrets
import select
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol, final

from privilege_pin import MAX_PIN_BYTES
from privilege_popup import build_open_envelope
from privilege_safe_logging import elapsed_milliseconds, log_event

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_seat_v2 import CardContextV2

_PLUGIN = "ntw.privilege-seat"
_CAPABILITY = {
    "version": 2,
    "completeContext": True,
    "requestCleanup": True,
    "combinedApproval": True,
    "boundInvocation": True,
    "boundReplySocket": True,
    "ready": True,
}
_HEADER_SIZE = 65
_FRAME_LIMIT = _HEADER_SIZE + MAX_PIN_BYTES

type _ShellOperation = Literal["status", "summon", "close"]


class PopupUnavailable(RuntimeError):
    """The required complete-context privilege card is unavailable."""


class PopupReplyRejected(ValueError):
    """The card reply was absent, malformed, late, or not bound to this request."""


@dataclass(frozen=True)
class _JsonObject:
    values: dict[str, object]


class PrivilegePopupShell(Protocol):
    """The small shell IPC surface used by the inactive adapter."""

    def status(self) -> str: ...

    def summon(self, envelope: str) -> bool: ...

    def close(self, request_id: str, request_key: str) -> bool: ...


@final
class SubprocessPrivilegePopupShell:
    """Real shell IPC implementation, kept separate from controller wiring."""

    def __init__(self, tool: str, *, timeout_seconds: float = 0.2) -> None:
        self._tool = tool
        self._timeout_seconds = timeout_seconds

    def _call(self, operation: _ShellOperation, arguments: list[str]) -> str:
        started = time.monotonic_ns()
        log_event("popup-shell", operation, "start", operation=operation)
        try:
            result = subprocess.run(
                [self._tool, *arguments],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=self._timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            log_event(
                "popup-shell",
                operation,
                "timeout",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
            )
            return ""
        except OSError:
            log_event(
                "popup-shell",
                operation,
                "os-error",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
            )
            return ""
        if result.returncode != 0:
            log_event(
                "popup-shell",
                operation,
                "exit",
                elapsed_ms=elapsed_milliseconds(started),
                operation=operation,
            )
            return ""
        output = result.stdout.strip()
        outcome: Literal["ok", "unexpected-output"] = "ok"
        if operation in {"summon", "close"} and output != "ok":
            outcome = "unexpected-output"
        log_event(
            "popup-shell",
            operation,
            outcome,
            elapsed_ms=elapsed_milliseconds(started),
            operation=operation,
        )
        return output

    def status(self) -> str:
        """Ask the installed card for its exact privilege capability."""
        return self._call("status", ["privilege-seat", "status"])

    def summon(self, envelope: str) -> bool:
        """Send the complete verified request to the installed panel plugin."""
        return self._call("summon", ["shell", "summon", _PLUGIN, envelope]) == "ok"

    def close(self, request_id: str, request_key: str) -> bool:
        """Close this request's card without accepting a replacement request."""
        payload = json.dumps(
            {"action": "close", "requestId": request_id, "requestKey": request_key},
            separators=(",", ":"),
        )
        return self._call("close", ["shell", "summon", _PLUGIN, payload]) == "ok"


def _strict_object(value: str) -> dict[str, object] | None:
    """Decode one small JSON object while refusing duplicate names."""

    def unique(pairs: list[tuple[str, object]]) -> _JsonObject:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = item
        return _JsonObject(result)

    try:
        decoded: object = json.loads(value, object_pairs_hook=unique)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    return decoded.values if isinstance(decoded, _JsonObject) else None


def _capability_is_complete(value: str) -> bool:
    return len(value) <= 1_024 and _strict_object(value) == _CAPABILITY


def _valid_request_key(value: str) -> bool:
    return len(value) == 32 and all(character in "0123456789abcdef" for character in value)


def _new_request_key() -> str:
    return secrets.token_hex(16)


def _process_start(pid: int) -> int:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return int(fields[19])
    except (OSError, IndexError, ValueError) as exc:
        raise PopupUnavailable("privilege popup controller identity is unavailable") from exc


def _peer_is_popup_helper(pid: int) -> bool:
    """Require the installed helper to be an immediate child of the shell."""
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        stat_fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        parent_pid = int(stat_fields[1])
        parent_command = Path(f"/proc/{parent_pid}/cmdline").read_bytes().split(b"\0")
        return (
            Path(f"/proc/{pid}/exe").resolve() == Path("/usr/bin/python3").resolve()
            and b"/usr/libexec/omarchy-privilege/privilege-popup-reply" in command
            and Path(f"/proc/{parent_pid}/exe").resolve() == Path("/usr/bin/quickshell").resolve()
            and parent_command[:4] == [b"quickshell", b"-n", b"-p", b"/usr/share/omarchy/shell"]
        )
    except (OSError, IndexError, ValueError):
        return False


def _valid_utf8(value: memoryview) -> bool:
    """Check UTF-8 without making an immutable copy of the PIN."""
    index = 0
    while index < len(value):
        lead = value[index]
        if lead < 0x80:
            index += 1
            continue
        if 0xC2 <= lead <= 0xDF:
            size = 2
            minimum, maximum = 0x80, 0xBF
        elif lead == 0xE0:
            size = 3
            minimum, maximum = 0xA0, 0xBF
        elif 0xE1 <= lead <= 0xEC or lead in (0xEE, 0xEF):
            size = 3
            minimum, maximum = 0x80, 0xBF
        elif lead == 0xED:
            size = 3
            minimum, maximum = 0x80, 0x9F
        elif lead == 0xF0:
            size = 4
            minimum, maximum = 0x90, 0xBF
        elif 0xF1 <= lead <= 0xF3:
            size = 4
            minimum, maximum = 0x80, 0xBF
        elif lead == 0xF4:
            size = 4
            minimum, maximum = 0x80, 0x8F
        else:
            return False
        if index + size > len(value) or not minimum <= value[index + 1] <= maximum:
            return False
        if any(not 0x80 <= value[index + offset] <= 0xBF for offset in range(2, size)):
            return False
        index += size
    return True


@dataclass(frozen=True)
class _ActiveRequest:
    request_id: str
    request_key: str


@final
class PrivilegePopupAdapter:
    """Present a verified V2 card and receive one request-bound socket packet."""

    def __init__(
        self,
        *,
        shell: PrivilegePopupShell,
        runtime_dir: Path,
        monotonic: Callable[[], float] = time.monotonic,
        epoch_milliseconds: Callable[[], int] | None = None,
        request_key: Callable[[], str] = _new_request_key,
        peer_origin: Callable[[int], bool] = _peer_is_popup_helper,
    ) -> None:
        self._shell = shell
        self._runtime_dir = runtime_dir
        self._monotonic = monotonic
        self._epoch_milliseconds = (
            (lambda: time.time_ns() // 1_000_000)
            if epoch_milliseconds is None
            else epoch_milliseconds
        )
        self._request_key = request_key
        self._peer_origin = peer_origin
        self._active_request: _ActiveRequest | None = None

    def _read_reply(
        self, listener: socket.socket, *, deadline: float, request_id: str, request_key: str
    ) -> bytearray | None:
        timeout = max(0.0, deadline - self._monotonic())
        ready, _, _ = select.select([listener], [], [], timeout)
        if not ready or self._monotonic() >= deadline:
            raise PopupReplyRejected("privilege popup reply expired")
        connection, _ = listener.accept()
        packet = bytearray(_FRAME_LIMIT + 1)
        try:
            with connection:
                peer_pid, peer_uid, _ = struct.unpack(
                    "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if peer_uid != os.getuid() or peer_pid <= 0 or not self._peer_origin(peer_pid):
                    raise PopupReplyRejected("privilege popup reply has an invalid peer")
                connection.settimeout(max(0.0, deadline - self._monotonic()))
                count, _, flags, _ = connection.recvmsg_into([packet])
            if self._monotonic() >= deadline or flags & socket.MSG_TRUNC:
                raise PopupReplyRejected("privilege popup reply expired or oversized")
            if count < _HEADER_SIZE or count > _FRAME_LIMIT:
                raise PopupReplyRejected("privilege popup reply has an invalid length")
            if bytes(packet[1:33]) != request_id.encode("ascii") or bytes(packet[33:65]) != request_key.encode("ascii"):
                raise PopupReplyRejected("privilege popup reply is not bound to this request")
            if select.select([listener], [], [], 0)[0]:
                raise PopupReplyRejected("privilege popup sent more than one reply")
            if packet[0] == ord("C") and count == _HEADER_SIZE:
                return None
            if packet[0] != ord("A") or count == _HEADER_SIZE:
                raise PopupReplyRejected("privilege popup reply has an invalid shape")
            pin = memoryview(packet)[_HEADER_SIZE:count]
            if any(value in (0, 10, 13) for value in pin):
                raise PopupReplyRejected("privilege popup PIN is invalid")
            if not _valid_utf8(pin):
                raise PopupReplyRejected("privilege popup PIN is not UTF-8")
            return bytearray(pin)
        finally:
            packet[:] = b"\0" * len(packet)

    def _close_active_after_failure(self) -> None:
        active = self._active_request
        if active is None:
            return
        try:
            if self._shell.close(active.request_id, active.request_key):
                self._active_request = None
        except (OSError, ValueError, RuntimeError):
            # Retain the active token so a later explicit close can retry.
            return

    def request_pin(self, context: CardContextV2) -> bytearray | None:
        """Show a verified card and accept one deadline-bound PIN or cancellation."""
        if self._active_request is not None:
            raise PopupUnavailable("a privilege approval card is already active")
        if not _capability_is_complete(self._shell.status()):
            raise PopupUnavailable("privilege approval card lacks the required capability")
        request_key = self._request_key()
        if not _valid_request_key(request_key):
            raise PopupUnavailable("privilege popup request key is invalid")
        deadline = context.approval_deadline_monotonic
        if self._monotonic() >= deadline:
            raise PopupReplyRejected("privilege approval expired before popup open")
        pid = os.getpid()
        start = _process_start(pid)
        address = f"@omarchy-privilege-{os.getuid()}-{pid}-{request_key}"
        summon_attempted = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                try:
                    listener.bind("\0" + address[1:])
                    listener.listen(2)
                except OSError as exc:
                    raise PopupUnavailable("privilege popup reply socket cannot be bound") from exc
                self._active_request = _ActiveRequest(context.request_id, request_key)
                envelope = build_open_envelope(
                    context,
                    now_monotonic=self._monotonic(),
                    now_epoch_ms=self._epoch_milliseconds(),
                    reply=address,
                    request_key=request_key,
                    reply_server_pid=pid,
                    reply_server_start=start,
                )
                summon_attempted = True
                if not self._shell.summon(envelope):
                    raise PopupUnavailable("privilege approval card could not be opened")
                return self._read_reply(
                    listener, deadline=deadline,
                    request_id=context.request_id, request_key=request_key,
                )
        except BaseException:
            if summon_attempted:
                self._close_active_after_failure()
            else:
                self._active_request = None
            raise

    def close(self) -> None:
        """Close the active card after signing, cancellation, or local failure."""
        active = self._active_request
        if active is not None:
            if not self._shell.close(active.request_id, active.request_key):
                raise PopupUnavailable("privilege approval card could not be closed")
            self._active_request = None
