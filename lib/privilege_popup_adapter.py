"""One request-bound bridge from verified seat context to the inactive privilege card."""

from __future__ import annotations

import json
import os
import secrets
import select
import stat
import subprocess
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, final

from privilege_pin import MAX_PIN_BYTES
from privilege_popup import PopupProtocolError, build_open_envelope

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from privilege_seat import CardContext
    from privilege_seat_v2 import CardContextV2

_PLUGIN = "ntw.privilege-seat"
_CAPABILITY = {
    "version": 1,
    "completeContext": True,
    "requestCleanup": True,
    "combinedApproval": True,
    "boundInvocation": True,
}
_REPLY_LIMIT = 2_048


class PopupUnavailable(RuntimeError):
    """The required complete-context privilege card is unavailable."""


class PopupReplyRejected(ValueError):
    """The card reply was absent, malformed, late, or not bound to this request."""


@dataclass(frozen=True)
class _JsonObject:
    values: dict[str, object]


class PrivilegePopupShell(Protocol):
    """The small shell IPC surface used by the inactive adapter."""

    def status(self) -> str:
        """Return the privilege card capability JSON, or an empty string on failure."""
        ...

    def summon(self, envelope: str) -> bool:
        """Open the card using one complete request envelope."""
        ...

    def close(self, request_key: str) -> bool:
        """Close exactly the card associated with one request key."""
        ...


@final
class SubprocessPrivilegePopupShell:
    """Real shell IPC implementation, kept separate from the inactive controller wiring."""

    def __init__(self, tool: str, *, timeout_seconds: float = 0.2) -> None:
        self._tool = tool
        self._timeout_seconds = timeout_seconds

    def _call(self, arguments: list[str]) -> str:
        try:
            result = subprocess.run(
                [self._tool, *arguments],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=self._timeout_seconds,
                check=False,
            )
        except OSError, subprocess.TimeoutExpired:
            return ""
        return result.stdout.strip() if result.returncode == 0 else ""

    def status(self) -> str:
        """Ask the installed card for its exact privilege capability."""
        return self._call(["privilege-seat", "status"])

    def summon(self, envelope: str) -> bool:
        """Send the complete verified request to the installed panel plugin."""
        return self._call(["shell", "summon", _PLUGIN, envelope]) == "ok"

    def close(self, request_key: str) -> bool:
        """Close this request's card without accepting a replacement request."""
        payload = json.dumps(
            {"action": "close", "requestKey": request_key}, separators=(",", ":")
        )
        return self._call(["shell", "summon", _PLUGIN, payload]) == "ok"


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
    except TypeError, ValueError, json.JSONDecodeError:
        return None
    return decoded.values if isinstance(decoded, _JsonObject) else None


def _capability_is_complete(value: str) -> bool:
    if len(value) > 1_024:
        return False
    return _strict_object(value) == _CAPABILITY


def _valid_request_key(value: str) -> bool:
    return len(value) == 32 and all(
        character in "0123456789abcdef" for character in value
    )


def _new_request_key() -> str:
    return secrets.token_hex(16)


def _secure_directory(path: Path, *, owner: int) -> None:
    """Create or verify a private, non-symlinked runtime directory."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700)
        metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_uid != owner
        or metadata.st_mode & 0o077
    ):
        raise PopupUnavailable("privilege popup runtime directory is not private")
    try:
        path.chmod(0o700)
    except OSError as exc:
        raise PopupUnavailable(
            "privilege popup runtime directory cannot be secured"
        ) from exc


@final
class PrivilegePopupAdapter:
    """Present a verified V2 card through a private FIFO and return one bounded PIN."""

    def __init__(
        self,
        *,
        shell: PrivilegePopupShell,
        runtime_dir: Path,
        monotonic: Callable[[], float] = time.monotonic,
        epoch_milliseconds: Callable[[], int] | None = None,
        request_key: Callable[[], str] = _new_request_key,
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
        self._active_request_key: str | None = None

    def _seat_directory(self) -> Path:
        owner = os.getuid()
        _secure_directory(self._runtime_dir, owner=owner)
        root = self._runtime_dir / "omarchy-privilege"
        _secure_directory(root, owner=owner)
        seat = root / "seat"
        _secure_directory(seat, owner=owner)
        marker = seat / ".nobackup"
        try:
            descriptor = os.open(
                marker,
                os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
            )
        except OSError as exc:
            raise PopupUnavailable(
                "privilege popup runtime marker cannot be created"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != owner
                or metadata.st_mode & 0o077
            ):
                raise PopupUnavailable("privilege popup runtime marker is not private")
        finally:
            os.close(descriptor)
        return seat

    def _make_fifo(self, request_key: str) -> tuple[Path, int]:
        path = self._seat_directory() / f"r.{request_key}"
        try:
            os.mkfifo(path, mode=0o600)
            descriptor = os.open(
                path,
                os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
            )
        except OSError as exc:
            raise PopupUnavailable(
                "privilege popup reply FIFO cannot be created"
            ) from exc
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISFIFO(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077
        ):
            os.close(descriptor)
            path.unlink(missing_ok=True)
            raise PopupUnavailable("privilege popup reply FIFO is not private")
        return path, descriptor

    def _read_reply(self, descriptor: int, *, deadline: float) -> bytes:
        received = bytearray()
        while self._monotonic() < deadline:
            timeout = max(0.0, min(0.1, deadline - self._monotonic()))
            ready, _, _ = select.select([descriptor], [], [], timeout)
            if not ready:
                continue
            try:
                chunk = os.read(descriptor, _REPLY_LIMIT + 1 - len(received))
            except BlockingIOError:
                continue
            if not chunk:
                continue
            received.extend(chunk)
            if len(received) > _REPLY_LIMIT:
                raise PopupReplyRejected("privilege popup reply is too large")
            if b"\n" in received:
                line, trailing = received.split(b"\n", 1)
                if trailing:
                    raise PopupReplyRejected("privilege popup sent more than one reply")
                return bytes(line)
        raise PopupReplyRejected("privilege popup reply expired")

    def _validate_reply(
        self, raw: bytes, *, request_id: str, request_key: str
    ) -> bytearray | None:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PopupReplyRejected("privilege popup reply is not UTF-8") from exc
        reply = _strict_object(text)
        if (
            reply is None
            or reply.get("requestId") != request_id
            or reply.get("requestKey") != request_key
        ):
            raise PopupReplyRejected(
                "privilege popup reply is not bound to this request"
            )
        action = reply.get("action")
        if action == "cancel" and set(reply) == {"requestId", "requestKey", "action"}:
            return None
        pin = reply.get("pin")
        if (
            action != "approve"
            or set(reply) != {"requestId", "requestKey", "action", "pin"}
            or not isinstance(pin, str)
        ):
            raise PopupReplyRejected("privilege popup reply has an invalid shape")
        try:
            encoded = pin.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PopupReplyRejected("privilege popup PIN is not UTF-8") from exc
        if not 0 < len(encoded) <= MAX_PIN_BYTES or any(
            value in encoded for value in b"\0\r\n"
        ):
            raise PopupReplyRejected("privilege popup PIN is invalid")
        return bytearray(encoded)

    def request_pin(self, context: CardContext | CardContextV2) -> bytearray | None:
        """Show a complete verified card and accept one deadline-bound PIN or cancellation."""
        if not _capability_is_complete(self._shell.status()):
            raise PopupUnavailable(
                "privilege approval card lacks the required capability"
            )
        request_key = self._request_key()
        if not _valid_request_key(request_key):
            raise PopupUnavailable("privilege popup request key is invalid")
        deadline = context.approval_deadline_monotonic
        if self._monotonic() >= deadline:
            raise PopupReplyRejected("privilege approval expired before popup open")
        reply_path, descriptor = self._make_fifo(request_key)
        self._active_request_key = request_key
        try:
            envelope = build_open_envelope(
                context,
                now_monotonic=self._monotonic(),
                now_epoch_ms=self._epoch_milliseconds(),
                reply=reply_path,
                request_key=request_key,
                reply_directory=reply_path.parent,
            )
            if not self._shell.summon(envelope):
                raise PopupUnavailable("privilege approval card could not be opened")
            result = self._validate_reply(
                self._read_reply(descriptor, deadline=deadline),
                request_id=context.request_id,
                request_key=request_key,
            )
        except PopupProtocolError, PopupReplyRejected, PopupUnavailable:
            self.close()
            raise
        finally:
            os.close(descriptor)
            reply_path.unlink(missing_ok=True)
        return result

    def close(self) -> None:
        """Close the active card after signing, cancellation, or any local failure."""
        request_key = self._active_request_key
        self._active_request_key = None
        if request_key is not None and not self._shell.close(request_key):
            raise PopupUnavailable("privilege approval card could not be closed")
