"""One request-bound bridge from verified seat context to the inactive privilege card."""

from __future__ import annotations

import contextlib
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
from privilege_popup import build_open_envelope

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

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

    def close(self, request_id: str, request_key: str) -> bool:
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

    def close(self, request_id: str, request_key: str) -> bool:
        """Close this request's card without accepting a replacement request."""
        payload = json.dumps(
            {
                "action": "close",
                "requestId": request_id,
                "requestKey": request_key,
            },
            separators=(",", ":"),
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


@dataclass(frozen=True)
class _Directory:
    path: Path
    descriptor: int
    device: int
    inode: int


@dataclass(frozen=True)
class _ReplyFifo:
    path: Path
    name: str
    descriptor: int
    device: int
    inode: int


@dataclass(frozen=True)
class _ActiveRequest:
    request_id: str
    request_key: str


_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW


def _same_inode(metadata: os.stat_result, *, device: int, inode: int) -> bool:
    return metadata.st_dev == device and metadata.st_ino == inode


def _private_directory(metadata: os.stat_result, *, owner: int) -> bool:
    return (
        stat.S_ISDIR(metadata.st_mode)
        and metadata.st_uid == owner
        and not metadata.st_mode & 0o077
    )


def _open_runtime_directory(path: Path, *, owner: int) -> _Directory:
    """Retain a no-follow handle to the owner-provided runtime directory."""
    try:
        descriptor = os.open(path, _DIRECTORY_FLAGS)
    except OSError as exc:
        raise PopupUnavailable(
            "privilege popup runtime directory is unavailable"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        named = path.lstat()
        if not _private_directory(metadata, owner=owner) or not _same_inode(
            named, device=metadata.st_dev, inode=metadata.st_ino
        ):
            raise PopupUnavailable("privilege popup runtime directory is not private")
        return _Directory(path, descriptor, metadata.st_dev, metadata.st_ino)
    except BaseException:
        os.close(descriptor)
        raise


def _open_or_create_private_directory(
    parent: _Directory, name: str, *, owner: int
) -> _Directory:
    """Create one private child and retain a handle bound to its directory entry."""
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent.descriptor)
    except FileExistsError:
        pass
    except OSError as exc:
        raise PopupUnavailable(
            "privilege popup runtime directory cannot be created"
        ) from exc
    try:
        descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent.descriptor)
    except OSError as exc:
        raise PopupUnavailable(
            "privilege popup runtime directory is unavailable"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        named = os.stat(name, dir_fd=parent.descriptor, follow_symlinks=False)
        if not _private_directory(metadata, owner=owner) or not _same_inode(
            named, device=metadata.st_dev, inode=metadata.st_ino
        ):
            raise PopupUnavailable("privilege popup runtime directory is not private")
        return _Directory(
            parent.path / name, descriptor, metadata.st_dev, metadata.st_ino
        )
    except BaseException:
        os.close(descriptor)
        raise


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
        self._active_request: _ActiveRequest | None = None

    def _seat_directory(self) -> tuple[_Directory, _Directory, _Directory]:
        owner = os.getuid()
        runtime = _open_runtime_directory(self._runtime_dir, owner=owner)
        root: _Directory | None = None
        seat: _Directory | None = None
        try:
            root = _open_or_create_private_directory(
                runtime, "omarchy-privilege", owner=owner
            )
            seat = _open_or_create_private_directory(root, "seat", owner=owner)
            self._ensure_marker(seat, owner=owner)
            return runtime, root, seat
        except BaseException:
            if seat is not None:
                os.close(seat.descriptor)
            if root is not None:
                os.close(root.descriptor)
            os.close(runtime.descriptor)
            raise

    def _ensure_marker(self, seat: _Directory, *, owner: int) -> None:
        try:
            descriptor = os.open(
                ".nobackup",
                os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
                dir_fd=seat.descriptor,
            )
        except OSError as exc:
            raise PopupUnavailable(
                "privilege popup runtime marker cannot be created"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            named = os.stat(".nobackup", dir_fd=seat.descriptor, follow_symlinks=False)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != owner
                or metadata.st_mode & 0o077
                or not _same_inode(named, device=metadata.st_dev, inode=metadata.st_ino)
            ):
                raise PopupUnavailable("privilege popup runtime marker is not private")
        finally:
            os.close(descriptor)

    def _make_fifo(self, seat: _Directory, request_key: str) -> _ReplyFifo:
        name = f"r.{request_key}"
        try:
            os.mkfifo(name, mode=0o600, dir_fd=seat.descriptor)
            descriptor = os.open(
                name,
                os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=seat.descriptor,
            )
        except OSError as exc:
            raise PopupUnavailable(
                "privilege popup reply FIFO cannot be created"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            named = os.stat(name, dir_fd=seat.descriptor, follow_symlinks=False)
            if (
                not stat.S_ISFIFO(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077
                or not _same_inode(named, device=metadata.st_dev, inode=metadata.st_ino)
            ):
                raise PopupUnavailable("privilege popup reply FIFO is not private")
            return _ReplyFifo(
                seat.path / name,
                name,
                descriptor,
                metadata.st_dev,
                metadata.st_ino,
            )
        except BaseException:
            os.close(descriptor)
            # The just-created FIFO is only a best-effort cleanup here: preserve the
            # verification failure that brought us to this path.
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=seat.descriptor)
            raise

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

    def _close_active_after_failure(self) -> None:
        """Clear and attempt a bound close without replacing the primary failure."""
        active = self._active_request
        self._active_request = None
        if active is None:
            return
        try:
            self._shell.close(active.request_id, active.request_key)
        except BaseException:
            return

    def _cleanup_fifo(self, seat: _Directory, fifo: _ReplyFifo) -> bool:
        """Close and unlink only the FIFO that this retained directory still names."""
        clean = True
        try:
            named = os.stat(fifo.name, dir_fd=seat.descriptor, follow_symlinks=False)
            if not _same_inode(named, device=fifo.device, inode=fifo.inode):
                clean = False
            else:
                os.unlink(fifo.name, dir_fd=seat.descriptor)
        except OSError:
            clean = False
        try:
            os.close(fifo.descriptor)
        except OSError:
            clean = False
        return clean

    def _cleanup_directories(
        self, runtime: _Directory, root: _Directory, seat: _Directory
    ) -> bool:
        """Release each retained directory descriptor after reply cleanup."""
        clean = True
        for directory in (seat, root, runtime):
            try:
                os.close(directory.descriptor)
            except OSError:
                clean = False
        return clean

    def request_pin(self, context: CardContextV2) -> bytearray | None:
        """Show a complete verified card and accept one deadline-bound PIN or cancellation."""
        if self._active_request is not None:
            raise PopupUnavailable("a privilege approval card is already active")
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
        runtime, root, seat = self._seat_directory()
        fifo: _ReplyFifo | None = None
        summon_attempted = False
        try:
            fifo = self._make_fifo(seat, request_key)
            self._active_request = _ActiveRequest(context.request_id, request_key)
            envelope = build_open_envelope(
                context,
                now_monotonic=self._monotonic(),
                now_epoch_ms=self._epoch_milliseconds(),
                reply=fifo.path,
                request_key=request_key,
                reply_directory=seat.path,
            )
            summon_attempted = True
            if not self._shell.summon(envelope):
                raise PopupUnavailable("privilege approval card could not be opened")
            result = self._validate_reply(
                self._read_reply(fifo.descriptor, deadline=deadline),
                request_id=context.request_id,
                request_key=request_key,
            )
        except BaseException:
            if summon_attempted:
                self._close_active_after_failure()
            else:
                self._active_request = None
            if fifo is not None:
                self._cleanup_fifo(seat, fifo)
            self._cleanup_directories(runtime, root, seat)
            raise
        fifo_clean = self._cleanup_fifo(seat, fifo)
        directories_clean = self._cleanup_directories(runtime, root, seat)
        if not fifo_clean or not directories_clean:
            self._close_active_after_failure()
            raise PopupUnavailable("privilege popup reply FIFO could not be cleaned up")
        return result

    def close(self) -> None:
        """Close the active card after signing, cancellation, or any local failure."""
        active = self._active_request
        self._active_request = None
        if active is not None and not self._shell.close(
            active.request_id, active.request_key
        ):
            raise PopupUnavailable("privilege approval card could not be closed")
