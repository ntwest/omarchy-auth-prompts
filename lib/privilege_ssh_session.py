"""Bounded, user-space control messages for an ordinary SSH session."""

from __future__ import annotations

import base64
import json
import math
import re
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from typing import Literal


type _JSONScalar = str | int | bool | None


_VERSION = 1
_MAX_HINT_TEXT_BYTES = 4 * 1024
_MAX_HINT_JSON_BYTES = 3 * 1024
_MAX_FRAME_BYTES = 4 * 1024
_MACHINE = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_KEY_LABEL = re.compile(r"[0-9]{4}\Z")
_HINT_TEXT = re.compile(r"[A-Za-z0-9_-]+\Z")


class SSHSessionError(ValueError):
    """The ordinary-SSH session binding or its control transport is unsafe."""


@dataclass(frozen=True, slots=True)
class SessionHint:
    """The bounded public selectors for one ordinary SSH login session."""

    seat: str
    target: str
    key_label: str
    generation: int
    route_id: bytes
    session_nonce: bytes
    control_socket: Path

    def __post_init__(self) -> None:
        if _MACHINE.fullmatch(self.seat) is None:
            raise SSHSessionError("invalid SSH session hint")
        if _MACHINE.fullmatch(self.target) is None:
            raise SSHSessionError("invalid SSH session hint")
        if _KEY_LABEL.fullmatch(self.key_label) is None:
            raise SSHSessionError("invalid SSH session hint")
        if isinstance(self.generation, bool) or self.generation <= 0:
            raise SSHSessionError("invalid SSH session hint")
        _nonzero_bytes(self.route_id, 16, "invalid SSH session hint")
        _nonzero_bytes(self.session_nonce, 32, "invalid SSH session hint")
        if (
            not self.control_socket.is_absolute()
            or ".." in self.control_socket.parts
            or "\0" in str(self.control_socket)
        ):
            raise SSHSessionError("invalid SSH session hint")


@dataclass(frozen=True, slots=True)
class CompletionObservation:
    """A bounded report about one attempted root invocation, never its output."""

    attempt_nonce: bytes
    request_id: bytes | None
    kind: Literal["unknown", "not_submitted", "not_started", "exited", "signaled"]
    code: int | None
    output_complete: bool

    def __post_init__(self) -> None:
        _nonzero_bytes(self.attempt_nonce, 16, "invalid SSH completion observation")
        if self.request_id is not None:
            _nonzero_bytes(self.request_id, 16, "invalid SSH completion observation")
        if self.kind not in {
            "unknown",
            "not_submitted",
            "not_started",
            "exited",
            "signaled",
        }:
            raise SSHSessionError("invalid SSH completion observation")
        if self.code is not None and (
            isinstance(self.code, bool) or not 0 <= self.code <= 255
        ):
            raise SSHSessionError("invalid SSH completion observation")
        if (
            self.kind in {"unknown", "not_submitted", "not_started"}
            and self.code is not None
        ):
            raise SSHSessionError("invalid SSH completion observation")
        if self.kind == "not_submitted" and self.request_id is not None:
            raise SSHSessionError("invalid SSH completion observation")
        if self.kind in {"exited", "signaled"} and (
            self.request_id is None or self.code is None
        ):
            raise SSHSessionError("invalid SSH completion observation")


@final
class _JSONObject:
    """A JSON object decoded only through duplicate-key rejection."""

    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        values: dict[str, object] = {}
        for key, value in pairs:
            if key in values:
                raise SSHSessionError("invalid SSH session JSON")
            values[key] = value
        self.values = values


def _nonzero_bytes(value: bytes, length: int, message: str) -> None:
    if len(value) != length or not any(value):
        raise SSHSessionError(message)


def _hint_values(hint: SessionHint) -> dict[str, str | int]:
    return {
        "v": _VERSION,
        "seat": hint.seat,
        "target": hint.target,
        "key_label": hint.key_label,
        "generation": hint.generation,
        "route_id": hint.route_id.hex(),
        "session_nonce": hint.session_nonce.hex(),
        "control_socket": str(hint.control_socket),
    }


def encode_hint(hint: SessionHint) -> str:
    """Encode one exact hint as an argv-safe, canonical bounded value."""
    payload = json.dumps(
        _hint_values(hint), separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    if len(payload) > _MAX_HINT_JSON_BYTES:
        raise SSHSessionError("invalid SSH session hint")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def target_control_socket(session_nonce: bytes) -> Path:
    """Return the collision-free fixed remote endpoint for one session nonce."""
    _nonzero_bytes(session_nonce, 32, "invalid SSH session hint")
    return Path(f"/run/user/1000/omarchy-privilege-ssh-{session_nonce.hex()}.sock")


def decode_hint(text: str) -> SessionHint:
    """Decode exactly one bounded canonical hint and reject every extra field."""
    if (
        not text
        or len(text.encode("utf-8")) > _MAX_HINT_TEXT_BYTES
        or _HINT_TEXT.fullmatch(text) is None
    ):
        raise SSHSessionError("invalid SSH session hint")
    try:
        padding = "=" * (-len(text) % 4)
        payload = base64.b64decode(text + padding, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, ValueError) as error:
        raise SSHSessionError("invalid SSH session hint") from error
    if not payload or len(payload) > _MAX_HINT_JSON_BYTES:
        raise SSHSessionError("invalid SSH session hint")
    value = _decode_object(payload, "invalid SSH session hint")
    expected = frozenset(
        {
            "v",
            "seat",
            "target",
            "key_label",
            "generation",
            "route_id",
            "session_nonce",
            "control_socket",
        }
    )
    if frozenset(value) != expected:
        raise SSHSessionError("invalid SSH session hint")
    version = value["v"]
    seat = value["seat"]
    target = value["target"]
    key_label = value["key_label"]
    generation = value["generation"]
    route_id = value["route_id"]
    session_nonce = value["session_nonce"]
    control_socket = value["control_socket"]
    if (
        version != _VERSION
        or not isinstance(seat, str)
        or not isinstance(target, str)
        or not isinstance(key_label, str)
        or isinstance(generation, bool)
        or not isinstance(generation, int)
        or not isinstance(route_id, str)
        or not isinstance(session_nonce, str)
        or not isinstance(control_socket, str)
    ):
        raise SSHSessionError("invalid SSH session hint")
    return SessionHint(
        seat=seat,
        target=target,
        key_label=key_label,
        generation=generation,
        route_id=_decode_hex(route_id, 16, "invalid SSH session hint"),
        session_nonce=_decode_hex(session_nonce, 32, "invalid SSH session hint"),
        control_socket=Path(control_socket),
    )


@final
class ControlClient:
    """Use one owned control stream from route acquisition through completion."""

    def __init__(self, hint: SessionHint, *, timeout: float = 600) -> None:
        if (
            isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or not 0 < timeout <= 600
        ):
            raise SSHSessionError("invalid SSH session control timeout")
        self._hint = hint
        self._timeout = float(timeout)
        self._stream: socket.socket | None = None
        self._attempt_nonce: bytes | None = None

    def acquire(self, attempt_nonce: bytes) -> None:
        """Bind a fresh attempt to this exact peer before asking for approval."""
        _nonzero_bytes(attempt_nonce, 16, "invalid SSH session control attempt")
        if self._stream is not None or self._attempt_nonce is not None:
            raise SSHSessionError("privilege SSH session control failed")
        stream: socket.socket | None = None
        try:
            stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stream.settimeout(self._timeout)
            stream.connect(str(self._hint.control_socket))
            _send_frame(stream, self._binding("acquire", attempt_nonce))
            ready = _receive_frame(stream)
            self._require_binding(ready, "ready", attempt_nonce)
        except (OSError, SSHSessionError) as error:
            if stream is not None:
                stream.close()
            raise SSHSessionError("privilege SSH session control failed") from error
        self._stream = stream
        self._attempt_nonce = attempt_nonce

    def finish(self, observation: CompletionObservation) -> None:
        """Report one typed completion and wait for this source to release its route."""
        if self._stream is None or self._attempt_nonce is None:
            raise SSHSessionError("privilege SSH session control failed")
        if observation.attempt_nonce != self._attempt_nonce:
            raise SSHSessionError("privilege SSH session control failed")
        try:
            payload: dict[str, _JSONScalar] = self._binding(
                "finish", observation.attempt_nonce
            )
            payload.update(_observation_values(observation))
            _send_frame(self._stream, payload)
            released = _receive_frame(self._stream)
            self._require_binding(released, "released", observation.attempt_nonce)
        except (OSError, SSHSessionError) as error:
            raise SSHSessionError("privilege SSH session control failed") from error
        finally:
            self.close()

    def close(self) -> None:
        """Close only the locally owned control transport."""
        stream = self._stream
        self._stream = None
        self._attempt_nonce = None
        if stream is not None:
            try:
                stream.close()
            except OSError:
                return

    def _binding(self, operation: str, attempt_nonce: bytes) -> dict[str, _JSONScalar]:
        return {
            "v": _VERSION,
            "operation": operation,
            "seat": self._hint.seat,
            "target": self._hint.target,
            "key_label": self._hint.key_label,
            "generation": self._hint.generation,
            "route_id": self._hint.route_id.hex(),
            "session_nonce": self._hint.session_nonce.hex(),
            "attempt_nonce": attempt_nonce.hex(),
        }

    def _require_binding(
        self, value: dict[str, object], operation: str, attempt_nonce: bytes
    ) -> None:
        expected: dict[str, _JSONScalar] = self._binding(operation, attempt_nonce)
        if value != expected:
            raise SSHSessionError("privilege SSH session control failed")


@final
class ControlServer:
    """Serve one target control transport with exact binding checks."""

    def __init__(
        self,
        hint: SessionHint,
        *,
        acquire: Callable[[], None],
        finish: Callable[[CompletionObservation], bool],
        ready: Callable[[], None],
        abort: Callable[[], None],
    ) -> None:
        self._hint = hint
        self._acquire = acquire
        self._finish = finish
        self._ready = ready
        self._abort = abort

    def serve(self, stream: socket.socket) -> None:
        """Accept one acquire/finish pair on one owned stream."""
        try:
            acquired = _receive_frame(stream)
            attempt = _decode_binding(acquired, self._hint, "acquire")
            self._acquire()
            self._ready()
            _send_frame(stream, _binding_values(self._hint, "ready", attempt))
            finished = _receive_frame(stream)
            finish_binding = {
                key: value
                for key, value in finished.items()
                if key
                in {
                    "v",
                    "operation",
                    "seat",
                    "target",
                    "key_label",
                    "generation",
                    "route_id",
                    "session_nonce",
                    "attempt_nonce",
                }
            }
            finish_attempt = _decode_binding(finish_binding, self._hint, "finish")
            if finish_attempt != attempt:
                raise SSHSessionError("privilege SSH session control failed")
            observation = _decode_observation(finished)
            if not self._finish(observation):
                raise SSHSessionError("privilege SSH session control failed")
            _send_frame(stream, _binding_values(self._hint, "released", attempt))
        except OSError, SSHSessionError:
            self._abort()
            return


def _observation_values(observation: CompletionObservation) -> dict[str, _JSONScalar]:
    return {
        "request_id": None
        if observation.request_id is None
        else observation.request_id.hex(),
        "kind": observation.kind,
        "code": observation.code,
        "output_complete": observation.output_complete,
    }


def _binding_values(
    hint: SessionHint, operation: str, attempt_nonce: bytes
) -> dict[str, _JSONScalar]:
    return {
        "v": _VERSION,
        "operation": operation,
        "seat": hint.seat,
        "target": hint.target,
        "key_label": hint.key_label,
        "generation": hint.generation,
        "route_id": hint.route_id.hex(),
        "session_nonce": hint.session_nonce.hex(),
        "attempt_nonce": attempt_nonce.hex(),
    }


def _decode_binding(
    value: dict[str, object], hint: SessionHint, operation: str
) -> bytes:
    fields = _binding_values(hint, operation, bytes.fromhex("01" * 16))
    if frozenset(value) != frozenset(fields):
        raise SSHSessionError("privilege SSH session control failed")
    nonce = value.get("attempt_nonce")
    if not isinstance(nonce, str):
        raise SSHSessionError("privilege SSH session control failed")
    attempt = _decode_hex(nonce, 16, "privilege SSH session control failed")
    if value != _binding_values(hint, operation, attempt):
        raise SSHSessionError("privilege SSH session control failed")
    return attempt


def _decode_observation(value: dict[str, object]) -> CompletionObservation:
    expected = frozenset(
        {
            "v",
            "operation",
            "seat",
            "target",
            "key_label",
            "generation",
            "route_id",
            "session_nonce",
            "attempt_nonce",
            "request_id",
            "kind",
            "code",
            "output_complete",
        }
    )
    if frozenset(value) != expected:
        raise SSHSessionError("privilege SSH session control failed")
    request_id = value.get("request_id")
    kind = value.get("kind")
    code = value.get("code")
    output_complete = value.get("output_complete")
    attempt = value.get("attempt_nonce")
    if (
        not isinstance(attempt, str)
        or not (request_id is None or isinstance(request_id, str))
        or not isinstance(kind, str)
        or not (code is None or (isinstance(code, int) and not isinstance(code, bool)))
        or not isinstance(output_complete, bool)
    ):
        raise SSHSessionError("privilege SSH session control failed")
    match kind:
        case "unknown" | "not_submitted" | "not_started" | "exited" | "signaled":
            pass
        case _:
            raise SSHSessionError("privilege SSH session control failed")
    return CompletionObservation(
        attempt_nonce=_decode_hex(attempt, 16, "privilege SSH session control failed"),
        request_id=None
        if request_id is None
        else _decode_hex(request_id, 16, "privilege SSH session control failed"),
        kind=kind,
        code=code,
        output_complete=output_complete,
    )


def _decode_hex(text: str, length: int, message: str) -> bytes:
    if (
        len(text) != length * 2
        or re.fullmatch(rf"[0-9a-f]{{{length * 2}}}", text) is None
    ):
        raise SSHSessionError(message)
    try:
        value = bytes.fromhex(text)
    except ValueError as error:
        raise SSHSessionError(message) from error
    _nonzero_bytes(value, length, message)
    return value


def _decode_object(payload: bytes, message: str) -> dict[str, object]:
    try:
        text = payload.decode("utf-8")
        value: object = json.loads(text, object_pairs_hook=_JSONObject)
    except (UnicodeDecodeError, json.JSONDecodeError, SSHSessionError) as error:
        raise SSHSessionError(message) from error
    if not isinstance(value, _JSONObject):
        raise SSHSessionError(message)
    return value.values


def _send_frame(stream: socket.socket, value: Mapping[str, _JSONScalar]) -> None:
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(payload) > _MAX_FRAME_BYTES:
        raise SSHSessionError("privilege SSH session control failed")
    stream.sendall(struct.pack(">I", len(payload)) + payload)


def _receive_frame(stream: socket.socket) -> dict[str, object]:
    header = _read_exact(stream, 4)
    size = struct.unpack(">I", header)[0]
    if size == 0 or size > _MAX_FRAME_BYTES:
        raise SSHSessionError("privilege SSH session control failed")
    return _decode_object(
        _read_exact(stream, size), "privilege SSH session control failed"
    )


def _read_exact(stream: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.recv(remaining)
        if not chunk:
            raise SSHSessionError("privilege SSH session control failed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
