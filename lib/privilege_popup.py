"""Render one verified privilege challenge for the separate approval panel."""

from __future__ import annotations

import json
import math
import re
from typing import TYPE_CHECKING

from privilege_protocol import (
    MAX_RENDERED_COMMAND_BYTES,
    ProtocolError,
    validate_pkexec_strings,
)

if TYPE_CHECKING:
    from privilege_seat import CardContext
    from privilege_seat_v2 import CardContextV2

_KEY_LABEL = re.compile(r"[0-9A-Za-z_-]{1,16}\Z")
_HEX_ID = re.compile(r"[0-9a-f]{32}\Z")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_REPLY_SOCKET = re.compile(r"@omarchy-privilege-[1-9][0-9]*-[1-9][0-9]*-[0-9a-f]{32}\Z")
_CAPABILITY = {
    "version": 2,
    "completeContext": True,
    "requestCleanup": True,
    "combinedApproval": True,
    "boundInvocation": True,
    "boundReplySocket": True,
    "ready": False,
}
_MAX_SAFE_INTEGER = (1 << 53) - 1


class PopupProtocolError(ValueError):
    """The verified context cannot be safely presented or answered."""


def _safe_label(value: str) -> bool:
    return (
        bool(value)
        and len(value) <= 80
        and value.strip() == value
        and all(32 <= ord(character) <= 126 for character in value)
        and "unknown" not in value.casefold()
    )


def build_open_envelope(
    context: CardContext | CardContextV2,
    *,
    now_monotonic: float,
    now_epoch_ms: int,
    reply: str,
    request_key: str,
    reply_server_pid: int,
    reply_server_start: int,
) -> str:
    """Encode verified fields and one already-bound abstract reply socket."""
    remaining = context.approval_deadline_monotonic - now_monotonic
    reply_is_allowed = (
        _REPLY_SOCKET.fullmatch(reply) is not None
        and reply.endswith(f"-{reply_server_pid}-{request_key}")
        and len(reply) <= 107
    )
    if (
        not math.isfinite(remaining)
        or not 0 < remaining <= 600
        or not 0 < now_epoch_ms <= _MAX_SAFE_INTEGER - 600_000
        or _HEX_ID.fullmatch(context.request_id) is None
        or _HEX_ID.fullmatch(request_key) is None
        or not reply_is_allowed
        or not 0 < reply_server_pid <= _MAX_SAFE_INTEGER
        or not 0 < reply_server_start <= _MAX_SAFE_INTEGER
        or context.requesting_account != "ntw"
        or context.execution_account != "root"
        or _KEY_LABEL.fullmatch(context.selected_key) is None
        or _FINGERPRINT.fullmatch(context.key_fingerprint) is None
        or any(
            not _safe_label(label)
            for label in (context.requester, context.target, context.seat)
        )
        or not 1 <= len(context.argv_bytes) <= 64
        or not context.argv_bytes[0]
        or any(len(argument) > 4096 for argument in context.argv_bytes)
    ):
        raise PopupProtocolError("privilege context cannot be presented")
    try:
        validate_pkexec_strings(
            context.argv_bytes, display_limit=MAX_RENDERED_COMMAND_BYTES
        )
    except ProtocolError as exc:
        raise PopupProtocolError("privilege command cannot be presented") from exc
    remaining_ms = math.ceil(remaining * 1000)
    seconds = math.ceil(remaining)
    if not 0 < remaining_ms <= 600_000 or not 0 < seconds <= 600:
        raise PopupProtocolError("privilege approval deadline is invalid")
    card: dict[str, object] = {
        "capability": _CAPABILITY,
        "verified": True,
        "phase": "approval",
        "requestId": context.request_id,
        "requester": context.requester,
        "target": context.target,
        "seat": context.seat,
        "requesterUser": context.requesting_account,
        "executionUser": context.execution_account,
        "keyLabel": context.selected_key,
        "keyFingerprint": context.key_fingerprint,
        "expiresInSeconds": seconds,
        "expiresLabel": f"within {seconds} seconds",
        "argv": [list(argument) for argument in context.argv_bytes],
        "preview": False,
    }
    envelope: dict[str, object] = {
        "action": "open",
        "card": card,
        "deadlineEpochMs": now_epoch_ms + remaining_ms,
        "reply": reply,
        "replyServerPid": reply_server_pid,
        "replyServerStart": reply_server_start,
        "requestId": context.request_id,
        "requestKey": request_key,
    }
    return json.dumps(envelope, separators=(",", ":"), sort_keys=True)
