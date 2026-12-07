"""Optional display-only context supplied by an agent that asks for authentication."""

from __future__ import annotations

import json
from typing import NotRequired, TypedDict, cast

from authprompts.base.textutil import clean

ENVIRONMENT_VARIABLE = "OMARCHY_AUTH_AGENT_CONTEXT"
MAX_RAW_BYTES = 3072


class AgentContext(TypedDict):
    """Bounded agent-supplied display text, never used for authorization."""

    agent: NotRequired[str]
    session: NotRequired[str]
    cwd: NotRequired[str]
    reason: NotRequired[str]


def normalize(value: object) -> AgentContext | None:
    """Return safe known fields from one decoded JSON value, or no context."""
    if not isinstance(value, dict):
        return None
    fields = cast("dict[str, object]", value)
    result: AgentContext = {}
    for field, limit in (
        ("agent", 512),
        ("session", 512),
        ("cwd", 1024),
        ("reason", 512),
    ):
        field_value = fields.get(field)
        if isinstance(field_value, str) and (cleaned := clean(field_value, limit)):
            result[field] = cleaned
    return result or None


def parse(value: str | None) -> AgentContext | None:
    """Decode then normalize one small JSON object, or return no context."""
    if value is None or len(value.encode("utf-8", errors="replace")) > MAX_RAW_BYTES:
        return None
    try:
        decoded: object = json.loads(value)
    except json.JSONDecodeError, RecursionError:
        return None
    return normalize(decoded)
