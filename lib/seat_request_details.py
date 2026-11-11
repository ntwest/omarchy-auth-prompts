"""Bounded display-only details reported by a delegated job helper."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import agent_context
from textutil import clean

if TYPE_CHECKING:
    from agent_context import AgentContext
    from seat_policy import Json

MAX_DETAILS_BYTES = 4096
MAX_PROGRAM = 256


@dataclass(frozen=True)
class RemoteRequestDetails:
    """A remote helper's own child identity and optional app-supplied text."""

    pid: int | None = None
    start: int | None = None
    program: str | None = None
    agent_context: AgentContext | None = None

    def encode(self) -> str:
        """Return the normalized display report, or no optional metadata."""
        if self.pid is not None and self.start is not None and self.program is not None:
            return report(self.pid, self.start, self.program, self.agent_context)
        return (
            ""
            if self.agent_context is None
            else _encoded({"agent_context": _agent_json(self.agent_context)})
        )


def _load(value: str) -> Json | None:
    try:
        if len(value.encode("utf-8", errors="replace")) > MAX_DETAILS_BYTES:
            return None
        decoded: Json = json.loads(value)
    except json.JSONDecodeError, RecursionError, UnicodeError:
        return None
    return decoded


def _encoded(value: Json) -> str:
    try:
        encoded = json.dumps(value, separators=(",", ":"))
    except TypeError, ValueError, RecursionError:
        return ""
    return (
        encoded
        if len(encoded.encode("utf-8", errors="replace")) <= MAX_DETAILS_BYTES
        else ""
    )


def _agent_json(value: AgentContext) -> dict[str, Json]:
    result: dict[str, Json] = {}
    for name in ("agent", "session", "cwd", "reason"):
        item = value.get(name)
        if isinstance(item, str):
            result[name] = item
    return result


def submission(agent: AgentContext | None) -> str:
    """Encode only application-provided fields for the remote helper."""
    return "" if agent is None else _encoded({"agent_context": _agent_json(agent)})


def submission_agent(value: str) -> AgentContext | None:
    """Read only an optional normalized agent context from bootstrap input."""
    decoded = _load(value)
    if not isinstance(decoded, dict):
        return None
    return agent_context.normalize(decoded.get("agent_context"))


def invocation(command: list[str]) -> str:
    """Return a bounded requested executable basename, never a kernel comm claim."""
    if not command:
        return ""
    return clean(Path(command[0]).name, MAX_PROGRAM)


def report(
    pid: int,
    start: int,
    program: str,
    agent: AgentContext | None,
) -> str:
    """Encode a remote helper report for the existing readiness frame."""
    if not 0 < pid <= 2**31 - 1 or not 0 < start <= 10**20 - 1:
        return ""
    safe_program = clean(program, MAX_PROGRAM)
    if not safe_program:
        return ""
    value: dict[str, Json] = {"pid": pid, "start": start, "program": safe_program}
    if agent is not None:
        value["agent_context"] = _agent_json(agent)
    return _encoded(value)


def decode(value: object) -> RemoteRequestDetails | None:
    """Validate one report string while making malformed optional data disappear."""
    if not isinstance(value, str):
        return None
    decoded = _load(value)
    if not isinstance(decoded, dict):
        return None
    pid, start, program = (decoded.get(name) for name in ("pid", "start", "program"))
    safe_program = clean(program, MAX_PROGRAM) if isinstance(program, str) else ""
    agent = agent_context.normalize(decoded.get("agent_context"))
    if (
        type(pid) is int
        and 0 < pid <= 2**31 - 1
        and type(start) is int
        and 0 < start <= 10**20 - 1
        and bool(safe_program)
        and safe_program == program
    ):
        return RemoteRequestDetails(pid, start, safe_program, agent)
    return None if agent is None else RemoteRequestDetails(agent_context=agent)
