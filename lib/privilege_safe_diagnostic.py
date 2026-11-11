"""Safe, bounded diagnostics for uncertain queued approval operations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

DiagnosticStage = Literal["prepare", "readiness", "turn", "notification"]


def _valid_request_id(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == 16 and any(value)


@dataclass(frozen=True, slots=True)
class QueuedDiagnostic:
    """One fixed stage and an optional previously validated request identifier."""

    stage: DiagnosticStage
    request_id: bytes | None = None

    def __post_init__(self) -> None:
        if self.stage not in ("prepare", "readiness", "turn", "notification"):
            raise ValueError("diagnostic stage is invalid")
        if self.request_id is not None and not _valid_request_id(self.request_id):
            raise ValueError("diagnostic request identifier is invalid")

    def describe(self) -> str:
        """Return the bounded public form without protocol or exception contents."""
        if self.request_id is None:
            return f"interactive inbox approval outcome is unknown; do not replay ({self.stage})"
        return (
            "interactive inbox approval outcome is unknown; do not replay "
            f"({self.stage}; request ID {self.request_id.hex()})"
        )
