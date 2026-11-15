"""Best-effort fixed diagnostics for root-approval failure tracing."""

from __future__ import annotations

import syslog
import time
from typing import Literal

type DiagnosticComponent = Literal[
    "popup-shell", "root-seat-controller", "seat-admission-channel"
]
type DiagnosticEvent = Literal[
    "status",
    "summon",
    "close",
    "begin",
    "target-probe",
    "admit",
    "approval",
    "cleanup-close",
    "cleanup-cancel",
    "exchange",
]
type DiagnosticOutcome = Literal[
    "start",
    "ok",
    "timeout",
    "os-error",
    "exit",
    "unexpected-output",
    "rejected",
    "peer-changed",
    "interrupted",
    "value-error",
    "other-error",
]
type DiagnosticOperation = Literal[
    "status", "summon", "close", "begin", "admit", "cancel", "approval"
]
type DiagnosticStage = Literal[
    "connect", "peer-before", "send", "receive", "peer-after"
]


def elapsed_milliseconds(started_nanoseconds: int) -> int:
    """Return a bounded nonnegative elapsed duration for a diagnostic event."""
    return max(0, (time.monotonic_ns() - started_nanoseconds) // 1_000_000)


def log_event(
    component: DiagnosticComponent,
    event: DiagnosticEvent,
    outcome: DiagnosticOutcome,
    *,
    elapsed_ms: int | None = None,
    operation: DiagnosticOperation | None = None,
    stage: DiagnosticStage | None = None,
) -> None:
    """Send a fixed-field event to syslog without affecting authentication."""
    fields = [
        "ntw.privilege-seat",
        f"component={component}",
        f"event={event}",
        f"outcome={outcome}",
    ]
    if operation is not None:
        fields.append(f"operation={operation}")
    if stage is not None:
        fields.append(f"stage={stage}")
    if elapsed_ms is not None:
        fields.append(f"elapsed_ms={max(0, elapsed_ms)}")
    try:
        syslog.syslog(syslog.LOG_INFO, " ".join(fields))
    except Exception:
        # Diagnostics are advisory and must never change approval control flow.
        return
