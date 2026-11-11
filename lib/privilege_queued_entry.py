"""Original-requester entry used only after the wrapper selected a remote scope."""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING

from privilege_enrollment import load_production_enrollment
from privilege_local_invocation import InstalledLocalInvocationInspector
from privilege_queued_runtime import QueuedRequesterRuntime

if TYPE_CHECKING:
    from collections.abc import Sequence


def make_runtime(machine: str) -> QueuedRequesterRuntime:
    """Build only the local inspector and original-process queue client."""
    return QueuedRequesterRuntime(
        inspector=InstalledLocalInvocationInspector(output_machine=machine)
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Submit once; emit diagnostics only on stderr and never run local pkexec."""
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    try:
        enrollment = load_production_enrollment()
        if enrollment.policy_generation <= 0:
            raise ValueError("authoritative policy generation is unavailable")
        result = make_runtime(enrollment.local_machine).run(
            tuple(os.fsencode(argument) for argument in arguments),
            stdout_fd=1,
            stderr_fd=2,
            report_request_id=lambda _request_id: None,
        )
    except (OSError, ValueError) as error:
        print(
            f"pkexec-queued: remote privilege request refused: {error}", file=sys.stderr
        )
        return 69
    if result.diagnostic is not None:
        request = (
            "" if result.request_id is None else f" request {result.request_id.hex()}"
        )
        print(f"pkexec-queued:{request} {result.diagnostic}", file=sys.stderr)
    return result.client_exit_status


if __name__ == "__main__":
    raise SystemExit(main())
