"""Read-only local executable inspection; the native launcher remeasures authority."""

from __future__ import annotations

import hashlib
import os
import re
from typing import TYPE_CHECKING, final

from privilege_invocation import (
    BoundedInspectionCapture,
    InvocationInspectionError,
    decode_executable_inspection,
)
from privilege_protocol import (
    MAX_RENDERED_COMMAND_BYTES,
    Invocation,
    validate_pkexec_strings,
)

if TYPE_CHECKING:
    from privilege_invocation import InspectionCapture


@final
class InstalledLocalInvocationInspector:
    """Measure only the exact local target and fixed version-one environment."""

    def __init__(
        self, *, output_machine: str, capture: InspectionCapture | None = None
    ) -> None:
        if (
            os.getuid() != 1000
            or re.fullmatch(r"[a-z][a-z0-9-]{0,62}", output_machine) is None
        ):
            raise InvocationInspectionError(
                "local inspection requires the enrolled account and machine"
            )
        self._machine = output_machine.encode("ascii")
        self._capture = BoundedInspectionCapture() if capture is None else capture

    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        validate_pkexec_strings(argv, display_limit=MAX_RENDERED_COMMAND_BYTES)
        if not argv or not argv[0].startswith(b"/") or b".." in argv[0].split(b"/"):
            raise InvocationInspectionError(
                "local inspection needs a canonical absolute executable"
            )
        packet = self._capture.capture(
            (
                "/usr/libexec/omarchy-privilege/privilege-invocation-inspect",
                argv[0].decode("utf-8"),
            ),
            environment={"PATH": "/usr/bin:/bin"},
            maximum_bytes=8192,
            timeout_seconds=5.0,
        )
        return Invocation(
            argv=argv,
            executable_path=argv[0],
            executable_identity=decode_executable_inspection(
                packet, expected_path=argv[0]
            ),
            working_directory=b"/",
            environment_policy=hashlib.sha256(
                b"omarchy-stock-pkexec-environment-v1"
            ).digest(),
            output_machine=self._machine,
            output_uid=1000,
        )
