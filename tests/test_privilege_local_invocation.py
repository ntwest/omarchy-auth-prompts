"""Local inspection stays unprivileged and binds the exact executable path."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass
class _Capture:
    packet: bytes
    commands: list[tuple[str, ...]] = field(default_factory=list)

    def capture(
        self,
        argv: tuple[str, ...],
        *,
        environment: Mapping[str, str],
        maximum_bytes: int,
        timeout_seconds: float,
    ) -> bytes:
        assert environment == {"PATH": "/usr/bin:/bin"}
        assert maximum_bytes == 8192
        assert timeout_seconds == 5.0
        self.commands.append(argv)
        return self.packet


def test_local_inspection_binds_exact_path_without_a_shell_or_authentication() -> None:
    from privilege_local_invocation import InstalledLocalInvocationInspector

    path = b"/usr/bin/ls"
    identity = b"a" * 128
    capture = _Capture(
        b"PEXI\1"
        + len(path).to_bytes(4, "big")
        + path
        + len(identity).to_bytes(4, "big")
        + identity
    )
    inspector = InstalledLocalInvocationInspector(
        output_machine="main", capture=capture
    )

    invocation = inspector.inspect((path, b"argument with spaces"))

    assert invocation.argv == (path, b"argument with spaces")
    assert invocation.executable_identity == identity
    assert invocation.output_machine == b"main"
    assert invocation.output_uid == 1000
    assert invocation.working_directory == b"/"
    assert capture.commands == [
        ("/usr/libexec/omarchy-privilege/privilege-invocation-inspect", "/usr/bin/ls")
    ]


def test_local_inspection_refuses_changed_path_and_relative_executables() -> None:
    from privilege_local_invocation import InstalledLocalInvocationInspector

    capture = _Capture(
        b"PEXI\1"
        + (2).to_bytes(4, "big")
        + b"/x"
        + (128).to_bytes(4, "big")
        + b"a" * 128
    )
    inspector = InstalledLocalInvocationInspector(
        output_machine="main", capture=capture
    )
    with pytest.raises(ValueError):
        inspector.inspect((b"relative",))
    assert not capture.commands
    with pytest.raises(ValueError):
        inspector.inspect((b"/usr/bin/true",))
