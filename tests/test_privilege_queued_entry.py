"""The wrapper's remote branch remains in its original process and never falls back."""

from __future__ import annotations

from typing import TYPE_CHECKING

from privilege_enrollment import load_root_owned
from privilege_enrollment_builder import render_enrollment
from privilege_queued_runtime import QueuedExecutionResult
from test_privilege_enrollment_builder import enrollment_request

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_entry_preserves_runtime_exit_and_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import privilege_queued_entry as entry

    path = tmp_path / "enrollment.json"
    path.write_bytes(render_enrollment(enrollment_request()).public_enrollment.contents)
    import os

    enrollment = load_root_owned(path, owner_uid=os.getuid())
    monkeypatch.setattr(entry, "load_production_enrollment", lambda: enrollment)

    class Runtime:
        def run(
            self,
            argv: tuple[bytes, ...],
            *,
            stdout_fd: int,
            stderr_fd: int,
            report_request_id: object,
        ) -> QueuedExecutionResult:
            assert argv == (b"/usr/bin/false",)
            assert (stdout_fd, stderr_fd) == (1, 2)
            del report_request_id
            return QueuedExecutionResult(
                b"q" * 16, None, 2, 2, False, "output incomplete"
            )

    def runtime_factory(machine: str) -> Runtime:
        assert machine == enrollment.local_machine
        return Runtime()

    monkeypatch.setattr(entry, "make_runtime", runtime_factory)
    assert entry.main(("/usr/bin/false",)) == 2
    assert capsys.readouterr().out == ""
