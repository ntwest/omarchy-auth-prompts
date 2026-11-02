"""Production CLI composition preserves refusal and authenticated terminal results."""

from __future__ import annotations

import os
from dataclasses import replace
from typing import TYPE_CHECKING, Never

import pytest
from privilege_cli import PrivilegeCLIResponse, TransportUnavailable, parse_request

if TYPE_CHECKING:
    from pathlib import Path

    from privilege_cli import ParsedRequest
    from privilege_enrollment import PrivilegeEnrollment


def test_status_uses_detached_recovery_without_loading_or_opening_routes() -> None:
    from privilege_cli_runtime import ProductionPrivilegeRuntime

    class Status:
        def request(self, request: object) -> PrivilegeCLIResponse:
            del request
            return PrivilegeCLIResponse(2)

    def unexpected() -> Never:
        pytest.fail("status must resolve its own checked existing transports")

    runtime = ProductionPrivilegeRuntime(
        enrollment_loader=unexpected, status_runtime=Status()
    )
    response = runtime.request(
        parse_request(("status", "--on", "main", "--request", "ab" * 16))
    )
    assert response.exit_status == 2


def test_onward_open_refuses_before_enrollment_or_connection() -> None:
    from privilege_cli_runtime import ProductionPrivilegeRuntime

    def unexpected() -> Never:
        pytest.fail("unsupported onward route must refuse before side effects")

    runtime = ProductionPrivilegeRuntime(enrollment_loader=unexpected)
    with pytest.raises(TransportUnavailable, match="onward"):
        runtime.request(
            parse_request(
                ("open", "--on", "main", "--key", "0406", "--allow", "basement")
            )
        )


def test_hidden_entry_rechecks_route_and_key_before_scope_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import privilege_cli_runtime as runtime_module
    from privilege_enrollment import load_root_owned
    from privilege_enrollment_builder import render_enrollment
    from privilege_entry_transport import (
        RemoteEntryRequest,
        encode_remote_entry_request,
    )
    from test_privilege_enrollment_builder import enrollment_request

    path = tmp_path / "public.json"
    path.write_bytes(
        render_enrollment(
            replace(enrollment_request(), local_machine="main")
        ).public_enrollment.contents
    )
    enrollment = load_root_owned(path, owner_uid=os.getuid())
    selected = enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )
    request = RemoteEntryRequest(
        "run",
        "main",
        "main",
        "laptop",
        selected.key.fingerprint,
        "0406",
        selected.route_id,
        120,
        ("/usr/bin/false",),
    )
    calls: list[ParsedRequest] = []

    def enter(
        parsed: ParsedRequest, checked: PrivilegeEnrollment
    ) -> PrivilegeCLIResponse:
        assert checked is enrollment
        calls.append(parsed)
        return PrivilegeCLIResponse(2)

    monkeypatch.setattr(runtime_module, "enter", enter)
    runtime = runtime_module.ProductionPrivilegeRuntime(
        enrollment_loader=lambda: enrollment
    )
    with pytest.raises(TransportUnavailable, match="route or key"):
        runtime.remote_entry(
            encode_remote_entry_request(replace(request, route_id=b"x" * 16))
        )
    assert calls == []
    assert runtime.remote_entry(encode_remote_entry_request(request)).exit_status == 2
    assert len(calls) == 1
    assert calls[0].operation == "enter"
    assert calls[0].approval_seat == "laptop"
    assert calls[0].argv == (
        "/home/ntw/.local/bin/privilege-seat",
        "run",
        "--on",
        "main",
        "--approval-ttl",
        "120s",
        "--",
        "/usr/bin/false",
    )
