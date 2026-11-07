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


@pytest.mark.parametrize("inbox_refuses", [False, True])
def test_each_remote_command_requires_a_ready_scope_controller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inbox_refuses: bool
) -> None:
    import privilege_cli_runtime as runtime_module
    from privilege_connection import ConnectionStatus
    from privilege_enrollment import load_root_owned
    from privilege_enrollment_builder import render_enrollment
    from privilege_inbox_management import InboxManagementError, InboxState
    from privilege_route_client import RouteLease
    from privilege_ssh import PrivilegeSshLease, PrivilegeSshPaths
    from test_privilege_enrollment_builder import enrollment_request

    path = tmp_path / "public.json"
    path.write_bytes(
        render_enrollment(
            replace(enrollment_request(), local_machine="laptop")
        ).public_enrollment.contents
    )
    enrollment = load_root_owned(path, owner_uid=os.getuid())
    selected = enrollment.select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0406"
    )
    lease = PrivilegeSshLease.open(
        paths=PrivilegeSshPaths.for_runtime(tmp_path / "runtime"),
        host=selected.host,
        now=10.0,
        lifetime_seconds=120,
    )
    events: list[str] = []

    class Routes:
        def list_routes(self) -> list[RouteLease]:
            return [
                RouteLease(
                    selected.route_id, 60_000_000_000, selected.key.fingerprint.encode()
                )
            ]

    class Provider:
        def status(self) -> ConnectionStatus:
            return ConnectionStatus("connected", 60, lease)

    class Inbox:
        def open(self, route_id: bytes, selected_key: bytes) -> InboxState:
            assert route_id == selected.route_id
            assert selected_key == selected.key.fingerprint.encode()
            events.append("controller")
            if inbox_refuses:
                raise InboxManagementError("controller unavailable")
            return InboxState.ready

    def routes() -> Routes:
        return Routes()

    def provider(_selected: object) -> Provider:
        return Provider()

    def remote_entry(*_args: object) -> PrivilegeCLIResponse:
        events.append("command")
        return PrivilegeCLIResponse(0)

    monkeypatch.setattr(
        runtime_module.ProductionPrivilegeRuntime, "_routes", staticmethod(routes)
    )
    monkeypatch.setattr(runtime_module, "_provider", provider)
    monkeypatch.setattr(runtime_module, "InboxManagementClient", Inbox)
    monkeypatch.setattr(runtime_module, "run_remote_entry", remote_entry)
    runtime = runtime_module.ProductionPrivilegeRuntime(
        enrollment_loader=lambda: enrollment
    )
    request = parse_request(("run", "--on", "main", "--", "/usr/bin/true"))
    if inbox_refuses:
        with pytest.raises(TransportUnavailable, match="controller unavailable"):
            runtime.request(request)
        assert events == ["controller"]
    else:
        assert runtime.request(request).exit_status == 0
        assert runtime.request(request).exit_status == 0
        assert events == ["controller", "command", "controller", "command"]
