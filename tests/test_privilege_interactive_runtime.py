"""Interactive runtime owns separate operation sockets and trusted account defaults."""

from __future__ import annotations

import os
import pwd
import socket
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

import pytest
from privilege_cli import TransportUnavailable, parse_request
from privilege_interactive_runtime import (
    enter,
    interactive_launch_request,
)
from privilege_local_channel import BrokerSocketEndpoint, LocalBrokerChannel
from privilege_scope_launch import InteractiveTopology
from test_privilege_inbox_approval_entry import inbox_test_enrollment


def test_launch_leaves_root_fixed_environment_to_native_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enrollment = inbox_test_enrollment(tmp_path)
    selected = enrollment.select_by_key_label(
        requester="main", target="basement", seat="main", key_label="YubiKey 0406"
    )

    def isatty(_fd: int) -> bool:
        return False

    monkeypatch.setattr(os, "isatty", isatty)

    def account(_uid: int) -> pwd.struct_passwd:
        return pwd.struct_passwd(
            ("trusted", "x", 1000, 1000, "", "/home/trusted", "/bin/bash")
        )

    monkeypatch.setattr(pwd, "getpwuid", account)
    monkeypatch.setenv("HOME", "/tmp/attacker")
    request = parse_request(("enter", "--seat", "main", "--key", "0406"))
    launch = interactive_launch_request(request, selected)
    assert launch.topology is InteractiveTopology.PIPES
    assert launch.argv == ()
    assert launch.cwd == b"/home/trusted"
    assert launch.environment == (b"LANG=C.UTF-8",)
    assert not any(
        entry.startswith((b"HOME=", b"USER=", b"LOGNAME=", b"SHELL=", b"PATH="))
        for entry in launch.environment
    )
    assert all(b"attacker" not in entry for entry in launch.environment)


def test_launch_can_force_pipes_for_a_transient_ssh_root_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A terminal-bearing SSH session must not merge the child's standard streams."""
    enrollment = inbox_test_enrollment(tmp_path)
    selected = enrollment.select_by_key_label(
        requester="main", target="basement", seat="main", key_label="YubiKey 0406"
    )

    def isatty(_fd: int) -> bool:
        return True

    monkeypatch.setattr(os, "isatty", isatty)

    launch = interactive_launch_request(
        parse_request(("enter", "--seat", "main", "--key", "0406")),
        selected,
        topology=InteractiveTopology.PIPES,
    )

    assert launch.topology is InteractiveTopology.PIPES


def test_enter_rejects_wrong_account_before_broker_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enrollment = inbox_test_enrollment(tmp_path)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    with pytest.raises(TransportUnavailable, match="local enrolled account"):
        enter(
            parse_request(("enter", "--seat", "main", "--key", "0406")),
            enrollment,
        )


def test_dispatch_failure_preserves_known_native_terminal_status() -> None:
    from privilege_interactive_runtime import interactive_response
    from privilege_safe_diagnostic import QueuedDiagnostic
    from privilege_scope_launch import InteractiveExitKind, InteractiveExitRecord
    from privilege_terminal_proxy import InteractiveProxyResult

    terminal = InteractiveExitRecord(
        b"r" * 16, b"s" * 16, 42, 100, InteractiveExitKind.EXITED, 17
    )
    response = interactive_response(
        InteractiveProxyResult(terminal, True, 17, None),
        dispatch_failed=True,
        dispatch_diagnostic=QueuedDiagnostic("notification", b"q" * 16),
    )
    assert response.exit_status == 17
    assert response.diagnostic is not None
    assert "approval outcome" in response.diagnostic
    assert "notification" in response.diagnostic
    assert (b"q" * 16).hex() in response.diagnostic
    unknown = interactive_response(
        InteractiveProxyResult(None, False, 74, None), dispatch_failed=True
    )
    assert unknown.exit_status == 74


def test_background_loop_polls_empty_then_finishes_one_operation_before_the_next_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    import privilege_interactive_runtime as runtime
    from privilege_direct_queued_controller import DirectQueuedControllerEmptyQueue
    from privilege_inbox_dispatch import InboxApprovalDispatchFactory
    from privilege_inbox_wire import InboxRegistrationChallenge
    from privilege_safe_diagnostic import QueuedDiagnostic
    from privilege_scope_client import InteractiveScopeSession
    from privilege_scope_launch import InteractiveLaunchPrepared

    enrollment = inbox_test_enrollment(tmp_path)
    selected = enrollment.select_by_key_label(
        requester="main", target="basement", seat="main", key_label="YubiKey 0406"
    )
    registration = InboxRegistrationChallenge(
        selected.route_id,
        b"s" * 16,
        b"i" * 32,
        selected.key.fingerprint.encode("ascii"),
        7,
    )
    monkeypatch.setattr(
        InteractiveScopeSession,
        "inbox_registration",
        property(lambda _self: registration),
    )
    pairs = [socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET) for _ in range(3)]
    sockets = [pairs[0][0], pairs[1][0]]

    def opened(_endpoint: BrokerSocketEndpoint) -> socket.socket:
        return sockets.pop(0)

    monkeypatch.setattr(runtime, "open_verified_broker_socket", opened)
    done = threading.Event()
    controllers: list[object] = []
    targets: list[object] = []
    channels: list[object] = []

    def target_factory(**kwargs: object) -> object:
        channels.append(kwargs["channel"])
        return object()

    monkeypatch.setattr(runtime, "TargetExchangeClient", target_factory)

    def dispatch(
        self: InboxApprovalDispatchFactory, _registration: InboxRegistrationChallenge
    ) -> None:
        controllers.append(self.controller)
        targets.append(self.target)
        if len(controllers) == 1:
            raise DirectQueuedControllerEmptyQueue("empty")
        if len(controllers) == 2:
            return
        done.set()
        raise ValueError("later operation unavailable; do not retry")

    monkeypatch.setattr(InboxApprovalDispatchFactory, "run_next", dispatch)
    session = InteractiveScopeSession(
        client=pairs[2][0],
        pidfd=os.open("/dev/null", os.O_RDONLY),
        prepared=InteractiveLaunchPrepared(
            selected.route_id, b"s" * 16, b"a" * 32, 42, 100, 1_000_000_000
        ),
    )
    loop = runtime.InteractiveInboxDispatchLoop(
        selected, time.monotonic() + 1, policy_generation=7
    )
    try:
        loop.start(session)
        assert done.wait(1)
        deadline = time.monotonic() + 1
        pause = threading.Event()
        while not loop.failed and time.monotonic() < deadline:
            pause.wait(0.001)
        assert len(sockets) == 2, (
            "operation sockets open only when an operation is sent"
        )
        assert all(isinstance(channel, LocalBrokerChannel) for channel in channels)
    finally:
        loop.close()
        session.close()
        for left, right in pairs:
            left.close()
            right.close()
    assert loop.failed
    assert loop.diagnostic == QueuedDiagnostic("notification")
    assert len(controllers) == 3
    assert len({id(controller) for controller in controllers}) == 3
    assert len({id(target) for target in targets}) == 3
    assert pairs[0][0].fileno() == -1
    assert pairs[1][0].fileno() == -1


def test_background_loop_finishes_two_distinct_requests_in_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time
    from dataclasses import dataclass

    import privilege_interactive_runtime as runtime
    from privilege_direct_queued_controller import DirectQueuedControllerEmptyQueue
    from privilege_inbox_dispatch import InboxApprovalDispatchFactory
    from privilege_inbox_wire import InboxRegistrationChallenge
    from privilege_scope_client import InteractiveScopeSession
    from privilege_scope_launch import InteractiveLaunchPrepared

    enrollment = inbox_test_enrollment(tmp_path)
    selected = enrollment.select_by_key_label(
        requester="main", target="basement", seat="main", key_label="YubiKey 0406"
    )
    registration = InboxRegistrationChallenge(
        selected.route_id,
        b"s" * 16,
        b"i" * 32,
        selected.key.fingerprint.encode("ascii"),
        7,
    )
    monkeypatch.setattr(
        InteractiveScopeSession,
        "inbox_registration",
        property(lambda _self: registration),
    )
    first_started = threading.Event()
    finish_first = threading.Event()
    first_finished = threading.Event()
    second_finished = threading.Event()
    request_ids = [b"a" * 16, b"b" * 16]

    @dataclass(frozen=True, slots=True)
    class Controller:
        request_id: bytes

    def controller_factory(**kwargs: object) -> Controller:
        del kwargs
        if request_ids:
            return Controller(request_ids.pop(0))
        return Controller(b"c" * 16)

    def target_factory(**kwargs: object) -> object:
        del kwargs
        return object()

    monkeypatch.setattr(runtime, "DirectQueuedControllerClient", controller_factory)
    monkeypatch.setattr(runtime, "TargetExchangeClient", target_factory)

    def dispatch(
        self: InboxApprovalDispatchFactory, _registration: InboxRegistrationChallenge
    ) -> None:
        assert isinstance(self.controller, Controller)
        if self.controller.request_id == b"a" * 16:
            first_started.set()
            assert finish_first.wait(1)
            first_finished.set()
            return
        if self.controller.request_id == b"b" * 16:
            assert first_finished.is_set()
            second_finished.set()
            raise DirectQueuedControllerEmptyQueue("queue drained")
        raise DirectQueuedControllerEmptyQueue("queue drained")

    monkeypatch.setattr(InboxApprovalDispatchFactory, "run_next", dispatch)
    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    session = InteractiveScopeSession(
        client=client,
        pidfd=os.open("/dev/null", os.O_RDONLY),
        prepared=InteractiveLaunchPrepared(
            selected.route_id, b"s" * 16, b"a" * 32, 42, 100, 1_000_000_000
        ),
    )
    loop = runtime.InteractiveInboxDispatchLoop(
        selected, time.monotonic() + 1, policy_generation=7
    )
    try:
        loop.start(session)
        assert first_started.wait(1)
        assert not second_finished.is_set()
        finish_first.set()
        assert second_finished.wait(1)
    finally:
        loop.close()
        session.close()
        peer.close()
    assert not loop.failed
