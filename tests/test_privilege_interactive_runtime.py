"""Interactive runtime owns separate operation sockets and trusted account defaults."""

from __future__ import annotations

import os
import pwd
import socket
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from privilege_local_channel import BrokerSocketEndpoint

import pytest
from privilege_cli import TransportUnavailable, parse_request
from privilege_interactive_runtime import (
    InboxOperationChannel,
    enter,
    interactive_launch_request,
)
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


def test_operation_channel_reuses_socket_for_distinct_packets() -> None:
    client, broker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    seen: list[bytes] = []

    def serve() -> None:
        for _ in range(2):
            frame = broker.recv(65536)
            seen.append(frame)
            broker.sendall(b"reply:" + frame)

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        channel = InboxOperationChannel(client)
        assert channel.exchange(b"first") == b"reply:first"
        assert channel.exchange(b"second") == b"reply:second"
    finally:
        client.close()
        broker.close()
    thread.join(timeout=1)
    assert not thread.is_alive()
    assert seen == [b"first", b"second"]


def test_operation_channel_rejects_control_metadata() -> None:
    client, broker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    descriptor = os.open("/dev/null", os.O_RDONLY)
    try:
        import struct

        broker.sendmsg(
            [b"reply"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", descriptor))],
        )
        with pytest.raises(TransportUnavailable, match="invalid inbox"):
            InboxOperationChannel(client).exchange(b"request")
    finally:
        os.close(descriptor)
        client.close()
        broker.close()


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
    from privilege_scope_launch import InteractiveExitKind, InteractiveExitRecord
    from privilege_terminal_proxy import InteractiveProxyResult

    terminal = InteractiveExitRecord(
        b"r" * 16, b"s" * 16, 42, 100, InteractiveExitKind.EXITED, 17
    )
    response = interactive_response(
        InteractiveProxyResult(terminal, True, 17, None), dispatch_failed=True
    )
    assert response.exit_status == 17
    assert response.diagnostic is not None
    assert "approval outcome" in response.diagnostic
    unknown = interactive_response(
        InteractiveProxyResult(None, False, 74, None), dispatch_failed=True
    )
    assert unknown.exit_status == 74


def test_background_loop_only_polls_explicit_empty_and_closes_owned_sockets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time
    from typing import Never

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
    pairs = [socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET) for _ in range(3)]
    sockets = [pairs[0][0], pairs[1][0]]

    def opened(_endpoint: BrokerSocketEndpoint) -> socket.socket:
        return sockets.pop(0)

    monkeypatch.setattr(runtime, "open_verified_broker_socket", opened)
    done = threading.Event()
    controllers: list[object] = []
    targets: list[object] = []

    def dispatch(
        self: InboxApprovalDispatchFactory, _registration: InboxRegistrationChallenge
    ) -> Never:
        controllers.append(self.controller)
        targets.append(self.target)
        if len(controllers) == 1:
            raise DirectQueuedControllerEmptyQueue("empty")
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
    finally:
        loop.close()
        session.close()
        for left, right in pairs:
            left.close()
            right.close()
    assert loop.failed
    assert len(controllers) == 2
    assert controllers[0] is not controllers[1]
    assert targets[0] is not targets[1]
    assert pairs[0][0].fileno() == -1
    assert pairs[1][0].fileno() == -1
