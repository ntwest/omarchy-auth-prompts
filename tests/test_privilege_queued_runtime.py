"""Original requester output, turn, and no-replay composition contracts."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, final, override

import pytest
from privilege_direct_queued_wire import QueuedCommandMode
from privilege_protocol import Invocation
from privilege_queued_requester_wire import (
    QueueCommandReceipt,
    QueuedCommandPhase,
    QueuedCommandReadiness,
    QueuedCommandStatus,
    QueuedCommandTerminal,
)
from privilege_requester_proof_wire import encode_invocation_record
from privilege_root_lifecycle import RoutingDecision
from privilege_router import ClassifiedPrivilegeScope
from privilege_scoped_relay import AuthenticationTurnLock

if TYPE_CHECKING:
    from pathlib import Path

_ROUTE = b"r" * 16
_REQUEST = b"q" * 16


@dataclass
class _Inspector:
    calls: list[tuple[bytes, ...]] = field(default_factory=list)

    def inspect(self, argv: tuple[bytes, ...]) -> Invocation:
        self.calls.append(argv)
        return Invocation(
            argv, argv[0], b"identity", b"/", b"environment", b"main", 1000
        )


@dataclass
class _Requester:
    terminal: QueuedCommandTerminal
    lose_query: bool = False
    submissions: int = 0
    queries: int = 0
    attachments: int = 0
    writers: list[int] = field(default_factory=list)

    def submit(
        self, invocation: Invocation, *, stdout_fd: int, stderr_fd: int
    ) -> QueueCommandReceipt:
        self.submissions += 1
        self.writers = [os.dup(stdout_fd), os.dup(stderr_fd)]
        return QueueCommandReceipt(
            _REQUEST,
            b"t" * 32,
            _ROUTE,
            hashlib.sha256(encode_invocation_record(invocation)).digest(),
            QueuedCommandMode.direct,
        )

    def readiness(self) -> QueuedCommandReadiness:
        return QueuedCommandReadiness(
            _REQUEST, _ROUTE, QueuedCommandPhase.prepared, 1_000_000_000
        )

    def attach_turn(self, _lock: AuthenticationTurnLock) -> None:
        self.attachments += 1

    def query(self) -> QueuedCommandTerminal:
        assert self.attachments == 1
        self.queries += 1
        if self.lose_query:
            raise OSError("reply lost")
        os.write(self.writers[0], b"nonempty stdout\n")
        os.write(self.writers[1], b"nonempty stderr\n")
        self.close()
        return self.terminal

    def close(self) -> None:
        for writer in self.writers:
            os.close(writer)
        self.writers.clear()


def test_original_requester_drains_two_streams_and_preserves_nonzero_exit(
    tmp_path: Path,
) -> None:
    from privilege_queued_runtime import QueuedRequesterRuntime

    inspector = _Inspector()
    requester = _Requester(
        QueuedCommandTerminal(_REQUEST, _ROUTE, QueuedCommandStatus.exited, 2)
    )
    reported: list[bytes] = []
    lock = AuthenticationTurnLock(os.open(os.devnull, os.O_RDONLY))
    runtime = QueuedRequesterRuntime(
        inspector=inspector,
        classifier=lambda: ClassifiedPrivilegeScope(RoutingDecision.REMOTE, _ROUTE),
        client_factory=lambda _route: requester,
        acquire_turn=lambda: lock,
    )
    with (tmp_path / "out").open("wb") as out, (tmp_path / "err").open("wb") as err:
        result = runtime.run(
            (b"/usr/bin/ls",),
            stdout_fd=out.fileno(),
            stderr_fd=err.fileno(),
            report_request_id=reported.append,
        )
        os.fstat(out.fileno())
        os.fstat(err.fileno())
    assert result.command_exit_status == 2
    assert result.client_exit_status == 2
    assert result.output_complete
    assert (tmp_path / "out").read_bytes() == b"nonempty stdout\n"
    assert (tmp_path / "err").read_bytes() == b"nonempty stderr\n"
    assert reported == [_REQUEST]
    assert requester.submissions == requester.attachments == requester.queries == 1
    assert lock.descriptor == -1


def test_lost_query_is_unknown_without_a_second_query_or_submission(
    tmp_path: Path,
) -> None:
    from privilege_queued_runtime import QueuedRequesterRuntime

    requester = _Requester(
        QueuedCommandTerminal(_REQUEST, _ROUTE, QueuedCommandStatus.exited, 0),
        lose_query=True,
    )
    runtime = QueuedRequesterRuntime(
        inspector=_Inspector(),
        classifier=lambda: ClassifiedPrivilegeScope(RoutingDecision.REMOTE, _ROUTE),
        client_factory=lambda _route: requester,
        acquire_turn=lambda: AuthenticationTurnLock(os.open(os.devnull, os.O_RDONLY)),
    )
    try:
        with (tmp_path / "out").open("wb") as out, (tmp_path / "err").open("wb") as err:
            result = runtime.run(
                (b"/usr/bin/true",),
                stdout_fd=out.fileno(),
                stderr_fd=err.fileno(),
                report_request_id=lambda _request: None,
            )
        assert result.request_id == _REQUEST
        assert result.terminal is None
        assert result.client_exit_status == 74
        assert requester.submissions == requester.queries == 1
    finally:
        requester.close()


def test_uncertain_scope_refuses_before_inspection_or_queue_submission() -> None:
    from privilege_queued_runtime import QueuedRequesterRuntime, QueuedRuntimeRefused

    inspector = _Inspector()
    runtime = QueuedRequesterRuntime(
        inspector=inspector,
        classifier=lambda: ClassifiedPrivilegeScope(RoutingDecision.REFUSE),
    )
    with pytest.raises(QueuedRuntimeRefused, match="scope"):
        runtime.run(
            (b"/usr/bin/true",),
            stdout_fd=1,
            stderr_fd=2,
            report_request_id=lambda _request: None,
        )
    assert not inspector.calls


def test_explicit_submission_refusal_is_known_and_never_retried(tmp_path: Path) -> None:
    from privilege_direct_queued_wire import DirectQueuedRefusal
    from privilege_queued_runtime import QueuedRequesterRuntime, QueuedRuntimeRefused
    from privilege_route_client import BrokerErrorCode

    @final
    class Refused(_Requester):
        @override
        def submit(
            self, invocation: Invocation, *, stdout_fd: int, stderr_fd: int
        ) -> QueueCommandReceipt:
            del invocation, stdout_fd, stderr_fd
            self.submissions += 1
            raise DirectQueuedRefusal(BrokerErrorCode.denied)

    requester = Refused(
        QueuedCommandTerminal(_REQUEST, _ROUTE, QueuedCommandStatus.not_started, None)
    )
    runtime = QueuedRequesterRuntime(
        inspector=_Inspector(),
        classifier=lambda: ClassifiedPrivilegeScope(RoutingDecision.REMOTE, _ROUTE),
        client_factory=lambda _route: requester,
    )
    with (
        (tmp_path / "out").open("wb") as out,
        (tmp_path / "err").open("wb") as err,
        pytest.raises(QueuedRuntimeRefused, match="explicitly refused"),
    ):
        runtime.run(
            (b"/usr/bin/true",),
            stdout_fd=out.fileno(),
            stderr_fd=err.fileno(),
            report_request_id=lambda _request: None,
        )
    assert requester.submissions == 1
    assert requester.attachments == requester.queries == 0
