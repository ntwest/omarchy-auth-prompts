"""Original-process command submission with concurrent bounded output draining."""

from __future__ import annotations

import fcntl
import math
import os
import stat
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol, final

from privilege_direct_queued_wire import DirectQueuedRefusal
from privilege_queued_requester_client import QueuedRequesterClient
from privilege_queued_requester_wire import QueuedCommandPhase, QueuedCommandStatus
from privilege_root_lifecycle import RoutingDecision
from privilege_router import classify_scope
from privilege_scoped_relay import acquire_authentication_turn_lock

if TYPE_CHECKING:
    from collections.abc import Callable

    from privilege_protocol import Invocation
    from privilege_queued_requester_wire import (
        QueueCommandReceipt,
        QueuedCommandReadiness,
        QueuedCommandTerminal,
    )
    from privilege_router import ClassifiedPrivilegeScope
    from privilege_scoped_relay import AuthenticationTurnLock

_BUFFER_BYTES = 65_536
_CHUNK_BYTES = 16_384
_QUERY_SECONDS = 0.025
_DRAIN_SECONDS = 0.5


class QueuedRuntimeRefused(ValueError):
    """Classification or command inputs refuse before queue submission."""


class LocalInvocationInspector(Protocol):
    def inspect(self, argv: tuple[bytes, ...]) -> Invocation: ...


class _Requester(Protocol):
    def submit(
        self, invocation: Invocation, *, stdout_fd: int, stderr_fd: int
    ) -> QueueCommandReceipt: ...
    def readiness(self) -> QueuedCommandReadiness: ...
    def attach_turn(self, lock: AuthenticationTurnLock, /) -> None: ...
    def query(self) -> QueuedCommandTerminal: ...


@dataclass(frozen=True, slots=True)
class QueuedExecutionResult:
    request_id: bytes | None
    terminal: QueuedCommandTerminal | None
    command_exit_status: int | None
    client_exit_status: int
    output_complete: bool
    diagnostic: str | None


@dataclass(slots=True)
class _Stream:
    source: int
    sink: int
    buffer: bytearray = field(default_factory=bytearray)
    eof: bool = False
    failed: bool = False

    def progress(self) -> None:
        if not self.eof and len(self.buffer) < _BUFFER_BYTES:
            try:
                data = os.read(
                    self.source, min(_CHUNK_BYTES, _BUFFER_BYTES - len(self.buffer))
                )
                if not data:
                    self.eof = True
                elif not self.failed:
                    self.buffer.extend(data)
            except BlockingIOError:
                # Buffered output can still drain while the producer has no new bytes.
                if not self.buffer:
                    return
            except OSError:
                self.failed = self.eof = True
        if self.buffer:
            try:
                count = os.write(self.sink, self.buffer[:_CHUNK_BYTES])
                if count <= 0:
                    self.failed = True
                else:
                    del self.buffer[:count]
            except BlockingIOError:
                return
            except OSError:
                self.failed = True
        if self.failed:
            # Keep draining a failed sink so a committed native child cannot block on us.
            self.buffer.clear()


def _sink(descriptor: int, owned: list[int]) -> int:
    details = os.fstat(descriptor)
    flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    if flags & os.O_ACCMODE == os.O_RDONLY:
        raise QueuedRuntimeRefused("command output sink is not writable")
    if stat.S_ISFIFO(details.st_mode) or stat.S_ISCHR(details.st_mode):
        reopened = os.open(
            f"/proc/self/fd/{descriptor}", os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC
        )
        owned.append(reopened)
        return reopened
    if not stat.S_ISREG(details.st_mode):
        raise QueuedRuntimeRefused("command output sink is unsupported")
    return descriptor


def _now(clock: Callable[[], float]) -> float:
    value = clock()
    if not math.isfinite(value):
        raise QueuedRuntimeRefused("command deadline is unavailable")
    return value


def _terminal_code(terminal: QueuedCommandTerminal | None) -> int | None:
    if terminal is None:
        return None
    if terminal.status is QueuedCommandStatus.exited:
        return terminal.code
    if (
        terminal.status is QueuedCommandStatus.signaled
        and terminal.code is not None
        and 0 < terminal.code < 128
    ):
        return 128 + terminal.code
    return None


@final
class QueuedRequesterRuntime:
    """Keep receipt, actual turn attachment, and both readers in the original process."""

    def __init__(
        self,
        *,
        inspector: LocalInvocationInspector,
        classifier: Callable[[], ClassifiedPrivilegeScope] = classify_scope,
        client_factory: Callable[[bytes], _Requester] = QueuedRequesterClient,
        acquire_turn: Callable[
            [], AuthenticationTurnLock
        ] = acquire_authentication_turn_lock,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        maximum_wait_seconds: float = 600.0,
    ) -> None:
        if (
            not math.isfinite(maximum_wait_seconds)
            or not 0 < maximum_wait_seconds <= 600
        ):
            raise QueuedRuntimeRefused("command deadline bound is invalid")
        self._inspector = inspector
        self._classifier = classifier
        self._client_factory = client_factory
        self._acquire_turn = acquire_turn
        self._clock = clock
        self._sleeper = sleeper
        self._maximum_wait = maximum_wait_seconds

    def run(
        self,
        argv: tuple[bytes, ...],
        *,
        stdout_fd: int,
        stderr_fd: int,
        report_request_id: Callable[[bytes], None],
    ) -> QueuedExecutionResult:
        selection = self._classifier()
        if (
            selection.decision is not RoutingDecision.REMOTE
            or selection.route_id is None
        ):
            raise QueuedRuntimeRefused("remote command scope is unavailable")
        invocation = self._inspector.inspect(argv)
        client = self._client_factory(selection.route_id)
        owned: list[int] = []
        streams: list[_Stream] = []
        request_id: bytes | None = None
        terminal: QueuedCommandTerminal | None = None
        turn: AuthenticationTurnLock | None = None
        diagnostic: str | None = None
        submitted = False
        try:
            sinks = (_sink(stdout_fd, owned), _sink(stderr_fd, owned))
            writers: list[int] = []
            for sink in sinks:
                reader, writer = os.pipe2(os.O_CLOEXEC)
                owned.extend((reader, writer))
                writers.append(writer)
                os.set_blocking(reader, False)
                streams.append(_Stream(reader, sink))
            deadline = _now(self._clock) + self._maximum_wait
            submitted = True
            receipt = client.submit(
                invocation, stdout_fd=writers[0], stderr_fd=writers[1]
            )
            request_id = receipt.request_id
            if receipt.route_id != selection.route_id:
                raise ValueError("queue receipt changed route")
            for writer in writers:
                os.close(writer)
                owned.remove(writer)
            report_request_id(receipt.request_id)
            attached = False
            next_query = _now(self._clock)
            while _now(self._clock) < deadline:
                now = _now(self._clock)
                if terminal is None and now >= next_query:
                    if not attached:
                        readiness = client.readiness()
                        if (
                            readiness.request_id != receipt.request_id
                            or readiness.route_id != receipt.route_id
                        ):
                            raise ValueError("queue readiness changed binding")
                        if readiness.remaining_lifetime_ns <= 0:
                            raise ValueError("queue readiness expired")
                        deadline = min(
                            deadline,
                            now + readiness.remaining_lifetime_ns / 1_000_000_000,
                        )
                        if readiness.phase is QueuedCommandPhase.prepared:
                            turn = self._acquire_turn()
                            client.attach_turn(turn)
                            attached = True
                        elif readiness.phase is not QueuedCommandPhase.waiting:
                            raise ValueError(
                                "unexpected original-owner turn confirmation"
                            )
                    if attached:
                        observed = client.query()
                        if (
                            observed.request_id != receipt.request_id
                            or observed.route_id != receipt.route_id
                        ):
                            raise ValueError("queue terminal changed binding")
                        if observed.status in {
                            QueuedCommandStatus.not_started,
                            QueuedCommandStatus.exited,
                            QueuedCommandStatus.signaled,
                        }:
                            terminal = observed
                            deadline = min(deadline, _now(self._clock) + _DRAIN_SECONDS)
                        elif observed.status is QueuedCommandStatus.unknown:
                            raise ValueError("native command outcome is unknown")
                    next_query = _now(self._clock) + _QUERY_SECONDS
                for stream in streams:
                    stream.progress()
                if terminal is not None and all(
                    stream.eof and not stream.buffer for stream in streams
                ):
                    break
                self._sleeper(min(0.01, max(0.0, deadline - _now(self._clock))))
        except DirectQueuedRefusal as error:
            if request_id is None:
                raise QueuedRuntimeRefused(
                    f"broker explicitly refused command submission: {error.code.value}"
                ) from error
            diagnostic = "command outcome is unknown; do not resubmit"
        except OSError, TypeError, ValueError:
            if not submitted:
                raise QueuedRuntimeRefused(
                    "command output preparation failed"
                ) from None
            diagnostic = "command outcome is unknown; do not resubmit"
        finally:
            if turn is not None:
                try:
                    turn.close()
                except OSError:
                    diagnostic = "authentication turn cleanup is incomplete"
            for descriptor in reversed(owned):
                try:
                    os.close(descriptor)
                except OSError:
                    diagnostic = "command output cleanup is incomplete"
        complete = (
            terminal is not None
            and diagnostic is None
            and all(
                stream.eof and not stream.buffer and not stream.failed
                for stream in streams
            )
        )
        code = _terminal_code(terminal)
        if terminal is not None and terminal.status is QueuedCommandStatus.not_started:
            status = 69
        elif code is not None and complete:
            status = code
        else:
            status = 74
        if diagnostic is None and not complete:
            diagnostic = (
                "command output is incomplete"
                if terminal is not None
                else "command outcome is unknown; do not resubmit"
            )
        return QueuedExecutionResult(
            request_id, terminal, code, status, complete, diagnostic
        )
