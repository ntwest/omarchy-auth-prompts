"""Unprivileged byte relay for a confirmed interactive scope.

This module owns only fresh terminal and pipe descriptors.  The root broker
remains responsible for launch, release, process lifetime, and terminal state.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import select
import signal
import stat
import termios
import threading
import time
import tty
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, final

from privilege_scope_client import InteractiveScopeProtocolError
from privilege_scope_launch import InteractiveExitKind, InteractiveTopology

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

    from privilege_scope_client import InteractiveScopeClient, InteractiveScopeSession
    from privilege_scope_launch import InteractiveExitRecord, InteractiveLaunchRequest

_BUFFER_LIMIT: Final = 65_536
_QUERY_INTERVAL_SECONDS: Final = 0.05
_DRAIN_GRACE_SECONDS: Final = 0.5
_UNKNOWN_STATUS: Final = 74
_POLL_MILLISECONDS: Final = 25
_WRITE_CHUNK_BYTES: Final = 16_384


@dataclass(frozen=True, slots=True)
class InteractiveProxyResult:
    """The only local report of relay health and native terminal state."""

    terminal: InteractiveExitRecord | None
    output_complete: bool
    client_exit_status: int
    diagnostic: str | None


@dataclass(slots=True)
class _RelayStream:
    source: int
    sink: int
    buffer: bytearray
    source_open: bool = True
    sink_open: bool = True


def _close(descriptor: int | None) -> None:
    if descriptor is None:
        return
    try:
        os.close(descriptor)
    except OSError:
        return


def _set_nonblocking(descriptor: int) -> None:
    flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    fcntl.fcntl(descriptor, fcntl.F_SETFL, flags | os.O_NONBLOCK)


def _nonblocking_sink(descriptor: int, owned: list[int]) -> int:
    """Reopen pipe and terminal sinks without changing caller open-file flags."""
    details = os.fstat(descriptor)
    if not (stat.S_ISFIFO(details.st_mode) or stat.S_ISCHR(details.st_mode)):
        return descriptor
    access = fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE
    reopened = os.open(
        f"/proc/self/fd/{descriptor}", access | os.O_NONBLOCK | os.O_CLOEXEC
    )
    owned.append(reopened)
    return reopened


def _copy_window_size(source: int, destination: int) -> None:
    try:
        window_size = fcntl.ioctl(source, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(destination, termios.TIOCSWINSZ, window_size)
    except OSError:
        return


def _copy_terminal_settings(source: int, destination: int) -> None:
    if not os.isatty(source):
        return
    try:
        settings = termios.tcgetattr(source)
        termios.tcsetattr(destination, termios.TCSANOW, settings)
    except termios.error:
        return
    _copy_window_size(source, destination)


def _terminal_status(record: InteractiveExitRecord | None) -> int:
    if record is None or record.kind is InteractiveExitKind.UNKNOWN:
        return _UNKNOWN_STATUS
    if record.kind is InteractiveExitKind.EXITED:
        return _UNKNOWN_STATUS if record.code is None else record.code
    if record.kind is InteractiveExitKind.SIGNALED:
        return _UNKNOWN_STATUS if record.code is None else 128 + record.code
    return _UNKNOWN_STATUS


def _result(
    terminal: InteractiveExitRecord | None,
    *,
    output_complete: bool,
    diagnostic: str | None,
) -> InteractiveProxyResult:
    status = _terminal_status(terminal)
    if not output_complete:
        status = _UNKNOWN_STATUS
    if diagnostic is None and (
        terminal is None or terminal.kind is InteractiveExitKind.UNKNOWN
    ):
        diagnostic = "interactive terminal state is unknown"
    return InteractiveProxyResult(terminal, output_complete, status, diagnostic)


def _is_terminal(record: InteractiveExitRecord) -> bool:
    return record.kind is not InteractiveExitKind.RUNNING


@final
class InteractiveTerminalProxy:
    """Relay caller-owned standard streams through one fresh scope endpoint."""

    def __init__(
        self,
        client: InteractiveScopeClient,
        *,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
        after_inbox_release: Callable[[InteractiveScopeSession], None] | None = None,
    ) -> None:
        self._client = client
        self._clock = time.monotonic if clock is None else clock
        self._sleeper = time.sleep if sleeper is None else sleeper
        self._after_inbox_release = after_inbox_release

    def run(
        self,
        request: InteractiveLaunchRequest,
        *,
        stdin_fd: int,
        stdout_fd: int,
        stderr_fd: int,
    ) -> InteractiveProxyResult:
        """Run the relay without closing or retaining the caller's descriptors."""
        if not self._valid_stdio(stdin_fd, stdout_fd, stderr_fd):
            return _result(
                None, output_complete=False, diagnostic="invalid standard streams"
            )
        if threading.current_thread() is not threading.main_thread():
            return _result(
                None,
                output_complete=False,
                diagnostic="interactive terminal proxy requires the main thread",
            )

        session: InteractiveScopeSession | None = None
        fresh: list[int] = []
        restore_terminal: Callable[[], None] | None = None
        restore_handlers: Callable[[], None] | None = None
        try:
            client_fds, relay_streams, input_target, fresh = self._open_fresh_streams(
                request, stdout_fd=stdout_fd, stderr_fd=stderr_fd
            )
            if request.topology is InteractiveTopology.PTY:
                _copy_terminal_settings(stdin_fd, client_fds[0])
            started = self._clock()
            session = self._client.prepare_inbox(request, stdio_fds=client_fds)
            self._close_client_ends(client_fds, fresh)
            session.release()
            if self._after_inbox_release is not None:
                self._after_inbox_release(session)
            restore_handlers = self._install_handlers(
                stdin_fd=stdin_fd,
                terminal_fd=relay_streams[0].source if relay_streams else None,
            )

            if request.topology is InteractiveTopology.PTY and os.isatty(stdin_fd):
                settings = termios.tcgetattr(stdin_fd)
                tty.setraw(stdin_fd, when=termios.TCSANOW)

                def restore_terminal_settings() -> None:
                    # Cleanup must not hide the authoritative native result already selected.
                    with contextlib.suppress(termios.error):
                        termios.tcsetattr(stdin_fd, termios.TCSANOW, settings)

                restore_terminal = restore_terminal_settings
            deadline = started + session.prepared.remaining_lifetime_ns / 1_000_000_000
            return self._relay(
                session,
                stdin_fd=stdin_fd,
                input_target=input_target,
                close_input_on_eof=request.topology is InteractiveTopology.PIPES,
                streams=relay_streams,
                deadline=deadline,
            )
        except KeyboardInterrupt:
            record = None if session is None else session.terminal_record
            return _result(
                record if record is not None and _is_terminal(record) else None,
                output_complete=False,
                diagnostic="interactive terminal relay interrupted",
            )
        except InteractiveScopeProtocolError, OSError, termios.error:
            return _result(
                None,
                output_complete=False,
                diagnostic="interactive terminal state is unknown",
            )
        finally:
            if restore_handlers is not None:
                restore_handlers()
            if restore_terminal is not None:
                restore_terminal()
            self._close_many(fresh)
            if session is not None:
                # The session's owned socket/pidfd must be attempted even after I/O loss.
                with contextlib.suppress(InteractiveScopeProtocolError):
                    session.close()

    @staticmethod
    def _valid_stdio(stdin_fd: int, stdout_fd: int, stderr_fd: int) -> bool:
        descriptors = (stdin_fd, stdout_fd, stderr_fd)
        return len(set(descriptors)) == 3 and all(
            type(descriptor) is int and descriptor >= 0 for descriptor in descriptors
        )

    @staticmethod
    def _close_many(descriptors: list[int]) -> None:
        while descriptors:
            _close(descriptors.pop())

    @staticmethod
    def _close_client_ends(client_fds: tuple[int, ...], fresh: list[int]) -> None:
        for descriptor in client_fds:
            _close(descriptor)
            fresh.remove(descriptor)

    def _open_fresh_streams(
        self,
        request: InteractiveLaunchRequest,
        *,
        stdout_fd: int,
        stderr_fd: int,
    ) -> tuple[tuple[int, ...], list[_RelayStream], int, list[int]]:
        fresh: list[int] = []
        try:
            if request.topology is InteractiveTopology.PTY:
                master, slave = os.openpty()
                fresh.extend((master, slave))
                _set_nonblocking(master)
                sink = _nonblocking_sink(stdout_fd, fresh)
                return (
                    (slave,),
                    [_RelayStream(master, sink, bytearray())],
                    master,
                    fresh,
                )
            if request.topology is not InteractiveTopology.PIPES:
                raise InteractiveScopeProtocolError(
                    "interactive terminal topology is unsupported"
                )
            child_stdin, proxy_stdin = os.pipe2(os.O_CLOEXEC)
            fresh.extend((child_stdin, proxy_stdin))
            proxy_stdout, child_stdout = os.pipe2(os.O_CLOEXEC)
            fresh.extend((proxy_stdout, child_stdout))
            proxy_stderr, child_stderr = os.pipe2(os.O_CLOEXEC)
            fresh.extend((proxy_stderr, child_stderr))
            _set_nonblocking(proxy_stdin)
            _set_nonblocking(proxy_stdout)
            _set_nonblocking(proxy_stderr)
            stdout_sink = _nonblocking_sink(stdout_fd, fresh)
            stderr_sink = _nonblocking_sink(stderr_fd, fresh)
            streams = [
                _RelayStream(proxy_stdout, stdout_sink, bytearray()),
                _RelayStream(proxy_stderr, stderr_sink, bytearray()),
            ]
            return (
                (child_stdin, child_stdout, child_stderr),
                streams,
                proxy_stdin,
                fresh,
            )
        except BaseException:
            self._close_many(fresh)
            raise

    def _install_handlers(
        self,
        *,
        stdin_fd: int,
        terminal_fd: int | None,
    ) -> Callable[[], None]:
        previous: list[
            tuple[
                signal.Signals,
                signal.Handlers | int | Callable[[int, FrameType | None], None] | None,
            ]
        ] = []

        def interrupt(_signum: int, _frame: FrameType | None) -> None:
            raise KeyboardInterrupt

        def resize(_signum: int, _frame: FrameType | None) -> None:
            if terminal_fd is not None:
                _copy_window_size(stdin_fd, terminal_fd)

        try:
            for watched, handler in (
                (signal.SIGINT, interrupt),
                (signal.SIGTERM, interrupt),
                (signal.SIGWINCH, resize),
            ):
                previous.append((watched, signal.signal(watched, handler)))
        except BaseException:
            for watched, handler in reversed(previous):
                signal.signal(watched, handler)
            raise

        def restore() -> None:
            for watched, handler in reversed(previous):
                signal.signal(watched, handler)

        return restore

    def _relay(
        self,
        session: InteractiveScopeSession,
        *,
        stdin_fd: int,
        input_target: int,
        close_input_on_eof: bool,
        streams: list[_RelayStream],
        deadline: float,
    ) -> InteractiveProxyResult:
        stdin_open = True
        input_target_open = True
        stdin_buffer = bytearray()
        terminal: InteractiveExitRecord | None = None
        output_complete = True
        drain_until: float | None = None
        query_pending = False
        # Give the fresh descriptors one poll turn before a socket query can block.
        next_query = self._clock() + _QUERY_INTERVAL_SECONDS
        while True:
            now = self._clock()
            if terminal is None and now >= deadline:
                return _result(
                    None,
                    output_complete=False,
                    diagnostic="interactive terminal state is unknown",
                )
            if terminal is None and not query_pending and now >= next_query:
                try:
                    session.begin_exit_query()
                except InteractiveScopeProtocolError:
                    return _result(
                        None,
                        output_complete=False,
                        diagnostic="interactive terminal state is unknown",
                    )
                query_pending = True
                next_query = now + _QUERY_INTERVAL_SECONDS
            if drain_until is not None and now >= drain_until:
                if any(stream.source_open or stream.buffer for stream in streams):
                    output_complete = False
                return _result(
                    terminal,
                    output_complete=output_complete,
                    diagnostic=None
                    if output_complete
                    else "interactive output is incomplete",
                )
            if terminal is not None and all(
                not stream.source_open and not stream.buffer for stream in streams
            ):
                return _result(
                    terminal,
                    output_complete=output_complete,
                    diagnostic=None
                    if output_complete
                    else "interactive output is incomplete",
                )

            poller = select.poll()
            if stdin_open and len(stdin_buffer) < _BUFFER_LIMIT:
                poller.register(
                    stdin_fd, select.POLLIN | select.POLLHUP | select.POLLERR
                )
            for stream in streams:
                if stream.source_open and len(stream.buffer) < _BUFFER_LIMIT:
                    poller.register(
                        stream.source, select.POLLIN | select.POLLHUP | select.POLLERR
                    )
                if stream.sink_open and stream.buffer:
                    poller.register(
                        stream.sink, select.POLLOUT | select.POLLERR | select.POLLHUP
                    )
            if input_target_open and stdin_buffer:
                poller.register(
                    input_target, select.POLLOUT | select.POLLERR | select.POLLHUP
                )
            if query_pending:
                poller.register(
                    session.exit_query_fileno,
                    select.POLLIN | select.POLLERR | select.POLLHUP,
                )

            try:
                ready_events = poller.poll(_POLL_MILLISECONDS)
            except KeyboardInterrupt:
                return _result(
                    terminal,
                    output_complete=False,
                    diagnostic="interactive terminal relay interrupted",
                )
            for descriptor, events in ready_events:
                if query_pending and descriptor == session.exit_query_fileno:
                    try:
                        result = session.poll_exit_query()
                    except InteractiveScopeProtocolError:
                        return _result(
                            terminal,
                            output_complete=False,
                            diagnostic="interactive terminal state is unknown",
                        )
                    if result is not None:
                        query_pending = False
                        if _is_terminal(result):
                            terminal = result
                            drain_until = self._clock() + _DRAIN_GRACE_SECONDS
                if descriptor == stdin_fd:
                    data, stdin_open = self._read_input(
                        stdin_fd,
                        stdin_open,
                        maximum=_BUFFER_LIMIT - len(stdin_buffer),
                    )
                    if data:
                        stdin_buffer.extend(data)
                for stream in streams:
                    if descriptor == stream.source:
                        data, stream.source_open = self._read_output(
                            stream,
                            maximum=_BUFFER_LIMIT - len(stream.buffer),
                        )
                        if data:
                            stream.buffer.extend(data)
                    if descriptor == stream.sink and stream.buffer:
                        if events & (select.POLLERR | select.POLLHUP):
                            stream.sink_open = False
                            stream.buffer.clear()
                            output_complete = False
                        else:
                            output_complete = (
                                self._write_stream(stream) and output_complete
                            )
                if input_target_open and descriptor == input_target and stdin_buffer:
                    input_target_open = self._write_input(input_target, stdin_buffer)
            if (
                not stdin_open
                and not stdin_buffer
                and close_input_on_eof
                and input_target_open
            ):
                _close(input_target)
                input_target_open = False
            if any(len(stream.buffer) > _BUFFER_LIMIT for stream in streams):
                for stream in streams:
                    if len(stream.buffer) > _BUFFER_LIMIT:
                        stream.buffer.clear()
                        stream.source_open = False
                        output_complete = False
            if len(stdin_buffer) > _BUFFER_LIMIT:
                stdin_buffer.clear()
                stdin_open = False

    @staticmethod
    def _read_input(
        descriptor: int, is_open: bool, *, maximum: int
    ) -> tuple[bytes, bool]:
        if maximum <= 0:
            return b"", is_open
        try:
            data = os.read(descriptor, min(_WRITE_CHUNK_BYTES, maximum))
        except BlockingIOError:
            return b"", is_open
        except OSError:
            return b"", False
        return data, bool(data)

    @staticmethod
    def _read_output(stream: _RelayStream, *, maximum: int) -> tuple[bytes, bool]:
        if maximum <= 0:
            return b"", stream.source_open
        try:
            data = os.read(stream.source, min(_WRITE_CHUNK_BYTES, maximum))
        except BlockingIOError:
            return b"", stream.source_open
        except OSError as error:
            return b"", error.errno != errno.EIO
        return data, bool(data)

    @staticmethod
    def _write_stream(stream: _RelayStream) -> bool:
        try:
            written = os.write(stream.sink, stream.buffer[:_WRITE_CHUNK_BYTES])
        except BlockingIOError:
            return True
        except OSError:
            stream.sink_open = False
            stream.buffer.clear()
            return False
        del stream.buffer[:written]
        return written > 0

    @staticmethod
    def _write_input(descriptor: int, buffer: bytearray) -> bool:
        try:
            written = os.write(descriptor, buffer)
        except BlockingIOError:
            return True
        except OSError:
            buffer.clear()
            return False
        del buffer[:written]
        return written > 0
