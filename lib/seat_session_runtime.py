"""Independent process owner for session children, authentication and hard expiry."""
from __future__ import annotations

import array
import json
import os
import select
import shutil
import signal
import socket
import stat
import subprocess
import time
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, final

import procs
import settings
from seat_agent_wire import EXEC_BARRIER
from seat_supervisor import OuterTurn, OwnedProcess, seat_unlocked

if TYPE_CHECKING:

    from seat_policy import JobPolicy, Json


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    start: int

    def alive(self) -> bool:
        return procs.alive(self.pid, self.start)


@final
class SessionWatchdog:
    """The child watchdog forks all SSH children and never reaps before group cleanup.

    Construct before starting threads. Every spawn remains behind an exec barrier
    until the caller binds capture and requests release. The watchdog owns the
    opening turn, so controller death also releases its card and queue entry.
    """
    def __init__(self, policy: JobPolicy, runtime: Path, record: Path) -> None:
        self.channel, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        parent = procs.stat(os.getpid())
        if parent is None:
            raise RuntimeError("cannot identify session controller")
        self.pid = os.fork()
        if self.pid == 0:
            result = 1
            try:
                os.setsid()
                self.channel.close()
                # Do not retain the caller readiness pipe or unrelated inherited handles.
                descriptors = [int(p.name) for p in Path('/proc/self/fd').iterdir()]
                for fd in descriptors:
                    if fd > 2 and fd != child.fileno():
                        with suppress(OSError):
                            os.close(fd)
                result = _watch(child, policy, runtime, record, ProcessIdentity(parent.pid, parent.start))
            finally:
                os._exit(result)
        child.close()
        self.channel.settimeout(0.3)
        self.deadline = policy.deadline
        self.closed = False

    def request(self, value: dict[str, Json], fds: tuple[int, ...] = ()) -> dict[str, Json]:
        raw = json.dumps(value).encode()
        if len(raw) > 16384:
            raise ValueError("oversize watchdog request")
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else []
        self.channel.sendmsg([raw], ancillary)
        while time.monotonic() < self.deadline + 1:
            try:
                reply = self.channel.recv(16385)
            except TimeoutError:
                continue
            decoded: Json = json.loads(reply)
            if not isinstance(decoded, dict):
                raise RuntimeError("watchdog refused request")
            return decoded
        raise TimeoutError("session watchdog expired")

    def spawn(self, argv: list[str], descriptors: tuple[int, int, int], role: str) -> ProcessIdentity:
        reply = self.request({'action': 'spawn', 'argv': list(argv), 'role': role}, descriptors)
        pid, start = reply.get('pid'), reply.get('start')
        if type(pid) is not int or type(start) is not int:
            raise RuntimeError("watchdog did not register child")
        return ProcessIdentity(pid, start)

    def release(self, child: ProcessIdentity) -> None:
        if self.request({'action': 'release', 'pid': child.pid}).get('ok') is not True:
            raise InterruptedError("session admission refused")

    def authenticated(self) -> None:
        if self.request({'action': 'authenticated'}).get('ok') is not True:
            raise InterruptedError("session bootstrap refused")

    def record_published(self) -> None:
        """Pin the record inode before the daemon announces readiness."""
        if self.request({'action': 'record'}).get('ok') is not True:
            raise InterruptedError("session record ownership refused")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.channel.close()  # EOF triggers independent bounded cleanup.
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            pid, _ = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                return
            time.sleep(0.01)
        raise TimeoutError("session watchdog cleanup did not finish")


def _watch(channel: socket.socket, policy: JobPolicy, runtime: Path, record: Path,
           controller: ProcessIdentity) -> int:
    owned: dict[int, OwnedProcess] = {}
    barriers: dict[int, int] = {}
    roles: dict[int, str] = {}
    turn: OuterTurn | None = None
    runtime_identity = runtime.stat()
    controller_fd = os.pidfd_open(controller.pid)
    normal_close = False
    record_identity: tuple[int, int] | None = None

    def cancelled() -> bool:
        return (not controller.alive() or time.monotonic() >= policy.deadline
                or not seat_unlocked() or any(child.exited() for child in owned.values()))

    try:
        while not cancelled():
            ready, _, _ = select.select([channel], [], [], 0.05)
            if not ready:
                continue
            raw, ancillary, flags, _ = channel.recvmsg(16384, socket.CMSG_SPACE(12))
            received = array.array('i')
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    received.frombytes(data[:len(data) - len(data) % received.itemsize])
            try:
                if not raw:
                    normal_close = True
                    break
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                    break
                value: Json = json.loads(raw)
                if not isinstance(value, dict):
                    break
                action = value.get('action')
                reply: dict[str, Json] = {'ok': True}
                if action == 'spawn':
                    argv = value.get('argv')
                    role = value.get('role')
                    if (not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv)
                            or role not in ('master', 'bootstrap') or len(received) != 3
                            or role in roles.values()):
                        break
                    read_fd, write_fd = os.pipe()
                    try:
                        env = dict(os.environ)
                        for name in ('SSH_AUTH_SOCK', 'SSH_AGENT_PID', 'SSH_SK_PROVIDER', 'SSH_SK_HELPER', 'SSH_SEAT_REQUEST'):
                            env.pop(name, None)
                        askpass = settings.tool('seat-askpass')
                        if askpass is not None:
                            env.update(SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE='force', DISPLAY='seat')
                        process = subprocess.Popen(
                            ['/usr/bin/python3', '-I', '-c', EXEC_BARRIER, str(read_fd), json.dumps(argv)],
                            pass_fds=(read_fd,), stdin=received[0], stdout=received[1], stderr=received[2],
                            start_new_session=True, env=env,
                        )
                        child = OwnedProcess.record(process)
                        owned[process.pid] = child
                        barriers[process.pid] = write_fd
                        roles[process.pid] = str(role)
                        reply = {'pid': process.pid, 'start': child.start}
                    finally:
                        os.close(read_fd)
                elif action == 'release':
                    pid = value.get('pid')
                    if type(pid) is not int or pid not in barriers:
                        break
                    if roles[pid] == 'master':
                        turn = OuterTurn(policy, pid, owned[pid].start)
                        if not turn.admit(cancelled):
                            break
                    if cancelled():
                        break
                    barrier = barriers.pop(pid)
                    try:
                        os.write(barrier, b'1')
                    finally:
                        os.close(barrier)
                elif action == 'record':
                    metadata = record.lstat()
                    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
                        break
                    record_identity = (metadata.st_dev, metadata.st_ino)
                elif action == 'authenticated':
                    if turn is None or barriers or set(roles.values()) != {'master', 'bootstrap'}:
                        break
                    turn.close()
                    turn = None
                else:
                    break
                channel.sendall(json.dumps(reply).encode())
            finally:
                for fd in received:
                    os.close(fd)
        return 0
    except (OSError, ValueError, RuntimeError):
        return 1
    finally:
        # ExitStack runs every independent cleanup even if an earlier callback fails.
        # The fork boundary then exits with failure instead of unwinding into daemon code.
        with ExitStack() as cleanup:
            cleanup.callback(os.close, controller_fd)
            cleanup.callback(_stop_controller, controller, controller_fd, normal_close)
            cleanup.callback(channel.close)
            cleanup.callback(_remove_runtime, runtime, (runtime_identity.st_dev, runtime_identity.st_ino))
            cleanup.callback(_remove_record, record, policy.job_id, record_identity)
            if turn is not None:
                cleanup.callback(turn.close)
            for child in owned.values():
                cleanup.callback(child.stop)
            for fd in barriers.values():
                cleanup.callback(os.close, fd)


def _remove_record(record: Path, session_id: str, identity: tuple[int, int] | None) -> None:
    with suppress(FileNotFoundError):
        metadata = record.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
            return  # A replaced path is not an owned record.
        current = (metadata.st_dev, metadata.st_ino)
        if current == identity:
            record.unlink()  # Cleanup does not depend on mutable JSON contents.
            return
        # A replaced/unregistered inode must still contain a valid matching session ID.
        try:
            with record.open('rb') as stream:
                raw = stream.read(8193)
            saved: Json = json.loads(raw) if len(raw) <= 8192 else None
        except ValueError:
            return  # Unknown ownership fails closed; later cleanup callbacks still run.
        if isinstance(saved, dict) and saved.get('session_id') == session_id:
            record.unlink()


def _remove_runtime(runtime: Path, identity: tuple[int, int]) -> None:
    with suppress(FileNotFoundError):
        current = runtime.lstat()
        if (current.st_dev, current.st_ino) == identity:
            shutil.rmtree(runtime)


def _stop_controller(controller: ProcessIdentity, descriptor: int, normal_close: bool) -> None:
    if normal_close or not controller.alive():
        return
    with suppress(ProcessLookupError):
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        finally:
            time.sleep(0.05)
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
