"""Kernel-backed tests for the read-only queued-proof broker observer."""

from __future__ import annotations

import fcntl
import importlib.util
import os
import re
import struct
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, TypeGuard, runtime_checkable

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator
    from types import ModuleType


_REPO = Path(__file__).resolve().parents[1]
_OBSERVER_PATH = _REPO / "privilege/lab/queued-proof-observe.py"
_F_OFD_SETLK: Final = 37


class _LockEvidence(Protocol):
    holder_pid: int
    lock_fd: int
    device: int
    inode: int
    lock_record: str


class _SocketEvidence(Protocol):
    holder_pid: int
    fd: int
    socket_inode: int


class _ProcessIdentity(Protocol):
    pid: int
    start_time: int
    executable_device: int
    executable_inode: int
    executable_sha256: str
    real_uid: int
    effective_uid: int
    pidfd: int


@runtime_checkable
class _Observer(Protocol):
    class ObserverError(Exception): ...

    def observe_ofd_lock(self, pid: int, lock_path: Path) -> _LockEvidence: ...

    def observe_seqpacket_listener(
        self, pid: int, socket_path: Path
    ) -> _SocketEvidence: ...

    def observe_process_identity(self, pid: int) -> _ProcessIdentity: ...

    def close_process_identity(self, identity: object) -> None: ...

    def require_process_unchanged(self, identity: object) -> None: ...


def _is_observer(module: ModuleType) -> TypeGuard[_Observer]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "observe_ofd_lock",
            "observe_seqpacket_listener",
            "observe_process_identity",
            "close_process_identity",
            "require_process_unchanged",
        )
    ) and isinstance(getattr(module, "ObserverError", None), type)


@pytest.fixture
def observer() -> _Observer:
    spec = importlib.util.spec_from_file_location(
        "queued_proof_observer", _OBSERVER_PATH
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except FileNotFoundError as error:
        pytest.fail(f"queued proof observer is absent: {error}")
    if not _is_observer(module):
        pytest.fail(
            "queued proof observer does not expose its kernel observer contract"
        )
    return module


_LOCK_HOLDER = r"""
import fcntl
import os
import struct
import sys

path = sys.argv[1]
kind = sys.argv[2]
start = int(sys.argv[3])
length = int(sys.argv[4])
fd = os.open(path, os.O_RDWR)
if kind == "ofd":
    fcntl.fcntl(
        fd,
        37,
        struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, start, length, 0),
    )
elif kind == "posix":
    fcntl.fcntl(
        fd,
        fcntl.F_SETLK,
        struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, start, length, 0),
    )
elif kind == "flock":
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
print("ready", flush=True)
sys.stdin.read(1)
"""

_SOCKET_HOLDER = r"""
import socket
import sys

path = sys.argv[1]
kind = socket.SOCK_SEQPACKET if sys.argv[2] == "seqpacket" else socket.SOCK_STREAM
listener = socket.socket(socket.AF_UNIX, kind)
listener.bind(path)
listener.listen()
print("ready", flush=True)
sys.stdin.read(1)
"""


@contextmanager
def _holding_lock(
    path: Path, *, kind: str, start: int = 0, length: int = 0
) -> Generator[subprocess.Popen[str]]:
    process = subprocess.Popen(
        (
            sys.executable,
            "-c",
            _LOCK_HOLDER,
            str(path),
            kind,
            str(start),
            str(length),
        ),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline() == "ready\n", (
        process.stderr.read() if process.stderr else ""
    )
    try:
        yield process
    finally:
        if process.stdin is not None:
            process.stdin.write("x")
            process.stdin.close()
        assert process.wait(timeout=5) == 0, (
            process.stderr.read() if process.stderr else ""
        )


@contextmanager
def _holding_listener(path: Path, *, kind: str) -> Generator[subprocess.Popen[str]]:
    process = subprocess.Popen(
        (sys.executable, "-c", _SOCKET_HOLDER, str(path), kind),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline() == "ready\n", (
        process.stderr.read() if process.stderr else ""
    )
    try:
        yield process
    finally:
        if process.stdin is not None:
            process.stdin.write("x")
            process.stdin.close()
        assert process.wait(timeout=5) == 0, (
            process.stderr.read() if process.stderr else ""
        )


def test_observer_proves_child_owns_a_real_whole_file_ofd_lock(
    observer: _Observer, host_tmp_path: Path
) -> None:
    """A missing OFD lock check would accept metadata without the store owner."""
    lock_path = host_tmp_path / "outcomes.lock"
    lock_path.touch()

    with _holding_lock(lock_path, kind="ofd") as holder:
        evidence = observer.observe_ofd_lock(holder.pid, lock_path)

    details = lock_path.stat()
    assert evidence.holder_pid == holder.pid
    assert evidence.device == details.st_dev
    assert evidence.inode == details.st_ino
    assert re.search(r"OFDLCK ADVISORY\s+WRITE -1", evidence.lock_record) is not None
    assert evidence.lock_record.endswith(" 0 EOF")


@pytest.mark.parametrize(
    ("kind", "start", "length", "expected"),
    [
        ("ofd", 0, 1, "whole-file"),
        ("posix", 0, 0, "OFD"),
        ("flock", 0, 0, "OFD"),
    ],
)
def test_observer_refuses_a_nonexclusive_or_non_ofd_lock(
    observer: _Observer,
    host_tmp_path: Path,
    kind: str,
    start: int,
    length: int,
    expected: str,
) -> None:
    """Relaxing the exact OFD whole-file predicate would accept the wrong lock."""
    lock_path = host_tmp_path / "outcomes.lock"
    lock_path.touch()

    with (
        _holding_lock(lock_path, kind=kind, start=start, length=length) as holder,
        pytest.raises(observer.ObserverError, match=expected),
    ):
        observer.observe_ofd_lock(holder.pid, lock_path)


def test_observer_refuses_lock_on_another_inode(
    observer: _Observer, tmp_path: Path
) -> None:
    """Comparing only a lock record, not its device and inode, would accept a decoy."""
    wanted = tmp_path / "outcomes.lock"
    decoy = tmp_path / "decoy.lock"
    wanted.touch()
    decoy.touch()

    with (
        _holding_lock(decoy, kind="ofd") as holder,
        pytest.raises(observer.ObserverError, match=r"outcomes\.lock"),
    ):
        observer.observe_ofd_lock(holder.pid, wanted)


def test_observer_refuses_a_parent_lock_held_outside_the_broker(
    observer: _Observer, tmp_path: Path
) -> None:
    """Looking in global lock state would confuse a parent's lock with the broker's."""
    lock_path = tmp_path / "outcomes.lock"
    lock_path.touch()
    descriptor = os.open(lock_path, os.O_RDWR)
    try:
        fcntl.fcntl(
            descriptor,
            _F_OFD_SETLK,
            struct.pack("hhqqi", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0),
        )
        (tmp_path / "child-unrelated.lock").touch()
        with (
            _holding_lock(tmp_path / "child-unrelated.lock", kind="ofd") as child,
            pytest.raises(observer.ObserverError, match=r"broker.*hold"),
        ):
            observer.observe_ofd_lock(child.pid, lock_path)
    finally:
        os.close(descriptor)


def test_observer_binds_listener_to_child_seqpacket_socket(
    observer: _Observer, host_tmp_path: Path
) -> None:
    """A pathname-only socket check would accept a socket not owned by the broker."""
    socket_path = host_tmp_path / "broker.sock"

    with _holding_listener(socket_path, kind="seqpacket") as holder:
        evidence = observer.observe_seqpacket_listener(holder.pid, socket_path)

    assert evidence.holder_pid == holder.pid
    assert evidence.fd >= 0
    assert evidence.socket_inode > 0


def test_observer_refuses_stream_listener_for_seqpacket_contract(
    observer: _Observer, host_tmp_path: Path
) -> None:
    """Accepting SOCK_STREAM would weaken the Broker's actual socket contract."""
    socket_path = host_tmp_path / "broker.sock"

    with (
        _holding_listener(socket_path, kind="stream") as holder,
        pytest.raises(observer.ObserverError, match="SOCK_SEQPACKET"),
    ):
        observer.observe_seqpacket_listener(holder.pid, socket_path)


def test_observer_refuses_a_dead_process_after_identity_capture(
    observer: _Observer, tmp_path: Path
) -> None:
    """Skipping the final pidfd-backed identity check would allow process replacement."""
    lock_path = tmp_path / "outcomes.lock"
    lock_path.touch()
    with _holding_lock(lock_path, kind="ofd") as holder:
        identity = observer.observe_process_identity(holder.pid)

    try:
        with pytest.raises(
            observer.ObserverError, match=r"process.*changed|process.*dead"
        ):
            observer.require_process_unchanged(identity)
    finally:
        observer.close_process_identity(identity)


def test_executable_identity_comes_from_the_hashed_open_descriptor(
    monkeypatch: pytest.MonkeyPatch, observer: _Observer, tmp_path: Path
) -> None:
    """Statting the path before open would bind old metadata to replacement bytes."""
    proc_executable = Path(f"/proc/{os.getpid()}/exe")
    expected = proc_executable.stat()
    original_stat = Path.stat

    def misleading_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        details = original_stat(path, follow_symlinks=follow_symlinks)
        if path == proc_executable:
            return os.stat_result(
                (
                    details.st_mode,
                    details.st_ino,
                    details.st_dev + 1,
                    *details[3:],
                )
            )
        return details

    monkeypatch.setattr(Path, "stat", misleading_stat)
    identity = observer.observe_process_identity(os.getpid())
    try:
        assert identity.executable_device == expected.st_dev
        assert identity.executable_inode == expected.st_ino
    finally:
        observer.close_process_identity(identity)


def test_fifo_outcomes_lock_refuses_without_blocking(
    tmp_path: Path,
) -> None:
    """Opening a malformed FIFO lock without O_NONBLOCK would hang the observer."""
    script = r"""
import importlib.util
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
os.mkfifo(root / "outcomes.lock", 0o600)
spec = importlib.util.spec_from_file_location("observer", sys.argv[2])
module = importlib.util.module_from_spec(spec)
sys.modules["observer"] = module
spec.loader.exec_module(module)
original_lstat = Path.lstat
original_fstat = os.fstat
def root_lstat(path):
    details = original_lstat(path)
    return os.stat_result((*details[:4], 0, *details[5:]))
def root_fstat(descriptor):
    details = original_fstat(descriptor)
    return os.stat_result((*details[:4], 0, *details[5:]))
Path.lstat = root_lstat
module.os.fstat = root_fstat
try:
    module._validated_outcomes_lock_at(root)
except module.ObserverError:
    print("refused")
    raise SystemExit(0)
raise SystemExit("FIFO was accepted")
"""
    completed = subprocess.run(
        (sys.executable, "-c", script, str(tmp_path), str(_OBSERVER_PATH)),
        check=False,
        capture_output=True,
        text=True,
        timeout=2,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "refused\n"


def test_high_level_observer_refuses_fixed_path_replacement_after_fd_observation(
    tmp_path: Path,
) -> None:
    """Returning after one path check would accept an old lock or socket proof."""
    script = r"""
import importlib.util
import os
import sys
from dataclasses import dataclass
from pathlib import Path

spec = importlib.util.spec_from_file_location("observer", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules["observer"] = module
spec.loader.exec_module(module)
@dataclass(frozen=True)
class FixedPath:
    path: Path
    device: int
    inode: int
@dataclass(frozen=True)
class Outcomes:
    root: FixedPath
    lock: FixedPath
identity = module.ProcessIdentity(91, 92, 93, 94, "a" * 64, 0, 0, os.open(os.devnull, os.O_RDONLY))
before = Outcomes(FixedPath(Path("/var/lib/omarchy-privilege/outcomes"), 1, 2), FixedPath(Path("/var/lib/omarchy-privilege/outcomes/outcomes.lock"), 3, 4))
after = Outcomes(before.root, FixedPath(before.lock.path, 3, 99))
listener = FixedPath(Path("/run/omarchy-privilege-broker/broker.sock"), 5, 6)
outcomes = iter((before, after))
listeners = iter((listener, listener))
module.observe_process_identity = lambda pid: identity
module._validated_outcomes_lock = lambda: next(outcomes)
module._validate_listener_path = lambda: next(listeners)
module._observe_ofd_lock = lambda *args, **kwargs: object()
module.observe_seqpacket_listener = lambda *args, **kwargs: object()
module.require_process_unchanged = lambda process: None
try:
    module.observe_installed_broker(module.BrokerExpectation(91, 92, "a" * 64))
except module.ObserverError as error:
    if str(error) == "fixed paths changed during broker ownership observation":
        print("refused")
        raise SystemExit(0)
    raise
raise SystemExit("replacement was accepted")
"""
    completed = subprocess.run(
        (sys.executable, "-c", script, str(_OBSERVER_PATH), str(tmp_path)),
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "refused\n"
