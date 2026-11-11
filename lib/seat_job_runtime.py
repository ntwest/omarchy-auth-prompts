"""Independent subreaper for one controller and its finite signing job."""
from __future__ import annotations

import ctypes
import json
import os
import re
import signal
import stat
import tempfile
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING

import procs
import settings
from diagnostics import emit
from seat_supervisor import close_prompt, seat_unlocked
from turns import TurnList, read_entry

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

    from seat_policy import JobPolicy, Json


def run_guarded(policy: JobPolicy, action: Callable[[Path], int],
                session_alive: Callable[[], bool], cancelled: Callable[[], bool]) -> int:
    """Fork a separate guardian, then only the job controller beneath it.

    Existing CLI children (in particular the reusable session daemon) are siblings,
    never members of this guardian's descendant tree. Subreaping retains orphaned
    job descendants after controller death until every owned process is killed.
    """
    caller = procs.stat(os.getpid())
    if caller is None:
        raise RuntimeError("missing job caller identity")
    guardian = os.fork()
    if guardian == 0:
        result = 1
        try:
            os.setsid()
            result = _guard(policy, action, session_alive, caller)
        finally:
            os._exit(result)
    while True:
        found, status = os.waitpid(guardian, os.WNOHANG)
        if found:
            return os.waitstatus_to_exitcode(status)
        if cancelled():
            with suppress(ProcessLookupError):
                os.kill(guardian, signal.SIGTERM)
        time.sleep(0.02)


def _guard(policy: JobPolicy, action: Callable[[Path], int],
           session_alive: Callable[[], bool], caller: procs.Proc) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot establish job subreaper")
    stopping = False

    def stop(number: int, frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    root = settings.runtime_dir()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = root.lstat()
    if root.is_symlink() or not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("job runtime must be private and owned")
    (root / ".nobackup").touch()
    with tempfile.TemporaryDirectory(prefix=f"seat-{policy.job_id}-", dir=root) as temporary:
        runtime = Path(temporary)
        (runtime / ".nobackup").touch()
        controller = os.fork()
        if controller == 0:
            result = 1
            try:
                os.setsid()
                for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                    signal.signal(sig, signal.SIG_DFL)
                result = action(runtime)
            except (OSError, RuntimeError, ValueError) as error:
                emit(f"ssh-seat-job: {error}")
            finally:
                os._exit(result)
        try:
            while True:
                state = os.waitid(os.P_PID, controller, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if state is not None:
                    return state.si_status if state.si_code == os.CLD_EXITED else 128 + state.si_status
                if (stopping or not procs.alive(caller.pid, caller.start)
                        or time.monotonic() >= policy.deadline or not seat_unlocked() or not session_alive()):
                    return 124
                time.sleep(0.03)
        finally:
            try:
                _stop_descendants()
            finally:
                try:
                    for marker in runtime.glob("request-*"):
                        request = marker.name.removeprefix("request-")
                        if re.fullmatch("[0-9a-f]{32}", request):
                            close_prompt(f"seat:{policy.job_id}:{request}")
                finally:
                    _close_turns(policy.job_id)


def _stop_descendants() -> None:
    """Freeze the subtree to close spawn races, then kill and reap all descendants."""
    frozen: dict[tuple[int, int], int] = {}
    try:
        while True:
            table = procs.scan()
            newcomers = [table.procs[pid] for pid in table.descendants(os.getpid())
                         if (pid, table.procs[pid].start) not in frozen]
            if not newcomers:
                states = [(procs.stat(pid), start) for pid, start in frozen]
                if all(state is None or state.start != start or state.state in {"T", "t", "Z"} for state, start in states):
                    break
                time.sleep(0.005)
                continue
            for process in newcomers:
                try:
                    descriptor = os.pidfd_open(process.pid)
                except ProcessLookupError:
                    continue
                current = procs.stat(process.pid)
                if (current is None or current.start != process.start
                        or not any(parent.pid == os.getpid() for parent in procs.ancestors(process.pid))):
                    os.close(descriptor)
                    continue
                frozen[(process.pid, process.start)] = descriptor
                with suppress(ProcessLookupError):
                    signal.pidfd_send_signal(descriptor, signal.SIGSTOP)
        for descriptor in frozen.values():
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        # The subreaper owns all survivors once their original parents are killed.
        while True:
            try:
                os.waitpid(-1, 0)
            except ChildProcessError:
                break
    finally:
        for descriptor in frozen.values():
            os.close(descriptor)


def _close_turns(job_id: str) -> None:
    directory = settings.runtime_dir() / "turns"
    if not directory.is_dir():
        return
    turns = TurnList(lock_wait=0.1)
    for path in directory.glob("*.json"):
        entry = read_entry(path)
        if entry is None or entry["kind"] != "ssh":
            continue
        context = entry.get("seat_context")
        if not isinstance(context, str):
            continue
        try:
            value: Json = json.loads(context)
        except ValueError:
            continue
        if not isinstance(value, dict) or value.get("job_id") != job_id:
            continue
        request = value.get("request_id")
        if isinstance(request, str):
            close_prompt(f"seat:{job_id}:{request}")
        turns.remove(entry["seq"])
