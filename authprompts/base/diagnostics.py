"""Bounded diagnostic delivery without blocking the caller's cancellation loop."""

from __future__ import annotations

import os
import signal
import subprocess
import time

_RELAY = """import os, sys, threading, time
parent = int(sys.argv[1])
def watch_parent():
    while os.getppid() == parent:
        time.sleep(0.05)
    os._exit(1)
threading.Thread(target=watch_parent, daemon=True).start()
try:
    while data := os.read(0, 4096):
        offset = 0
        while offset < len(data):
            offset += os.write(1, data[offset:])
except OSError:
    sys.exit(1)
"""


class DiagnosticRelay:
    """Own a private relay group; never change the inherited sink's file flags.

    SSH supplies a pipe source. Status callers use the bounded, nonblocking input.
    At most one 4096-byte block plus kernel pipe buffers can be retained. Status
    lines are best effort when those buffers fill. Closing allows 100 ms to drain,
    then discards blocked diagnostics so cleanup always wins over output delivery.
    A 50 ms parent check also exits the relay if its caller dies during a write.
    """

    def __init__(self, source: int | None = None) -> None:
        self.process: subprocess.Popen[bytes] = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-c", _RELAY, str(os.getpid())],
            stdin=subprocess.PIPE if source is None else source,
            stdout=2,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.closed: bool = False
        try:
            if self.process.stdin is not None:
                os.set_blocking(self.process.stdin.fileno(), False)
        except OSError:
            self.close()
            raise

    def check(self) -> None:
        if self.closed:
            return
        state = os.waitid(
            os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
        )
        if state is not None and (
            state.si_code != os.CLD_EXITED or state.si_status != 0
        ):
            raise OSError("diagnostic relay failed")

    def write(self, text: str) -> None:
        self.check()
        stream = self.process.stdin
        if stream is None or self.closed:
            raise OSError("diagnostic relay has no status input")
        # PIPE_BUF atomic writes cannot leave partial status lines in a full pipe.
        data = (text + "\n").encode()
        if len(data) > 4096:
            return  # Drop an oversized record whole; never show partial context.
        try:
            os.write(stream.fileno(), data)
        except BlockingIOError:
            return

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.process.stdin is not None:
            self.process.stdin.close()
        deadline = time.monotonic() + 0.1
        while time.monotonic() < deadline:
            if (
                os.waitid(
                    os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                is not None
            ):
                break
            time.sleep(0.005)
        # Never reap before signalling: the unreaped leader reserves its group ID.
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            # The owned group has already exited; still reap our child below.
            self.process.wait(timeout=1)
            return
        self.process.wait(timeout=1)


def emit(text: str) -> bool:
    """Deliver a final/launch diagnostic with bounded cleanup, including broken sinks."""
    try:
        relay = DiagnosticRelay()
    except OSError:
        return False  # No relay was started; callers can refuse launch without another write.
    try:
        relay.write(text)
        return True
    except OSError:
        return False  # Output loss must never prevent the caller from returning its status.
    finally:
        relay.close()
