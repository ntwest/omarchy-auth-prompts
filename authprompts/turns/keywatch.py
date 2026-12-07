"""Wake up at once when a FIDO device node is opened or closed: inotify on each node.

The watch opens no device. inotify needs only read permission on the node (the desktop user has
an ACL on the FIDO node) and reports opens by any process. It only says "look now": the /proc scan
still decides who uses the key. The kernel merges identical events that queue up back to back, so
the watch is a trigger, never a counter. Without inotify (no symbol, no permission, no node),
wait() is a plain sleep and the periodic scan carries on alone.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import select
import time
from pathlib import Path
from typing import TYPE_CHECKING, Self

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType

IN_CLOSE_WRITE = 0x08
IN_CLOSE_NOWRITE = 0x10
IN_OPEN = 0x20
MASK = IN_OPEN | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE


class KeyWatch:
    def __init__(self, paths: Iterable[str] = ()) -> None:
        self.fd: int = -1
        self.paths: tuple[str, ...] = ()
        self.nodes: tuple[tuple[int, int], ...] = ()
        self.watched: int = 0
        self._settled: bool = False  # this (paths, nodes) was set up, usable or not
        self.ensure(paths)

    @staticmethod
    def _identity(paths: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
        found: list[tuple[int, int]] = []
        for path in paths:
            try:
                st = Path(path).stat()
            except OSError:
                found.append((0, 0))
                continue
            found.append((st.st_dev, st.st_ino))
        return tuple(found)

    def ensure(self, paths: Iterable[str]) -> None:
        """Watch exactly these nodes. A key plugged in or out changes the set; a replug at the same
        name is a new inode (the old watch died with the old node), so it is watched again."""
        wanted = tuple(sorted(paths))
        nodes = self._identity(wanted)
        if self._settled and wanted == self.paths and nodes == self.nodes:
            return
        self.close()
        self.paths = wanted
        self.nodes = nodes
        self._settled = True
        if not wanted:
            return
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            init = libc.inotify_init1
            add = libc.inotify_add_watch
        except OSError, AttributeError:
            return
        fd = int(init(os.O_NONBLOCK | os.O_CLOEXEC))
        if fd < 0:
            return
        self.fd = fd
        for path in wanted:
            if int(add(fd, os.fsencode(path), MASK)) >= 0:
                self.watched += 1
        if self.watched == 0:
            self.close()

    def wait(self, timeout: float) -> bool:
        """Sleep up to `timeout` seconds; True at once when a watched node was opened or closed."""
        timeout = max(0.0, timeout)
        if self.fd < 0 or self.watched == 0:
            time.sleep(timeout)
            return False
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return False
        with contextlib.suppress(OSError):
            while os.read(self.fd, 4096):
                pass
        return True

    def close(self) -> None:
        if self.fd >= 0:
            with contextlib.suppress(OSError):
                os.close(self.fd)
        self.fd = -1
        self.watched = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
