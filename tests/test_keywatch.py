"""keywatch: an open of a watched node wakes the waiter at once; without nodes it is a sleep."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

from authprompts.turns import keywatch

if TYPE_CHECKING:
    from pathlib import Path


def test_an_open_wakes_the_wait(tmp_path: Path) -> None:
    node = tmp_path / "hidraw2"
    node.touch()
    with keywatch.KeyWatch([str(node)]) as watch:
        assert watch.watched == 1
        assert not watch.wait(0.05)                   # nothing happened

        def opener() -> None:
            time.sleep(0.1)
            with node.open("rb"):
                pass

        thread = threading.Thread(target=opener)
        start = time.monotonic()
        thread.start()
        assert watch.wait(5.0)
        assert time.monotonic() - start < 2.0
        thread.join()
        watch.wait(0.05)                              # the close may still be queued
        assert not watch.wait(0.05)                   # drained: no stale wake-up


def test_no_nodes_is_a_plain_sleep(tmp_path: Path) -> None:
    with keywatch.KeyWatch([]) as watch:
        start = time.monotonic()
        assert not watch.wait(0.1)
        assert time.monotonic() - start >= 0.09
        watch.ensure([str(tmp_path / "missing")])    # a node that is gone: no watch, still a sleep
        assert watch.watched == 0
        assert not watch.wait(0.01)


def test_ensure_follows_the_node_set(tmp_path: Path) -> None:
    a, b = tmp_path / "hidraw1", tmp_path / "hidraw2"
    a.touch()
    b.touch()
    with keywatch.KeyWatch([str(a)]) as watch:
        first = watch.fd
        watch.ensure([str(a)])
        assert watch.fd == first                      # unchanged set: same watch
        watch.ensure([str(a), str(b)])
        assert watch.watched == 2
    assert watch.fd == -1


def test_a_replug_at_the_same_name_is_watched_again(tmp_path: Path) -> None:
    """Plan review F7: unplugging removes the node (and its watch); the replug brings the same name."""
    node = tmp_path / "hidraw2"
    node.touch()
    with keywatch.KeyWatch([str(node)]) as watch:
        node.unlink()
        node.touch()                                             # a new inode, same name
        watch.ensure([str(node)])
        assert watch.watched == 1
        with node.open("rb"):
            pass
        assert watch.wait(1.0)
