"""Pins fido_locks' behaviour: FIDO node discovery from sysfs, /proc/locks parsing, openers."""

from __future__ import annotations

from typing import TYPE_CHECKING

import fido_locks

if TYPE_CHECKING:
    import pytest
    from conftest import FakeSystem

NODES: fido_locks.Nodes = {(0, 7, 1556): "/dev/hidraw2", (0, 7, 900): "/dev/hidraw5"}


def test_holder_and_waiter() -> None:
    lines = [
        "1: FLOCK  ADVISORY  WRITE 4242 00:07:1556 0 EOF\n",
        "1: -> FLOCK  ADVISORY  WRITE 4343 00:07:1556 0 EOF\n",
    ]
    assert fido_locks.parse_locks(NODES, lines) == [
        (4242, "/dev/hidraw2", False),
        (4343, "/dev/hidraw2", True),
    ]


def test_only_flock_counts() -> None:
    lines = [
        "2: POSIX  ADVISORY  WRITE 5000 00:07:1556 0 EOF\n",
        "3: OFDLCK ADVISORY  WRITE -1 00:07:1556 0 EOF\n",
    ]
    assert fido_locks.parse_locks(NODES, lines) == []


def test_ofd_pid_minus_one_is_dropped_even_as_flock() -> None:
    assert (
        fido_locks.parse_locks(NODES, ["4: FLOCK ADVISORY WRITE -1 00:07:1556 0 EOF\n"])
        == []
    )


def test_inode_must_match_exactly_on_the_same_device() -> None:
    lines = [
        "5: FLOCK ADVISORY WRITE 6000 00:07:15560 0 EOF\n",  # suffix match must not count
        "6: FLOCK ADVISORY WRITE 6001 00:19:1556 0 EOF\n",  # same inode, other device
        "7: FLOCK ADVISORY WRITE 6002 00:07:900 0 EOF\n",
    ]
    assert fido_locks.parse_locks(NODES, lines) == [(6002, "/dev/hidraw5", False)]


def test_malformed_lines_are_skipped() -> None:
    lines = [
        "",
        "garbage\n",
        "8: FLOCK ADVISORY WRITE notapid 00:07:1556 0 EOF\n",
        "9: FLOCK ADVISORY WRITE 7000 nocolons 0 EOF\n",
        "10: FLOCK\n",
    ]
    assert fido_locks.parse_locks(NODES, lines) == []


def test_missing_locks_file_reads_as_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fido_locks, "LOCKS_PATH", "/nonexistent/locks")
    assert fido_locks.parse_locks(NODES) == []


def test_fido_nodes_reads_the_report_descriptor(fake: FakeSystem) -> None:
    key = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1, 0x09, 0x01]))
    fake.hidraw("hidraw0", bytes([0x05, 0x01, 0x09, 0x06]))  # a keyboard
    nodes, unreadable = fido_locks.fido_nodes()
    assert list(nodes.values()) == [str(key)]
    assert unreadable == 0
    assert fido_locks.is_fido(str(key))


def test_fido_nodes_counts_a_node_without_sysfs_as_unreadable(fake: FakeSystem) -> None:
    (fake.dev / "hidraw9").touch()
    nodes, unreadable = fido_locks.fido_nodes()
    assert nodes == {}
    assert unreadable == 1


def test_openers_tags_locked_per_node(fake: FakeSystem) -> None:
    key = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    nodes, _ = fido_locks.fido_nodes()
    fake.process(101, "brave", {"3": key, "4": "/dev/null"})
    fake.process(102, "ssh-sk-helper", {"5": key})
    fake.process(103, "bash", {"0": "/dev/pts/1"})
    found, unreadable = fido_locks.openers(nodes, frozenset({999}), {(102, str(key))})
    assert sorted(found, key=lambda e: e["pid"]) == [
        {"pid": 101, "comm": "brave", "hidraw": str(key), "locked": False},
        {"pid": 102, "comm": "ssh-sk-helper", "hidraw": str(key), "locked": True},
    ]
    assert unreadable == 0


def test_openers_excludes_and_counts_unreadable(fake: FakeSystem) -> None:
    key = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    nodes, _ = fido_locks.fido_nodes()
    fake.process(201, "me", {"3": key})
    fake.process(202, "other-user")
    fd_dir = fake.proc / "202/fd"
    fd_dir.chmod(0)  # another user's process: its fd links cannot be listed
    try:
        found, unreadable = fido_locks.openers(nodes, frozenset({201}))
    finally:
        fd_dir.chmod(0o755)
    assert found == []
    assert unreadable == 1


def test_process_name(fake: FakeSystem) -> None:
    fake.process(301, "polkit-agent-he")
    assert fido_locks.process_name(301) == "polkit-agent-he"
    assert fido_locks.process_name(302) == "?"
