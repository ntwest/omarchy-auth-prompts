"""turns: order, liveness, safe reads, the lock deadline, waiting."""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from authprompts.turns import turns

if TYPE_CHECKING:
    from conftest import FakeSystem

REPO = Path(__file__).resolve().parent.parent


def me() -> int:
    return os.getpid()


BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)


def test_default_root_is_the_test_runtime(tmp_path: Path) -> None:
    assert turns.TurnList().root == tmp_path / "rt"


def test_register_orders_and_lists(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "root@h", "claude (pid 1)")
    b = tl.register("pkexec", me(), "pkexec /usr/bin/true", "bash (pid 2)")
    assert b["seq"] == a["seq"] + 1
    assert [e["seq"] for e in tl.live()] == [a["seq"], b["seq"]]
    assert oct(tl.dir.stat().st_mode & 0o777) == "0o700"


def test_dead_pid_is_cleaned(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    child = subprocess.Popen(["/usr/bin/true"])
    child.wait()
    tl.register("ssh", me(), "x", "y")
    dead = tl.register("ssh", me(), "dead", "y")
    path = tl.dir / f"{dead['seq']}.json"
    data = json.loads(path.read_text())
    data["pid"] = child.pid
    path.write_text(json.dumps(data))
    assert [e["label"] for e in tl.live()] == ["x"]
    assert not path.exists()


def test_reused_pid_is_dead(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "x", "y")
    path = tl.dir / f"{e['seq']}.json"
    data = json.loads(path.read_text())
    data["pid_start"] += 1
    path.write_text(json.dumps(data))
    assert tl.live() == []


def test_locked_pkexec_entry_needs_a_holder(host_tmp_path: Path) -> None:
    tl = turns.TurnList(host_tmp_path / "q")
    e = tl.register("pkexec", me(), "pkexec true", "y")
    tl.update(e["seq"], state="locked")
    assert tl.live() == []  # locked, nobody holds pkexec.lock: stale
    e = tl.register("pkexec", me(), "pkexec true", "y")
    tl.update(e["seq"], state="locked")
    fd = os.open(tl.pkexec_lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert [x["seq"] for x in tl.live()] == [e["seq"]]
    finally:
        os.close(fd)


def test_flock_held_counts_holders_not_waiters(
    fake: FakeSystem, tmp_path: Path
) -> None:
    lock = tmp_path / "pkexec.lock"
    lock.touch()
    key = fake.lock_key(lock)
    (fake.proc / "locks").write_text(f"1: -> FLOCK  ADVISORY  WRITE 4343 {key} 0 EOF\n")
    assert not turns.flock_held(lock)
    (fake.proc / "locks").write_text(f"1: FLOCK  ADVISORY  WRITE 4342 {key} 0 EOF\n")
    assert turns.flock_held(lock)


def test_flock_held_matches_btrfs_mountinfo_superblock(
    fake: FakeSystem, tmp_path: Path
) -> None:
    lock = tmp_path / "pkexec.lock"
    lock.touch()
    ino = lock.stat().st_ino
    mount_point = str(tmp_path.resolve()).replace(" ", r"\040")
    (fake.proc / "self").mkdir(exist_ok=True)
    (fake.proc / "self" / "mountinfo").write_text(
        f"189 35 0:59 /@scratch {mount_point} rw - btrfs /dev/sdb1 rw\n"
    )
    (fake.proc / "locks").write_text(
        f"1: FLOCK  ADVISORY  WRITE 4342 00:3b:{ino} 0 EOF\n"
    )
    assert turns.flock_held(lock)


def test_waiting_pkexec_entry_lives_by_pid(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("pkexec", me(), "pkexec true", "y")
    assert [x["seq"] for x in tl.live()] == [e["seq"]]


def test_safe_reads(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    tl.ensure()
    os.mkfifo(tl.dir / "7.json")
    (tl.dir / "8.json").symlink_to("/etc/passwd")
    (tl.dir / "9.json").write_text("x" * 5000)
    (tl.dir / "10.json").write_text("{not json")
    (tl.dir / "11.json").write_text(json.dumps({"v": 1, "seq": True, "kind": "ssh"}))
    for name in ("7", "8", "9", "10", "11"):
        assert turns.read_entry(tl.dir / f"{name}.json") is None
    assert tl.snapshot() == []


def test_an_entry_from_the_previous_release_keeps_working(tmp_path: Path) -> None:
    """Turn files persist across an upgrade; the keys of the removed delegated path are ignored."""
    tl = turns.TurnList(tmp_path / "q")
    live = tl.register("ssh", me(), "root@h", "claude (pid 1)")
    path = tl.dir / f"{live['seq']}.json"
    raw = json.loads(path.read_text())
    raw.update(
        {
            "seat_context": "{}",
            "outer_context": "ctx",
            "outer_job": "job",
            "destination": "ntw@host",
            "state": "active",
        }
    )
    path.write_text(json.dumps(raw))
    entry = turns.read_entry(path)
    assert entry is not None
    assert (entry["seq"], entry["kind"], entry["state"]) == (
        live["seq"],
        "ssh",
        "active",
    )
    assert [e["seq"] for e in tl.live()] == [live["seq"]]
    assert (
        tl.request_cancel(live["seq"], entry["pid_start"]) is False
    )  # no longer waiting
    tl.update(live["seq"], pin_retries=2)
    again = turns.read_entry(path)
    assert again is not None
    assert again.get("pin_retries") == 2
    tl.remove(live["seq"])
    assert tl.live() == []


def test_seq_recovers_from_corruption(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "a", "y")
    (tl.dir / ".seq").write_text("garbage")
    b = tl.register("ssh", me(), "b", "y")
    assert b["seq"] == a["seq"] + 1


def test_labels_are_cleaned(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h\nInjected", "x\x07y")
    assert e["label"] == "root@h Injected"
    assert e["requester"] == "x y"


def test_lock_deadline_fails_open(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q", lock_wait=0.2)
    tl.ensure()
    fd = os.open(tl.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        started = time.monotonic()
        with pytest.raises(turns.LockTimeout):
            tl.register("ssh", me(), "x", "y")
        assert 0.15 <= time.monotonic() - started < 2
    finally:
        os.close(fd)


@pytest.mark.xdist_group("timing")
def test_concurrent_registration_keeps_unique_increasing_seqs(tmp_path: Path) -> None:
    script = (
        "import sys; sys.path[:0] = sys.argv[1].split(':');"
        "from authprompts.turns import turns; import pathlib, os;"
        "tl = turns.TurnList(pathlib.Path(sys.argv[3]));"
        "print(tl.register('ssh', os.getpid(), 'x', 'y')['seq'])"
    )
    children = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                f"{REPO}:{REPO / 'lib'}:{REPO / 'polkit-dialog'}",
                "",
                str(tmp_path / "q"),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        for _ in range(20)
    ]
    seqs = sorted(int(p.communicate()[0]) for p in children)
    assert seqs == list(range(seqs[0], seqs[0] + 20))


def busy_verdict(me: turns.AnyEntry, live: list[turns.AnyEntry]) -> turns.Verdict:
    return turns.ready(me, live, busy=[BRAVE])


def test_wait_turn_goes_when_first_and_not_busy(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "a", "y")
    b = tl.register("ssh", me(), "b", "y")
    seen: list[str] = []

    def sleep(_: float) -> None:
        tl.remove(a["seq"])

    def on_wait(v: turns.Verdict, waited: float) -> None:
        seen.append(v.ahead["label"] if v.ahead else "busy")

    assert (
        turns.wait_turn(tl, b["seq"], timeout=5, sleep=sleep, on_wait=on_wait) == "turn"
    )
    assert seen == ["a"]
    assert tl.live()[0]["state"] == "active"


def test_wait_turn_times_out_and_names_what_is_busy(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "a", "y")
    t = [0.0]
    seen: list[tuple[str, float]] = []

    def clock() -> float:
        return t[0]

    def sleep(dt: float) -> None:
        t[0] += dt

    def on_wait(v: turns.Verdict, waited: float) -> None:
        seen.append((v.busy.name if v.busy else "?", waited))

    outcome = turns.wait_turn(
        tl,
        a["seq"],
        timeout=1,
        verdict=busy_verdict,
        clock=clock,
        sleep=sleep,
        poll=0.25,
        on_wait=on_wait,
    )
    assert outcome == "timeout"
    assert seen == [
        ("Brave", 0.0),
        ("Brave", 0.25),
        ("Brave", 0.5),
        ("Brave", 0.75),
        ("Brave", 1.0),
    ]
    assert t[0] == 1.0


def test_wait_turn_gone_when_entry_removed(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "a", "y")
    tl.remove(a["seq"])
    assert turns.wait_turn(tl, a["seq"], timeout=1) == "gone"


def test_wait_turn_gone_when_the_verdict_removes_the_entry(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    seq = tl.register("ssh", me(), "a", "y")["seq"]

    def remove_then_ready(
        me_: turns.AnyEntry, live: list[turns.AnyEntry]
    ) -> turns.Verdict:
        tl.remove(seq)
        return turns.ready(me_, live)

    assert turns.wait_turn(tl, seq, timeout=1, verdict=remove_then_ready) == "gone"


def test_wait_turn_cancelled_by_request(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = tl.register("ssh", me(), "a", "y")

    def sleep(_: float) -> None:
        assert tl.request_cancel(a["seq"], a["pid_start"])

    assert (
        turns.wait_turn(tl, a["seq"], timeout=5, verdict=busy_verdict, sleep=sleep)
        == "cancelled"
    )


def test_register_tolerates_fifo_at_seq(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    tl.ensure()
    os.mkfifo(tl.dir / ".seq")
    # Should succeed promptly despite FIFO blocking os.open normally
    e = tl.register("ssh", me(), "test", "y")
    assert e["seq"] >= 1


def test_register_tolerates_fifo_at_tmp(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    tl.ensure()
    tmp_path_obj = tl.dir / f".tmp-{os.getpid()}"
    os.mkfifo(tmp_path_obj)
    # Should succeed promptly: _write() unlinks the FIFO first, then opens with O_EXCL
    e = tl.register("ssh", me(), "test", "y")
    assert e["seq"] >= 1
    # tmp was moved to the entry file via replace()
    assert (tl.dir / f"{e['seq']}.json").exists()
