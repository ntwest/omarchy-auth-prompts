"""turns, C2: polkit entries (v2), tombstones, links, owners and checking, and the ready rule."""

from __future__ import annotations

import json
import os
import random
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pam_waiter
import pytest

from authprompts.turns import turns

if TYPE_CHECKING:
    from conftest import FakeSystem

BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)
HELPER = turns.KeyBusy("polkit", "polkit (polkit-agent-he, pid 70)")


def me() -> int:
    return os.getpid()


def c1_valid(data: object) -> bool:
    """C1's validator (lib/turns.py at 723039a), verbatim in effect: a C1 process still running reads
    the list with it."""
    if not isinstance(data, dict):
        return False
    d = cast("dict[str, object]", data)
    if any(type(d.get(k)) is not int for k in ("v", "seq", "pid", "pid_start")):
        return False
    if d.get("kind") not in ("ssh", "pkexec") or d.get("state") not in ("waiting", "active", "locked"):
        return False
    if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
        return False
    if "pin_retries" in d and type(d["pin_retries"]) is not int:
        return False
    return d["v"] == 1


def polkit(tl: turns.TurnList, label: str = "Authorize running '/usr/bin/true'", *,
           pid: int | None = None, limit: float = 60.0) -> turns.PolkitEntry:
    return tl.register_polkit(pid or me(), label, "unknown", agent=(1, 1), token="auth-0001", limit=limit)


def test_v1_entries_with_new_fields_stay_readable_by_c1(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h", "x")
    assert tl.update(e["seq"], pin_retries=8, pin_plug="boot:1:7", checking=False, token="auth-a1b2",
                     add_owner=(me(), 5), bio=True, uv_retries=3)
    data = json.loads((tl.dir / f"{e['seq']}.json").read_text())
    assert c1_valid(data)
    assert (data["bio"], data["uv_retries"]) == (True, 3)
    assert data["owners"] == [[me(), 5]]
    tl.update(e["seq"], add_owner=(me(), 5))                    # owners are a set
    assert json.loads((tl.dir / f"{e['seq']}.json").read_text())["owners"] == [[me(), 5]]


@pytest.mark.parametrize(("key", "value"), [("bio", "yes"), ("bio", 1), ("uv_retries", "3"), ("uv_retries", True)])
def test_fingerprint_facts_of_the_wrong_type_are_not_an_entry(tmp_path: Path, key: str, value: object) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h", "x")
    path = tl.dir / f"{e['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), key: value}))
    assert turns.read_entry(path) is None


def test_polkit_entries_are_v2_and_invisible_to_c1(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    data = json.loads((tl.dir / f"{p['seq']}.json").read_text())
    assert (data["v"], data["kind"], data["state"], data["helpers"], data["links"]) == (2, "polkit", "waiting", [], None)
    assert data["deadline"] == pytest.approx(data["since"] + 60.0)
    assert not c1_valid(data)
    assert [e["seq"] for e in tl.live()] == [p["seq"]]


@pytest.mark.parametrize("change", [
    {"helpers": [[1, 2]]}, {"helpers": "x"}, {"agent": [1]}, {"links": "8"}, {"cancelled": 0},
    {"state": "active"}, {"since": "now"}, {"v": 1}, {"token": 7}, {"ended": "x"},
])
def test_malformed_polkit_entries_are_ignored(tmp_path: Path, change: dict[str, object]) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    assert turns.read_entry(path) is None


def test_malformed_owners_are_ignored(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "x", "y")
    path = tl.dir / f"{e['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "owners": [[1, "2"]]}))
    assert turns.read_entry(path) is None


def test_tombstone_never_live_and_kept_while_a_helper_lives(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    fake.process(70, "polkit-agent-he", start_ticks=60)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    data = json.loads(path.read_text())
    data["helpers"] = [[70, 60, 41]]
    path.write_text(json.dumps(data))
    tl.update_polkit(p["seq"], cancelled=True, ended=time.time())
    assert tl.live() == []                                     # a tombstone blocks nobody
    assert path.exists()                                       # but stays while its helper lives
    assert [e["seq"] for e in tl.entries()] == [p["seq"]]
    (fake.proc / "70" / "stat").unlink()                       # the helper is gone
    assert tl.live() == []
    assert not path.exists()


def test_tombstone_dropped_after_the_maximum(fake: FakeSystem, tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    fake.process(70, "polkit-agent-he", start_ticks=60)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "helpers": [[70, 60, 41]]}))
    tl.update_polkit(p["seq"], state="done", ended=time.time() - 31)
    tl.live()
    assert not path.exists()


def test_dead_companion_is_not_live(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    (fake.proc / str(me()) / "stat").unlink()                  # SIGKILL: no tombstone written
    assert tl.live() == []
    assert not (tl.dir / f"{p['seq']}.json").exists()          # no helper listed: pruned at once


def test_checking_keeps_an_ssh_entry_alive_through_its_owner(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(902, "ssh", start_ticks=777)
    fake.process(950, "auth-turn", start_ticks=800)            # the watchdog
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", 902, "root@h", "x")
    tl.update(e["seq"], state="active", add_owner=(950, 800))
    (fake.proc / "902" / "stat").unlink()                      # ssh ended, no check running
    assert tl.live() == []
    fake.process(902, "ssh", start_ticks=777)
    e = tl.register("ssh", 902, "root@h", "x")
    tl.update(e["seq"], state="active", add_owner=(950, 800), checking=True)
    (fake.proc / "902" / "stat").unlink()
    assert [x["seq"] for x in tl.live()] == [e["seq"]]         # the check holds the turn
    (fake.proc / "950" / "stat").unlink()
    assert tl.live() == []


def test_link_to_a_locked_pkexec_entry_for_the_same_program(fake: FakeSystem, tmp_path: Path) -> None:
    import fcntl

    fake.process(me(), "auth-turn", start_ticks=50)
    tl = turns.TurnList(tmp_path / "q")
    other = tl.register("pkexec", me(), "pkexec /usr/bin/false", "bash (pid 1)")
    mine = tl.register("pkexec", me(), "pkexec true now", "bash (pid 9120) in foot")
    for e in (other, mine):
        tl.update(e["seq"], state="locked")
    fd = os.open(tl.pkexec_lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    key = fake.lock_key(tl.pkexec_lock)
    (fake.proc / "locks").write_text(f"1: FLOCK ADVISORY WRITE {me()} {key} 0 EOF\n")
    try:
        p = polkit(tl, "Authorize running '/usr/bin/true now'")
        assert (p["links"], p["requester"]) == (mine["seq"], "bash (pid 9120) in foot")
        again = polkit(tl, "Authorize running '/usr/bin/true now'")
        assert again["links"] is None                          # one request per pkexec entry
        unrelated = polkit(tl, "Authentication is needed to mount the disk")
        assert unrelated["links"] is None
    finally:
        os.close(fd)


@pytest.mark.parametrize(("label", "program"), [
    ("pkexec /usr/bin/true a b", "true"), ("pkexec true", "true"),
    ("Authorize running '/usr/bin/true a'", "true"), ("Authorize running 'x'", "x"),
    ("Authentication is needed to mount", None), ("root@h", None),
])
def test_program_of(label: str, program: str | None) -> None:
    assert turns.program_of(label) == program


@pytest.mark.parametrize(("label", "target"), [
    ("pkexec /usr/bin/true a b", ("root", "/usr/bin/true a b")),
    ("pkexec --user ntw /usr/bin/id", ("ntw", "/usr/bin/id")),
    ("pkexec --keep-cwd -u alice ls -l", ("alice", "ls -l")),
    ("pkexec --user", None), ("pkexec", None),
    ("Authorize running '/usr/bin/true a'", None), ("root@h", None),
])
def test_pkexec_target(label: str, target: tuple[str, str] | None) -> None:
    assert turns.pkexec_target(label) == target


def test_request_cancel_only_while_waiting_and_by_start_time(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h", "x")
    assert not tl.request_cancel(e["seq"], e["pid_start"] + 1)   # a stale click: another process
    assert tl.request_cancel(e["seq"], e["pid_start"])
    assert tl.get(e["seq"]) is not None
    f = tl.register("ssh", me(), "root@h", "x")
    tl.update(f["seq"], state="active")
    assert not tl.request_cancel(f["seq"], f["pid_start"])      # it has its turn: too late
    p = polkit(tl)
    assert tl.request_cancel(p["seq"], p["pid_start"])
    tl.update_polkit(p["seq"], cancelled=True)
    assert not tl.request_cancel(p["seq"], p["pid_start"])      # a tombstone
    assert not tl.request_cancel(999, 1)


# ---- the ready rule ------------------------------------------------------------------------

def ssh(seq: int, state: turns.State = "waiting") -> turns.Entry:
    return {"v": 1, "seq": seq, "kind": "ssh", "state": state, "label": f"ssh{seq}", "requester": "r",
            "pid": seq, "pid_start": 1}


def pkexec(seq: int, state: turns.State = "waiting") -> turns.Entry:
    return {"v": 1, "seq": seq, "kind": "pkexec", "state": state, "label": f"pkexec p{seq}",
            "requester": "r", "pid": seq, "pid_start": 1}


def pk(seq: int, state: turns.PolkitState = "waiting", links: int | None = None) -> turns.PolkitEntry:
    return {"v": 2, "seq": seq, "kind": "polkit", "state": state, "label": f"polkit{seq}",
            "requester": "r", "pid": seq, "pid_start": 1, "agent": [1, 1], "links": links,
            "helpers": [], "since": 0.0, "deadline": 60.0, "cancelled": False, "token": "t"}


def ahead_label(v: turns.Verdict) -> str:
    return v.ahead["label"] if v.ahead else (v.busy.name if v.busy else "")


def test_first_in_line_with_a_free_key_is_ready() -> None:
    a, b = ssh(1), ssh(2)
    assert turns.ready(a, [a, b]) == turns.Verdict(ready=True, place=1)
    v = turns.ready(b, [a, b])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "ssh1")


def test_lock_or_open_externals_hold_everyone_back() -> None:
    a = ssh(1)
    v = turns.ready(a, [a], busy=[BRAVE])
    assert (v.ready, v.place, v.busy) == (False, 1, BRAVE)       # "next in line", blocked by Brave


def test_an_entry_holding_its_turn_blocks_whatever_its_place() -> None:
    late_active = ssh(5, "active")
    early = pk(3)
    assert ahead_label(turns.ready(early, [early, late_active])) == "ssh5"


def test_unlisted_polkit_helpers_hold_back_ssh_and_pkexec_only() -> None:
    s, x, p = ssh(1), pkexec(2), pk(3)
    assert turns.ready(s, [s], helpers=[HELPER]).busy == HELPER
    assert turns.ready(x, [x], helpers=[HELPER]).busy == HELPER
    assert turns.ready(p, [p], helpers=[HELPER]).ready


def test_pkexec_then_ssh_then_polkit_does_not_deadlock() -> None:
    """Review B1(a): pkexec-queued P takes its turn (locked), ssh S queues, then P's polkit request
    U registers linking P. U takes P's place, ahead of S."""
    p, s = pkexec(5, "locked"), ssh(6)
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"
    u = pk(7, links=5)
    live = [p, s, u]
    vu = turns.ready(u, live)
    assert (vu.ready, vu.place) == (True, 1)                      # never waits for pkexec
    assert ahead_label(turns.ready(s, live)) == "polkit7"         # the head, not the pkexec it continues
    p_done = [s, pk(7, "turn", links=5)]                          # pkexec's command started
    assert ahead_label(turns.ready(s, p_done)) == "polkit7"
    assert turns.ready(s, [s]).ready                              # polkit request over


def test_dbus_request_and_a_waiting_pkexec_do_not_deadlock() -> None:
    """Review B1(b): pkexec P2 waits (ticket 5), a D-Bus request U arrives (ticket 6)."""
    p2, u = pkexec(5), pk(6)
    assert turns.ready(u, [p2, u]).ready                          # U never waits for a pkexec
    assert ahead_label(turns.ready(p2, [p2, u])) == "polkit6"     # P2 waits while U lives
    assert turns.ready(p2, [p2]).ready


def test_a_polkit_entry_waits_for_an_earlier_ssh_and_counts_only_blockers() -> None:
    s, x, u = ssh(4), pkexec(5), pk(6)
    v = turns.ready(u, [s, x, u])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "ssh4")   # pkexec 5 is not counted


def test_ssh_between_link_and_polkit_waits_behind_the_polkit() -> None:
    s, u = ssh(6), pk(7, links=5)
    v = turns.ready(s, [s, u])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "polkit7")


def test_waiting_pkexec_then_ssh_then_dbus_polkit_does_not_deadlock() -> None:
    """Plan review F1: pkexec-queued P waits (ticket 5), an ssh S (6), a D-Bus request U (7)."""
    p, s, u = pkexec(5), ssh(6), pk(7)
    live = [p, s, u]
    assert turns.ready(u, live).ready                             # P cannot start while U lives ...
    assert ahead_label(turns.ready(p, live)) == "polkit7"
    assert ahead_label(turns.ready(s, live)) == "polkit7"         # ... and S keeps behind P (rereview R1)
    assert turns.ready(p, [p, s]).ready                           # U done: P first, in its place
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"


def test_a_waiting_pkexec_keeps_its_place_while_polkit_requests_come_and_go() -> None:
    """Rereview R1: a stream of D-Bus requests must not let later ssh logins overtake a waiting
    pkexec-queued entry; the earlier ssh is not held back."""
    s4, p, s6, u = ssh(4), pkexec(5), ssh(6), pk(9)
    live = [s4, p, s6, u]
    assert turns.ready(s4, live).ready
    assert not turns.ready(s6, live).ready
    assert not turns.ready(u, live).ready                         # s4 is the head
    assert turns.ready(u, [p, s6, u]).ready                       # s4 done: the D-Bus request
    assert turns.ready(p, [p, s6]).ready                          # then P, before s6


@pytest.mark.parametrize("label", ["pkexec --user root true", "pkexec --keep-cwd /usr/bin/true",
                                   "pkexec --disable-internal-agent true"])
def test_pkexec_options_do_not_hide_the_program(label: str) -> None:
    assert turns.program_of(label) == "true"


@pytest.mark.parametrize("message", ["Authentifizierung ist erforderlich, um »/usr/bin/true« auszuführen",
                                     "Custom message from an exec.path annotation", "pkexec --user"])
def test_an_unlinked_pkexec_request_never_deadlocks(message: str) -> None:
    """Plan review F2: the flow's message does not name the program (`--user`, a translated or a
    custom message), so U links nothing. P is locked (its pkexec runs U), an ssh S queued between."""
    p, s = pkexec(5, "locked"), ssh(6)
    u: turns.PolkitEntry = {**pk(7), "label": message}
    live = [p, s, u]
    assert turns.ready(u, live).ready                             # it takes the lone locked pkexec's place
    assert ahead_label(turns.ready(s, live)) == message
    assert turns.ready(s, [p, s]).ready is False                  # (U gone: P holds again)
    later: turns.PolkitEntry = {**u, "seq": 8}
    two: list[turns.AnyEntry] = [p, pkexec(6, "locked"), later]
    assert turns.places(two)[8] == (8, 8)                         # two locked: no guess


def test_without_a_polkit_request_a_locked_pkexec_holds() -> None:
    p, s = pkexec(5, "locked"), ssh(6)
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"


def test_only_locked_pkexec_yields_to_a_live_polkit_request() -> None:
    active, locked, request = pkexec(5, "active"), pkexec(6, "locked"), pk(7)

    assert turns.holds(active, polkit_live=True)
    assert not turns.holds(locked, polkit_live=True)
    assert ahead_label(turns.ready(request, [active, locked, request])) == "pkexec p5"


def wait_edges(live: list[turns.AnyEntry]) -> dict[int, int]:
    edges: dict[int, int] = {}
    for e in live:
        if turns.has_turn(e):
            continue
        v = turns.ready(e, live)
        if v.ahead is not None:
            edges[e["seq"]] = v.ahead["seq"]
    return edges


def test_random_interleavings_always_progress() -> None:
    """Any mix of entries: the wait-for graph has no cycle, at most one waiting entry is ready, none
    while an entry holds its turn, and with no holder (and a free key) someone is ready."""
    rng = random.Random(20261006)
    for _ in range(3000):
        live: list[turns.AnyEntry] = []
        pkexec_seqs: list[int] = []
        for seq in range(1, rng.randint(1, 7) + 1):
            kind = rng.choice(["ssh", "pkexec", "polkit"])
            if kind == "ssh":
                live.append(ssh(seq, rng.choice(["waiting", "waiting", "active"])))
            elif kind == "pkexec":
                live.append(pkexec(seq, rng.choice(["waiting", "locked"])))
                pkexec_seqs.append(seq)
            else:
                link = rng.choice([None, *pkexec_seqs]) if pkexec_seqs else None
                live.append(pk(seq, rng.choice(["waiting", "waiting", "turn"]), links=link))
        polkit_live = any(e["kind"] == "polkit" for e in live)
        holders = [e for e in live if turns.holds(e, polkit_live)]
        edges = wait_edges(live)
        for start in edges:
            seen = {start}
            node = edges.get(start)
            while node is not None:
                assert node not in seen, f"cycle through {node} in {live}"
                seen.add(node)
                node = edges.get(node)
        waiting = [e for e in live if not turns.has_turn(e)]
        ready = [e for e in waiting if turns.ready(e, live).ready]
        assert len(ready) <= 1
        if holders:
            assert ready == []
        elif waiting:
            assert len(ready) == 1, live


def test_many_concurrent_registrations_with_polkit(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    polkit(tl)
    script = ("import sys; sys.path[:0] = sys.argv[1].split(':'); from authprompts.turns import turns; import pathlib, os;"
              "print(turns.TurnList(pathlib.Path(sys.argv[3])).register('ssh', os.getpid(), 'x', 'y')['seq'])")
    repo = Path(turns.__file__).resolve().parents[2]
    children = [subprocess.Popen(["/usr/bin/python3", "-I", "-c", script, f"{repo}:{repo / 'lib'}:{repo / 'polkit-dialog'}", "",
                                  str(tmp_path / "q")], stdout=subprocess.PIPE, text=True) for _ in range(5)]
    seqs = sorted(int(c.communicate()[0]) for c in children)
    assert seqs == list(range(seqs[0], seqs[0] + 5))


# ---- helper claiming ------------------------------------------------------------------------

def test_claim_helpers_by_counter_and_high_water_mark(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    claimed = tl.claim_helpers(a["seq"], [(69, 400, 40), (70, 500, 41)])
    assert claimed is not None
    assert claimed["helpers"] == [[70, 500, 41]]                  # the first claim: the newest only
    assert (tl.dir / ".helpers").read_text() == "500 41"
    again = tl.claim_helpers(a["seq"], [(70, 500, 41), (71, 600, 42)])   # a wrong-password restart
    assert again is not None
    assert again["helpers"] == [[70, 500, 41], [71, 600, 42]]
    b = polkit(tl)
    late = tl.claim_helpers(b["seq"], [(70, 500, 41), (71, 600, 42), (69, 400, 40)])
    assert late is not None
    assert late["helpers"] == []                  # listed elsewhere, or older than the mark: an orphan
    reset = tl.claim_helpers(b["seq"], [(80, 900, 0)])   # the helper socket restarted: counter at 0
    assert reset is not None
    assert reset["helpers"] == [[80, 900, 0]]


def test_claim_sets_the_state_in_the_same_write(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    claimed = tl.claim_helpers(a["seq"], [(70, 500, 41)], state="turn")
    assert claimed is not None
    assert (claimed["state"], claimed["helpers"]) == ("turn", [[70, 500, 41]])


def test_turn_is_never_written_over_a_cancelled_or_ended_entry(tmp_path: Path) -> None:
    """Live fix 3: a cancelled or ended request never becomes the turn, whichever writer asks."""
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    tl.update_polkit(a["seq"], cancelled=True)
    kept = tl.update_polkit(a["seq"], state="turn")
    assert kept is not None
    assert (kept["state"], kept["cancelled"]) == ("waiting", True)
    assert tl.claim_helpers(a["seq"], [(70, 500, 41)], state="turn") is None   # a tombstone never claims
    assert tl.get(a["seq"]) == kept
    b = polkit(tl)
    tl.update_polkit(b["seq"], state="done", ended=time.time())
    gone = tl.update_polkit(b["seq"], state="turn")
    assert gone is not None
    assert gone["state"] == "done"
    c = polkit(tl)
    tl.update_polkit(c["seq"], state="turn")
    after = tl.update_polkit(c["seq"], cancelled=True, ended=time.time())   # a cancel after the turn
    assert after is not None
    assert (after["state"], after["cancelled"]) == ("turn", True)           # unchanged semantics


def test_turn_is_never_written_over_a_cancel_requested(tmp_path: Path) -> None:
    """Live fix 3, round 1 (I2): a notification click, or the companion's own cancel, wins over a
    promotion still in flight; the claim still lists the helper, the state stays."""
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    assert tl.request_cancel(a["seq"], a["pid_start"])
    claimed = tl.claim_helpers(a["seq"], [(70, 500, 41)], state="turn")
    assert claimed is not None
    assert (claimed["state"], claimed["helpers"]) == ("waiting", [[70, 500, 41]])
    kept = tl.update_polkit(a["seq"], state="turn")
    assert kept is not None
    assert kept["state"] == "waiting"
    b = polkit(tl)
    tl.update_polkit(b["seq"], state="turn")
    marked = tl.update_polkit(b["seq"], cancel_requested=True)       # a cancel after the turn
    assert marked is not None
    assert (marked["state"], marked.get("cancel_requested"), turns.is_tombstone(marked)) == ("turn", True, False)


def test_a_helper_older_than_the_last_tombstones_helpers_is_not_adopted(tmp_path: Path) -> None:
    """System review m7: request A (cancelled while pam_u2f ran) leaves its helper alive; request
    B's companion must not claim an even older lingering helper as its own."""
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    tl.claim_helpers(a["seq"], [(70, 500, 41)])
    tl.update_polkit(a["seq"], cancelled=True, ended=time.time())
    (tl.dir / ".helpers").write_text("0 0")                       # whatever the mark says
    b = polkit(tl)
    claimed = tl.claim_helpers(b["seq"], [(69, 450, 40)])
    assert claimed is not None
    assert claimed["helpers"] == []


def test_the_next_requests_helper_is_claimed_though_it_started_before_the_tombstone(tmp_path: Path) -> None:
    """Rereview N4: Quickshell starts B's helper as A's flow completes, before A's companion reads
    its EOF and writes the tombstone; B must still claim it."""
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    tl.claim_helpers(a["seq"], [(70, 500, 41)])
    b_helper = (71, 520, 42)                                      # started 200 ms before A's end
    tl.update_polkit(a["seq"], cancelled=True, ended=time.time())
    b = polkit(tl)
    claimed = tl.claim_helpers(b["seq"], [b_helper])
    assert claimed is not None
    assert claimed["helpers"] == [[71, 520, 42]]


def test_claim_in_connection_order_and_not_for_tombstones(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    claimed = tl.claim_helpers(a["seq"], [(71, 600, 42)])
    assert claimed is not None
    claimed = tl.claim_helpers(a["seq"], [(72, 600, 43), (73, 600, 44)])   # same tick: counter decides
    assert claimed is not None
    assert claimed["helpers"] == [[71, 600, 42], [72, 600, 43], [73, 600, 44]]
    tl.update_polkit(a["seq"], cancelled=True)
    assert tl.claim_helpers(a["seq"], [(74, 700, 45)]) is None
    assert tl.claim_helpers(999, [(74, 700, 45)]) is None


def test_corrupt_mark_reads_as_zero(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    (tl.dir / ".helpers").write_text("garbage")
    claimed = tl.claim_helpers(a["seq"], [(70, 5, 1)])
    assert claimed is not None
    assert claimed["helpers"] == [[70, 5, 1]]


def test_hostile_polkit_text_is_cleaned(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = tl.register_polkit(me(), "Authorize running '/usr/bin/x\nFAKE'\u202e<b>", "a\x1bb", agent=(1, 1),
                           token="auth-1", limit=60)
    assert p["label"] == "Authorize running '/usr/bin/x FAKE'<b>"
    assert p["requester"] == "a b"


def test_claim_helpers_orders_by_the_waiters_current_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The final review's M5: one rule for "the request's current helper", pam_waiter.current_key.
    With that key swapped for (counter, start) the first claim takes the other candidate."""
    assert turns.current_key is pam_waiter.current_key
    tl = turns.TurnList(tmp_path / "q")
    a = polkit(tl)
    def counter_first(h: tuple[int, int, int]) -> tuple[int, int]:
        return h[2], h[1]

    monkeypatch.setattr(turns, "current_key", counter_first)
    claimed = tl.claim_helpers(a["seq"], [(70, 500, 41), (71, 400, 99)])
    assert claimed is not None
    assert claimed["helpers"] == [[71, 400, 99]]
