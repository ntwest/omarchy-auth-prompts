"""Delegated cards and queue ownership use pinned context and fake desktop tools only."""

from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from typing import TYPE_CHECKING

import askpass
import procs
import turns
from seat_context import PromptContext

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from conftest import FakeSystem


def context() -> PromptContext:
    process = procs.stat(os.getpid())
    assert process is not None
    return PromptContext(
        "a" * 32,
        "b" * 32,
        process.pid,
        process.start,
        "Main",
        "Laptop",
        "ntw",
        "Basement",
        "Owner key",
        "Copy files",
        time.monotonic() + 60,
        1,
    )


def test_agent_modes_and_labels() -> None:
    ctx = context()
    assert askpass.seat_mode("anything", "none") == "touch"
    assert askpass.seat_mode("anything", "confirm") == "confirm"
    assert (
        askpass.seat_mode(
            "Enter PIN and confirm user presence for ED25519-SK key SHA256:x: ", ""
        )
        == "pin"
    )
    assert askpass.seat_mode("unexpected", "") is None
    for mode in ("confirm", "pin", "touch"):
        payload = askpass.payload(mode, "", askpass.seat_context(ctx))
        for word in ("Laptop", "Basement", "Owner key", "Main", ctx.job_id, "Expires"):
            assert word in payload


def test_invalid_context_never_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_SEAT_REQUEST", "garbage")
    assert askpass.main(["Enter PIN for ED25519-SK key x: "]) == 1
    assert askpass.main(["anything"]) == 1


def test_outer_card_uses_own_identity(
    fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.process(701, "ssh", ppid=1)
    fake.process(702, "askpass", ppid=701)
    monkeypatch.setattr(os, "getpid", lambda: 702)
    turns.TurnList().register(
        "ssh", 701, "ntw@Laptop", "terminal", requesting_machine="Main"
    )
    ctx = askpass.context()
    assert ctx["label"] == "ntw@Laptop"
    assert ctx.get("requestingMachine") == "Main"


def test_agent_owner_and_descendants_recognized_by_older_keyuse(
    fake: FakeSystem,
) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "ssh-sk-helper", start_ticks=124, ppid=700)
    entry = turns.TurnList().register("ssh", 700, "test", "Laptop", seat_context="{}")
    assert turns.TurnList().is_alive(entry)
    assert keyuse.ours(procs.scan(), [entry]) == frozenset({700, 701})


def test_long_context_notifications_keep_all_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import events

    stub = tmp_path / "notify"
    log = tmp_path / "notification"
    stub.write_text(
        f'#!/usr/bin/python3 -I\nimport sys,json\nopen({str(log)!r},"w").write(json.dumps(sys.argv))\nprint(1)\n'
    )
    stub.chmod(0o700)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(stub))
    ctx = replace(
        context(),
        requester="R" * 120,
        destination="D" * 120,
        key="K" * 120,
        seat="S" * 120,
    )
    label = ctx.label()
    assert len(label) > 400
    assert events.send("Queued SSH", label, body_max=2400) == 1
    for value in (
        ctx.requester,
        ctx.destination,
        ctx.key,
        ctx.seat,
        ctx.job_id,
        "Expires",
        ctx.description,
    ):
        assert value in log.read_text()
    events.event(
        "ssh-seat-failed",
        "SSH signing failed",
        label,
        ctx.requester,
        wait=True,
        context_max=1800,
    )
    for value in (
        ctx.requester,
        ctx.destination,
        ctx.key,
        ctx.seat,
        ctx.job_id,
        "Expires",
        ctx.description,
    ):
        assert value in log.read_text()


def test_old_readers_retain_dead_agent_until_supervisor_cleanup(
    fake: FakeSystem,
) -> None:
    import keyuse

    fake.process(700, "omarchy-seat-ag", start_ticks=123)
    fake.process(701, "supervisor", start_ticks=124)
    tl = turns.TurnList()
    entry = tl.register(
        "ssh",
        700,
        "labelled request",
        "Laptop",
        seat_context="{}",
        cleanup_owner=(701, 124),
    )
    assert tl.update(entry["seq"], state="active")
    fake.process(700, "omarchy-seat-ag", start_ticks=123, state="Z")
    retained = tl.live()
    assert len(retained) == 1
    assert turns.has_turn(retained[0])
    assert 701 in keyuse.ours(procs.scan(), retained)
    tl.remove(entry["seq"])
    assert not tl.live()


def test_pin_handoff_cancel_targets_only_exact_live_turn(fake: FakeSystem) -> None:
    fake.process(701, "seat-agent", start_ticks=111)
    fake.process(702, "seat-agent", start_ticks=222)
    ctx = PromptContext(
        "a" * 32,
        "b" * 32,
        701,
        111,
        "Main",
        "Laptop",
        "ntw",
        "Basement",
        "Owner key",
        "Copy files",
        time.monotonic() + 60,
        1,
    )
    tl = turns.TurnList()
    own = tl.register(
        "ssh", 701, ctx.label(), "Laptop", seat_context="{}", expected_start=111
    )
    other = tl.register(
        "ssh", 702, "other job", "Basement", seat_context="{}", expected_start=222
    )
    assert tl.update(own["seq"], state="active")
    payload = json.loads(askpass.payload("pin", "", askpass.seat_context(ctx)))
    assert payload["cancelSeq"] == str(own["seq"])
    assert payload["cancelStart"] == "111"
    assert not tl.request_cancel(own["seq"], 112)
    assert not tl.request_cancel(other["seq"], 111)
    assert not any(entry.get("cancel_requested") for entry in tl.live())
    assert tl.request_cancel(own["seq"], 111)
    remaining = tl.get(other["seq"])
    assert remaining is not None
    assert not remaining.get("cancel_requested")
    tl.remove(own["seq"])
    assert not tl.request_cancel(own["seq"], 111)
    assert [entry["seq"] for entry in tl.live()] == [other["seq"]]


