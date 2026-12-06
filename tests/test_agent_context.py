"""Optional agent context is bounded display metadata, not an authentication input."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from authprompts.turns import agent_context, turns

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from conftest import FakeSystem

    from authprompts.base import procs


def test_parse_accepts_only_known_clean_display_fields() -> None:
    value = json.dumps(
        {
            "agent": " Codex ",
            "session": "build\n1",
            "cwd": "/work",
            "reason": "check",
            "secret": "not retained",
        }
    )
    assert agent_context.parse(value) == {
        "agent": "Codex",
        "session": "build 1",
        "cwd": "/work",
        "reason": "check",
    }


def test_parse_rejects_malformed_oversized_and_empty_context() -> None:
    assert agent_context.parse("{") is None
    assert agent_context.parse("[]") is None
    assert agent_context.parse(json.dumps({"agent": " "})) is None
    assert agent_context.parse("x" * (agent_context.MAX_RAW_BYTES + 1)) is None
    assert agent_context.parse("[" * 1500 + "]" * 1500) is None
    assert agent_context.normalize([[["deep"]]]) is None


def test_turn_snapshots_context_from_the_live_requester(
    tmp_path: Path, fake: FakeSystem
) -> None:
    raw = json.dumps(
        {
            "agent": "Codex",
            "session": "approval-ui",
            "cwd": "/mnt/work",
            "reason": "test",
        }
    )
    fake.process(
        700,
        "pkexec-queued",
        start_ticks=42,
        env={agent_context.ENVIRONMENT_VARIABLE: raw},
    )
    entry = turns.TurnList(tmp_path / "turns").register(
        "pkexec", 700, "pkexec /usr/bin/true", "codex"
    )
    assert entry.get("agent_context") == {
        "agent": "Codex",
        "session": "approval-ui",
        "cwd": "/mnt/work",
        "reason": "test",
    }


def test_turn_ignores_context_when_requester_changes_before_snapshot(
    tmp_path: Path, fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.process(
        700,
        "pkexec-queued",
        start_ticks=42,
        env={agent_context.ENVIRONMENT_VARIABLE: '{"agent":"Codex"}'},
    )

    def changed(_proc: procs.Proc, _name: str) -> tuple[bool, str | None]:
        return False, None

    monkeypatch.setattr(turns.procs, "environ_value_current", changed)
    entry = turns.TurnList(tmp_path / "turns").register(
        "pkexec", 700, "pkexec /usr/bin/true", "codex"
    )
    assert "agent_context" not in entry


def test_invalid_stored_context_does_not_invalidate_a_live_turn(
    tmp_path: Path, fake: FakeSystem
) -> None:
    fake.process(700, "pkexec-queued", start_ticks=42)
    tl = turns.TurnList(tmp_path / "turns")
    entry = tl.register("pkexec", 700, "pkexec /usr/bin/true", "codex")
    path = tl.dir / f"{entry['seq']}.json"
    raw = json.loads(path.read_text())
    raw["agent_context"] = ["invalid"]
    path.write_text(json.dumps(raw))
    loaded = turns.read_entry(path)
    assert loaded is not None
    assert "agent_context" not in loaded


def test_deeply_nested_stored_context_does_not_invalidate_a_live_turn(
    tmp_path: Path, fake: FakeSystem
) -> None:
    fake.process(700, "pkexec-queued", start_ticks=42)
    tl = turns.TurnList(tmp_path / "turns")
    entry = tl.register("pkexec", 700, "pkexec /usr/bin/true", "codex")
    path = tl.dir / f"{entry['seq']}.json"
    raw = json.loads(path.read_text())
    raw["agent_context"] = [[[["invalid"]]]]
    path.write_text(json.dumps(raw))
    loaded = turns.read_entry(path)
    assert loaded is not None
    assert "agent_context" not in loaded


def test_stored_context_drops_unknown_fields(tmp_path: Path, fake: FakeSystem) -> None:
    fake.process(700, "pkexec-queued", start_ticks=42)
    tl = turns.TurnList(tmp_path / "turns")
    entry = tl.register("pkexec", 700, "pkexec /usr/bin/true", "codex")
    path = tl.dir / f"{entry['seq']}.json"
    raw = json.loads(path.read_text())
    raw["agent_context"] = {"agent": "Codex", "unknown": "not retained"}
    path.write_text(json.dumps(raw))
    loaded = turns.read_entry(path)
    assert loaded is not None
    assert loaded["kind"] == "pkexec"
    assert loaded.get("agent_context") == {"agent": "Codex"}


def test_optional_context_is_dropped_before_it_can_overflow_a_turn(
    tmp_path: Path, fake: FakeSystem
) -> None:
    # Non-ASCII text is small as UTF-8 (under the raw limit) but grows when stored as JSON escapes.
    raw = json.dumps(
        {
            "agent": "\u00e9" * 250,
            "session": "\u00e9" * 250,
            "cwd": "/" + "\u00e9" * 249,
            "reason": "\u00e9" * 250,
        }
    )
    fake.process(
        700,
        "pkexec-queued",
        start_ticks=42,
        env={agent_context.ENVIRONMENT_VARIABLE: raw},
    )
    entry = turns.TurnList(tmp_path / "turns").register(
        "pkexec", 700, "x" * 1800, "codex"
    )
    assert "agent_context" not in entry
