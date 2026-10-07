"""busy (implicit turns) and events."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import busy
import events
import procs

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
    from conftest import FakeSystem

HELPER_CG = "0::/system.slice/system-polkit\\x2dagent\\x2dhelper.slice/polkit-agent-helper@7-28673-11593_37189-{uid}.service"


def runtime_env(tmp_path: Path) -> dict[str, str]:
    return {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}


def test_polkit_helpers_of_this_user_only(fake: FakeSystem, tmp_path: Path) -> None:
    env = runtime_env(tmp_path)
    fake.process(70, "polkit-agent-helper-1", uid=0, cgroup=HELPER_CG.format(uid=1000), env=env)
    fake.process(71, "polkit-agent-helper-1", uid=0, cgroup=HELPER_CG.format(uid=1001), env=env)
    fake.process(72, "polkit-agent-helper-1", uid=0, cgroup="0::/odd", env=env)   # unknown: counted
    fake.process(73, "polkit-agent-helper-1", uid=0, cgroup="0::/odd", env=env, state="Z")
    fake.process(74, "polkit-agent-helper-1", uid=0, cgroup=HELPER_CG.format(uid=1000))  # not this test's
    assert sorted(p.pid for p in busy.polkit_helpers(procs.scan(), 1000)) == [70, 72]


def test_sk_helpers_exclude_own_tree_and_other_users(fake: FakeSystem, tmp_path: Path) -> None:
    env = runtime_env(tmp_path)
    fake.process(79, "ssh", uid=1000, env=env)
    fake.process(80, "ssh-sk-helper", uid=1000, env=env)
    fake.process(81, "ssh-sk-helper", uid=1000, env=env, ppid=79)
    fake.process(82, "ssh-sk-helper", uid=1001, env=env)
    assert [p.pid for p in busy.sk_helpers(procs.scan(), 1000, {81})] == [80]
    assert busy.for_pkexec(1000)
    assert busy.for_ssh(1000, 79)                # 80 is someone else's key use
    fake.process(80, "ssh-sk-helper", uid=1000, env=env, state="Z")
    assert not busy.for_ssh(1000, 79)            # only its own helper (81) is left


def test_outside_test_mode_every_helper_counts(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
    fake.process(90, "ssh-sk-helper", uid=1000)
    assert busy.for_pkexec(1000)


def make_notifier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    out = tmp_path / "notify.txt"
    script = tmp_path / "notify"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {out}\n')
    script.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(script))
    return out


def test_event_logs_and_notifies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = make_notifier(tmp_path, monkeypatch)
    events.event("ssh-turn-timeout", "SSH login stopped", "SSH root@h <b>", "claude (pid 1)",
                 detail="waited 120 s", wait=True)
    line = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert line["kind"] == "ssh-turn-timeout"
    assert line["action"] == "SSH root@h <b>"
    assert line["requester"] == "claude (pid 1)"
    sent = out.read_text()
    assert "SSH login stopped" in sent
    assert "&lt;b&gt;" in sent
    assert "claude (pid 1)" in sent


def test_event_in_test_mode_without_a_stub_only_logs(tmp_path: Path) -> None:
    events.event("k", "s", "a", "r", wait=True)
    assert (tmp_path / "state/events.log").exists()
