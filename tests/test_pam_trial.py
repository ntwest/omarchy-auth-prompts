"""tools/pam_trial.py: finding the trial's pamtester and staging the entry the waiter obeys."""

from __future__ import annotations

import os
import subprocess
from typing import TYPE_CHECKING, Any, cast

import pam_trial
import pytest
from conftest import HELPER_UNIT_CAT

from authprompts.base import procs
from authprompts.turns import turns

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

UNIT = "0::/system.slice/auth-turn-trial@1-0-4242-{uid}.service"


def test_find_trial_only_in_a_trial_unit_of_this_uid(fake: FakeSystem) -> None:
    uid = os.getuid()
    fake.process(
        50, "pamtester", start_ticks=900, cgroup="0::/user.slice/session-2.scope"
    )
    fake.process(51, "pamtester", start_ticks=901, cgroup=UNIT.format(uid=uid + 1))
    assert pam_trial.find_trial(procs.scan(), uid) is None
    fake.process(52, "pamtester", start_ticks=902, cgroup=UNIT.format(uid=uid))
    assert pam_trial.find_trial(procs.scan(), uid) == (52, 902, 1, 4242)


def test_stage_lists_the_pamtester_in_each_mode() -> None:
    tl = turns.TurnList()
    for i, (mode, state, cancelled) in enumerate(
        (
            ("cancelled", "waiting", True),
            ("turn", "turn", False),
            ("wait-then-turn", "waiting", False),
        )
    ):
        entry = pam_trial.stage(tl, (os.getpid(), 10_000 + i, 1, 4242), mode)
        read = tl.get(entry["seq"])
        assert read is not None
        assert read["kind"] == "polkit"
        assert (read["state"], read["cancelled"]) == (state, cancelled)
        assert read["helpers"] == [[os.getpid(), 10_000 + i, 1]]
        tl.remove(entry["seq"])


def test_the_trial_unit_gets_the_helpers_sandbox_the_pty_and_a_run_limit() -> None:
    """Controller ruling 8 / plan review M1: the drop-in's ProtectHome=read-only wins, DeviceAllow
    accumulates, nothing about how the helper is started comes along."""
    argv = pam_trial.trial_command("ntw", 1000, HELPER_UNIT_CAT, "/x/pkexec-queued")
    assert argv[:7] == [
        "/x/pkexec-queued",
        "/usr/bin/systemd-run",
        "--pty",
        "--wait",
        "--quiet",
        "--collect",
        "--unit=auth-turn-trial@1-0-0-1000.service",
    ]
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert "ProtectHome=read-only" in props
    assert "ProtectHome=yes" not in props
    assert "PrivateDevices=no" in props
    assert [x for x in props if x.startswith("DeviceAllow=")] == [
        "DeviceAllow=/dev/null rw",
        "DeviceAllow=/dev/urandom r",
        "DeviceAllow=char-hidraw rw",
        "DeviceAllow=char-pts rw",
    ]
    for wanted in (
        "MemoryDenyWriteExecute=yes",
        "SystemCallFilter=@system-service",
        "RestrictAddressFamilies=AF_UNIX",
        "ProtectSystem=strict",
        "PrivateNetwork=yes",
        "RuntimeMaxSec=90",
    ):
        assert wanted in props
    assert not any(
        x.startswith(("ExecStart=", "StandardInput=", "Type=")) for x in props
    )
    assert argv[-4:] == ["/usr/bin/pamtester", "auth-turn-trial", "ntw", "authenticate"]


def test_force_turn_marks_the_newest_live_request(tmp_path: Path) -> None:
    tl = turns.TurnList()
    assert pam_trial.force_turn(tl) is None
    tl.register_polkit(os.getpid(), "x", "", agent=(1, 1), token="auth-1", limit=60)
    b = tl.register_polkit(os.getpid(), "y", "", agent=(1, 1), token="auth-2", limit=60)
    done = pam_trial.force_turn(tl)
    assert done is not None
    assert (done["seq"], done["state"]) == (b["seq"], "turn")


def test_list_settings_accumulate_across_drop_ins() -> None:
    text = (
        HELPER_UNIT_CAT
        + "\n[Service]\nSystemCallFilter=~@privileged\nRestrictAddressFamilies=AF_NETLINK\n"
    )
    props = pam_trial.sandbox_properties(text)
    assert [p for p in props if p.startswith("SystemCallFilter=")] == [
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged",
    ]
    assert "RestrictAddressFamilies=AF_UNIX" in props
    assert "RestrictAddressFamilies=AF_NETLINK" in props
    reset = pam_trial.sandbox_properties(
        HELPER_UNIT_CAT + "\n[Service]\nDeviceAllow=\n"
    )
    assert not any(p.startswith("DeviceAllow=") for p in reset)


@pytest.mark.parametrize(
    ("state", "stops"),
    [
        ("inactive", False),
        ("failed", False),
        ("active", True),
        ("activating", True),
        ("deactivating", True),
        ("reloading", True),
        ("", True),
    ],
)
def test_cleanup_stops_the_trial_unit_unless_it_is_inactive_or_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, stops: bool
) -> None:
    log = tmp_path / "calls.log"
    ctl = tmp_path / "systemctl"
    ctl.write_text(
        f'#!/bin/sh\necho "systemctl $*" >> {log}\n[ "$1" = is-active ] && echo "{state}"\nexit 0\n'
    )
    ctl.chmod(0o755)
    pq = tmp_path / "pkexec-queued"
    pq.write_text(f'#!/bin/sh\necho "pkexec-queued $*" >> {log}\n')
    pq.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEMCTL", str(ctl))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED", str(pq))
    seen: list[dict[str, object]] = []
    real_run = subprocess.run

    def spy(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(kwargs)
        return cast("subprocess.CompletedProcess[str]", real_run(*args, **kwargs))

    monkeypatch.setattr(pam_trial.subprocess, "run", spy)
    assert pam_trial.main(["cleanup"]) == 0
    stopped = any(
        line.startswith("pkexec-queued") and " stop " in line
        for line in log.read_text().splitlines()
    )
    assert stopped is stops
    assert seen[0]["timeout"] == 10
    assert seen[0]["stdin"] is subprocess.DEVNULL
