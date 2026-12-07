"""tools/key_survey.py: the pure parts, against the fake /proc and /dev tree (no key involved)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import key_survey as ks

if TYPE_CHECKING:
    import pytest
    from conftest import FakeSystem

FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])


def test_look_sees_locks_openers_and_helpers(fake: FakeSystem) -> None:
    node = fake.hidraw("hidraw2", FIDO)
    (fake.proc / "locks").write_text(
        f"1: FLOCK ADVISORY WRITE 70 {fake.lock_key(node)} 0 EOF\n"
    )
    fake.process(70, "ssh-sk-helper", fds={"5": node})
    fake.process(71, "brave", fds={"40": node})
    fake.process(
        72,
        "polkit-agent-helper-1",
        start_ticks=500,
        cgroup="0::/system.slice/x/polkit-agent-helper@41-81921-1139633_1113947-1000.service",
    )
    seen = ks.look()
    assert seen.nodes == (str(node),)
    assert seen.locks == ((70, "ssh-sk-helper", str(node), False),)
    assert (71, "brave", str(node), False) in seen.openers
    assert (70, "ssh-sk-helper", str(node), True) in seen.openers
    assert seen.helpers == (
        (72, 500, "polkit-agent-helper@41-81921-1139633_1113947-1000.service"),
    )


def test_tally_counts_sightings_and_the_longest_stretch(fake: FakeSystem) -> None:
    node = fake.hidraw("hidraw2", FIDO)
    fake.process(71, "brave", fds={"40": node})
    tally = ks.Tally()
    tally.update(ks.look(), 0.0)
    tally.update(ks.look(), 4.0)
    (fake.proc / "71" / "fd" / "40").unlink()
    tally.update(ks.look(), 5.0)
    assert tally.summary(6.0) == {"brave": {"seen": 1.0, "longest_s": 5.0}}


def test_the_companion_probe_times_a_test_mode_start(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert ks.probe_companion(1) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["companion_runs"] == 1
    assert 0 < out["min_ms"] < 30_000
