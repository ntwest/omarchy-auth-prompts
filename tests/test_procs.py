"""procs: read-only /proc views against a fake tree."""

from __future__ import annotations

from typing import TYPE_CHECKING

from authprompts.base import procs

if TYPE_CHECKING:
    from conftest import FakeSystem


def test_stat_parses_a_name_with_spaces_and_parens(fake: FakeSystem) -> None:
    fake.process(10, "a (b) c", start_ticks=250, ppid=3, state="R", tty_nr=-123)
    assert procs.stat(10) == procs.Proc(
        pid=10, ppid=3, state="R", start=250, comm="a (b) c", tty_nr=-123
    )
    assert procs.stat(11) is None


def test_alive_checks_start_and_zombie(fake: FakeSystem) -> None:
    fake.process(20, "ssh", start_ticks=5)
    fake.process(21, "ssh", start_ticks=5, state="Z")
    assert procs.alive(20, 5)
    assert not procs.alive(20, 6)  # pid reused
    assert not procs.alive(21, 5)  # zombie
    assert not procs.alive(22, 5)  # gone


def test_cmdline_uid_cgroup_wchan_environ(fake: FakeSystem) -> None:
    fake.process(
        30,
        "ssh",
        argv=["ssh", "-G", "host"],
        uid=1000,
        cgroup="0::/x/polkit-agent-helper@7-1-2_3-1000.service",
        wchan="poll_schedule_timeout.constprop.0",
        env={"A": "1", "B": "x=y"},
    )
    assert procs.cmdline(30) == ["ssh", "-G", "host"]
    assert procs.uid(30) == 1000
    assert procs.cgroup(30).endswith("-1000.service")
    assert procs.wchan(30) == "poll_schedule_timeout"
    assert procs.environ_value(30, "B") == "x=y"
    assert procs.environ_value(30, "C") is None
    assert procs.cmdline(31) == []
    assert procs.uid(31) is None
    assert procs.environ_value(31, "A") is None


def test_current_environment_value_rejects_pid_reuse(fake: FakeSystem) -> None:
    fake.process(30, "ssh", start_ticks=100, env={"SSH_ASKPASS_REQUIRE": "force"})
    before = procs.stat(30)
    assert before is not None
    assert procs.environ_value_current(before, "SSH_ASKPASS_REQUIRE") == (True, "force")
    fake.process(30, "ssh", start_ticks=101)
    assert procs.environ_value_current(before, "SSH_ASKPASS_REQUIRE") == (False, None)


def test_tree_and_scan(fake: FakeSystem) -> None:
    fake.process(1, "systemd", ppid=0)
    fake.process(40, "kitty", ppid=1)
    fake.process(41, "bash", ppid=40)
    fake.process(42, "ssh", ppid=41)
    fake.process(43, "ssh-sk-helper", ppid=42)
    fake.process(44, "ssh-sk-helper", ppid=42, state="Z")
    assert [p.pid for p in procs.ancestors(42)] == [42, 41, 40, 1]
    assert procs.descendants(41) == {42, 43, 44}
    table = procs.scan()
    assert set(table.procs) == {1, 40, 41, 42, 43, 44}
    assert table.descendants(42) == {43, 44}
    assert table.live(43) is not None
    assert table.live(44) is None
    assert {p.pid for p in procs.processes()} == {1, 40, 41, 42, 43, 44}
