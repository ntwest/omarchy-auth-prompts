"""pam_edit and system_checks: preconditions, insert above pam_u2f, line-only removal, may_hide."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pam_edit
import pam_waiter
import pytest
import system_checks
from conftest import systemctl_stub
from pam_waiter import WAITER_LINE

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
         "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")
# What omarchy-setup-security-fingerprint puts on top (the clamshell gate, then pam_fprintd).
FINGERPRINT = ("auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed\n"
               "auth      sufficient pam_fprintd.so\n" + TOWER)


def test_insert_directly_above_pam_u2f_and_remove_only_our_line() -> None:
    for original in (TOWER, FINGERPRINT):
        assert pam_edit.install_problems(pam_edit.analyse(original)) == []
        new = pam_edit.insert(original)
        assert new.count(WAITER_LINE) == 1
        assert new.index(WAITER_LINE) < new.index("pam_u2f.so")
        assert pam_edit.after_install_problems(new) == []
        assert pam_edit.insert(new) == new                       # already there: unchanged
        assert pam_edit.install_problems(pam_edit.analyse(new)) == []
        assert pam_edit.remove(new) == original
        assert pam_edit.after_remove_problems(original) == []


def test_removal_keeps_later_omarchy_edits() -> None:
    installed = pam_edit.insert(TOWER)
    edited = "auth      sufficient pam_fprintd.so\n" + installed       # omarchy-setup-security-fingerprint
    assert pam_edit.remove(edited) == "auth      sufficient pam_fprintd.so\n" + TOWER


@pytest.mark.parametrize(("text", "problem"), [
    ("auth required pam_unix.so\n", "expected exactly one pam_u2f auth line, found 0"),
    (TOWER.replace("pam_u2f.so cue", "pam_u2f.so"), "the pam_u2f line has no `cue`"),
    ("auth sufficient pam_u2f.so cue\nauth sufficient pam_u2f.so cue\nauth required pam_unix.so\n",
     "expected exactly one pam_u2f auth line, found 2"),
    ("auth sufficient pam_u2f.so cue\n", "no pam_unix auth line"),
    (TOWER.replace("auth      sufficient", f"{WAITER_LINE.replace('quiet_log ', '')}\nauth      sufficient"),
     "a line naming auth-turn-pam that is not exactly ours"),
    (f"{WAITER_LINE}\nauth optional pam_exec.so /x\n{TOWER}", "our line is there but not directly above pam_u2f"),
])
def test_install_preconditions(text: str, problem: str) -> None:
    assert any(p.startswith(problem) for p in pam_edit.install_problems(pam_edit.analyse(text)))


def test_post_conditions() -> None:
    assert pam_edit.after_install_problems("") == ["the file is empty", "pam_unix is missing",
                                                   "our line is not directly above pam_u2f"]
    assert pam_edit.after_remove_problems(pam_edit.insert(TOWER)) == ["a line of ours is still there"]


def pacman(tmp_path: Path, version: str, installed: int = 1_000) -> Path:
    local = tmp_path / "local"
    for d in local.glob("quickshell-*"):
        for f in d.iterdir():
            f.unlink()
        d.rmdir()
    (local / f"quickshell-{version}").mkdir(parents=True)
    (local / f"quickshell-{version}" / "desc").write_text(f"%NAME%\nquickshell\n\n%INSTALLDATE%\n{installed}\n")
    (local / "quickshell-git-r1-1").mkdir(exist_ok=True)       # another package's name
    return local


def agent(fake: FakeSystem, *, started_ticks: int, deleted: bool = False, btime: int = 0) -> int:
    """A running Quickshell in the fake /proc: boot time `btime`, started `started_ticks` after boot."""
    (fake.proc / "stat").write_text(f"cpu  1 2 3\nbtime {btime}\n")
    fake.process(1171075, "quickshell", start_ticks=started_ticks)
    exe = fake.proc / "1171075" / "exe"
    exe.unlink(missing_ok=True)
    exe.symlink_to("/usr/bin/quickshell (deleted)" if deleted else "/usr/bin/quickshell")
    return 1171075


def test_quickshell_version_from_the_pacman_database(tmp_path: Path) -> None:
    assert system_checks.quickshell_version(pacman(tmp_path, "0.3.1-1.1")) == "0.3.1-1.1"
    assert system_checks.quickshell_patched(tmp_path / "local")
    assert system_checks.quickshell_install_time(tmp_path / "local") == 1_000
    assert system_checks.quickshell_version(tmp_path / "nothing") is None


def test_both_patched_builds_pass_and_the_ones_between_do_not(fake: FakeSystem, tmp_path: Path) -> None:
    hz = os.sysconf("SC_CLK_TCK")
    local = pacman(tmp_path, "0.3.1-1.4", installed=1_000)
    pid = agent(fake, started_ticks=1_100 * hz)                  # started after the install
    assert system_checks.quickshell_patched(local)
    assert system_checks.agent_problem(pid, local) == ""
    for version in ("0.3.1-1.2", "0.3.1-1.3"):
        pacman(tmp_path, version, installed=1_000)
        assert not system_checks.quickshell_patched(local)
        assert "not the patched build" in system_checks.agent_problem(pid, local)


def test_quickshell_update_is_not_patched(tmp_path: Path) -> None:
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-1"))


def test_the_running_agent_must_be_the_patched_build(fake: FakeSystem, tmp_path: Path) -> None:
    """Plan review M2/F-14: the package on disk is not the shell that runs."""
    hz = os.sysconf("SC_CLK_TCK")
    local = pacman(tmp_path, "0.3.1-1.1", installed=1_000)
    pid = agent(fake, started_ticks=1_100 * hz)                  # started after the install
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=999 * hz)                    # btime's truncation: within 2 s
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=900 * hz)                    # still the old binary
    assert "started before the patched build" in system_checks.agent_problem(pid, local)
    pid = agent(fake, started_ticks=1_100 * hz, deleted=True)    # replaced on disk since
    assert "replaced" in system_checks.agent_problem(pid, local)
    pacman(tmp_path, "0.3.2-1", installed=2_000)
    assert "not the patched build" in system_checks.agent_problem(pid, local)


def test_may_hide(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    installed = pam_edit.insert(TOWER)
    assert system_checks.may_hide(installed, local, pid) == (True, "")
    assert system_checks.may_hide(TOWER, local, pid) == (False, "the PAM waiter is not installed")
    assert system_checks.may_hide(installed.replace(" cue", ""), local, pid) == (False, "pam_u2f has no cue")
    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT), local, pid)[1].startswith("a module that talks")
    pacman(tmp_path, "0.3.2-1")
    assert system_checks.may_hide(installed, local, pid) == (False, "Quickshell 0.3.2-1 is not the patched build")


def test_may_hide_needs_the_helper_sandbox_the_waiter_relies_on(fake: FakeSystem, tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """Plan review F10/m5: without pam-u2f's drop-in (ProtectHome=yes) the waiter cannot see /run/user."""
    systemctl_stub(tmp_path, monkeypatch, protect_home="yes")
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    hide, why = system_checks.may_hide(pam_edit.insert(TOWER), local, pid)
    assert not hide
    assert why.startswith("polkit helper unit: ProtectHome=yes")
    assert system_checks.helper_sandbox_problems()[0].startswith("polkit helper unit: ProtectHome=yes")


def test_may_hide_reads_the_test_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert system_checks.may_hide()[0] is False                  # test mode: no system file is read
    systemctl_stub(tmp_path, monkeypatch)
    pam = tmp_path / "polkit-1"
    pam.write_text(pam_edit.insert(TOWER))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", str(pacman(tmp_path, "0.3.1-1.1")))
    assert system_checks.may_hide() == (True, "")


def test_talking_modules_before_the_key() -> None:
    assert pam_edit.analyse(pam_edit.insert(FINGERPRINT)).talker_first
    assert not pam_edit.analyse(pam_edit.insert(TOWER)).talker_first
    after = pam_edit.insert(TOWER).replace("auth      required pam_unix.so", "auth sufficient pam_fprintd.so\nauth      required pam_unix.so")
    assert not pam_edit.analyse(after).talker_first             # after the key: it does not matter


def test_helper_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    helper = tmp_path / "polkit-agent-helper-1"
    helper.touch()
    helper.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", str(helper))
    assert system_checks.helper_setuid() is False
    helper.chmod(0o4755)
    assert system_checks.helper_setuid() is True
    assert system_checks.helper_socket_active() is False         # no systemctl stub
    assert system_checks.helper_sandbox_problems() == ["cannot read the polkit helper unit (no systemctl)"]
    systemctl_stub(tmp_path, monkeypatch)
    assert system_checks.helper_socket_active() is True
    assert system_checks.helper_sandbox_problems() == []


@pytest.mark.parametrize("between", ["@include common-auth", "auth include", "@include"])
def test_a_line_pam_cannot_parse_between_ours_and_pam_u2f_breaks_adjacency(between: str) -> None:
    """Carried from the Task 5 review: a bare `@include` is not a PAM rule line but it is not a comment
    either; it must not be skipped as if it were not there."""
    text = TOWER.replace("auth      sufficient", f"{WAITER_LINE}\n{between}\nauth      sufficient")
    state = pam_edit.analyse(text)
    assert not state.adjacent
    assert any(p.startswith("our line is there but not directly above") for p in pam_edit.install_problems(state))
    assert pam_edit.after_install_problems(text) == ["our line is not directly above pam_u2f"]
    # comments and blank lines between them are still fine
    quiet = TOWER.replace("auth      sufficient", f"{WAITER_LINE}\n# note\n\nauth      sufficient")
    assert pam_edit.analyse(quiet).adjacent


SHAPES = [
    TOWER,
    pam_edit.insert(TOWER),
    pam_edit.insert(FINGERPRINT),
    pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "# c\n\nauth      sufficient pam_u2f"),
    pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "@include x\nauth      sufficient pam_u2f"),
    pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "auth include\nauth      sufficient pam_u2f"),
    f"{WAITER_LINE}\n" + pam_edit.insert(TOWER),
    pam_edit.insert(TOWER) + WAITER_LINE + "\n",
    pam_edit.insert(TOWER) + WAITER_LINE.replace("quiet_log ", "") + "\n",
]


@pytest.mark.parametrize("text", SHAPES)
def test_one_adjacency_rule_for_the_installer_and_the_waiter(text: str) -> None:
    """The final review's I2: the root waiter (installed copy) and the installer use one function."""
    assert pam_edit.analyse(text).adjacent is pam_waiter.waiter_before_u2f(text)


def test_two_copies_of_our_line_are_not_adjacent_and_never_hide(fake: FakeSystem, tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    twice = f"{WAITER_LINE}\n" + pam_edit.insert(TOWER)
    assert not pam_edit.analyse(twice).adjacent
    assert system_checks.may_hide(twice, local, pid) == (False, "the PAM waiter is not installed")
    assert pam_edit.after_install_problems(twice) == ["our line is not directly above pam_u2f"]


@pytest.mark.parametrize("above", ["auth      include   system-auth", "auth      substack  system-auth",
                                   "-auth     include   system-auth", "@include common-auth"])
def test_an_include_before_our_line_never_hides(above: str, fake: FakeSystem, tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """The final review's M6: an included stack may run a key user (pam_u2f without cue) before ours."""
    text = pam_edit.insert(f"{above}\n{TOWER}")
    assert pam_edit.analyse(text).talker_first
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    hide, why = system_checks.may_hide(text, local, pid)
    assert not hide
    assert "include" in why


def test_an_include_after_pam_u2f_does_not_matter() -> None:
    assert not pam_edit.analyse(pam_edit.insert(TOWER) + "auth include system-auth\n@include x\n").talker_first
