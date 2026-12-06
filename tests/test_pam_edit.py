"""pam_edit and system_checks: preconditions, insert above a known shape, line-only removal, may_hide."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pam_edit
import pam_waiter
import pytest
from conftest import (
    ASUS_POLKIT,
    ASUS_SYSTEM_AUTH,
    FIDO2_AFTER_FINGERPRINT,
    FIDO2_ONLY,
    FINGERPRINT_AND_FIDO2,
    FINGERPRINT_BEFORE_GATE,
    FINGERPRINT_ONLY,
    OMARCHY_FPRINTD,
    OMARCHY_GATE,
    OMARCHY_REST,
    OMARCHY_U2F,
    U2F_WITH_OPTIONS,
    omarchy_setup_fido2,
    omarchy_setup_fingerprint,
    pam_lands_on,
    systemctl_stub,
)
from pam_waiter import WAITER_LINE, waiter_line

from authprompts.polkit import system_checks

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

TOWER = FIDO2_ONLY  # this machine's file
FINGERPRINT = FINGERPRINT_AND_FIDO2
OMARCHY = [
    ("fido2", FIDO2_ONLY, 1, "pam_u2f.so"),
    ("fingerprint", FINGERPRINT_ONLY, 2, "pam_exec.so"),
    ("fingerprint+fido2", FINGERPRINT_AND_FIDO2, 3, "pam_exec.so"),
    ("fido2+fingerprint", FIDO2_AFTER_FINGERPRINT, 3, "pam_u2f.so"),
]


def test_asus_checked_system_auth_fallback_installs_and_removes_without_bypassing_it() -> (
    None
):
    """The waiter skips only pam_u2f, then PAM enters the checked system-auth fallback."""
    state = pam_edit.analyse(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
    assert (state.planned, state.shape, pam_edit.install_problems(state)) == (
        "fido2+system-auth",
        None,
        [],
    )
    installed = pam_edit.insert(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
    assert installed.count(waiter_line(1)) == 1
    assert installed.index(waiter_line(1)) < installed.index("pam_u2f.so")
    assert pam_waiter.waiter_shape(installed, ASUS_SYSTEM_AUTH) == "fido2+system-auth"
    assert pam_lands_on(installed, waiter_line(1), 0) == "system-auth"
    assert pam_edit.after_install_problems(installed, ASUS_SYSTEM_AUTH) == []
    assert pam_edit.remove(installed) == ASUS_POLKIT
    assert pam_edit.after_remove_problems(ASUS_POLKIT) == []


@pytest.mark.parametrize(
    "system_auth",
    [
        None,
        ASUS_SYSTEM_AUTH.replace("pam_systemd_home.so", "pam_deny.so", 1),
        ASUS_SYSTEM_AUTH.replace(
            "auth       optional                    pam_permit.so\n", "", 1
        ),
        ASUS_SYSTEM_AUTH + "@include common-auth\n",
    ],
)
def test_asus_system_auth_include_fails_closed_when_its_content_changes(
    system_auth: str | None,
) -> None:
    state = pam_edit.analyse(ASUS_POLKIT, system_auth)
    assert state.planned is None
    assert pam_edit.insert(ASUS_POLKIT, system_auth) == ASUS_POLKIT
    installed = f"{waiter_line(1)}\n{ASUS_POLKIT}"
    assert pam_waiter.waiter_shape(installed, system_auth) is None


@pytest.mark.parametrize(
    "include",
    [
        "auth include common-auth",
        "auth substack system-auth",
        "auth include system-auth extra",
    ],
)
def test_asus_unknown_auth_includes_are_not_fallbacks(include: str) -> None:
    polkit = ASUS_POLKIT.replace("auth       include      system-auth", include)
    assert pam_edit.analyse(polkit, ASUS_SYSTEM_AUTH).planned is None
    assert pam_edit.insert(polkit, ASUS_SYSTEM_AUTH) == polkit


def test_may_hide_accepts_asus_only_with_the_checked_system_auth(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    installed = pam_edit.insert(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
    assert system_checks.may_hide(
        installed, pacman(tmp_path, "0.3.1-1.1"), pid, ASUS_SYSTEM_AUTH
    ) == (True, "")
    hide, why = system_checks.may_hide(installed, pacman(tmp_path, "0.3.1-1.1"), pid)
    assert not hide
    assert why == "the PAM waiter is not installed"


@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
def test_insert_above_each_known_shape_and_remove_only_our_line(
    shape: str, original: str, n: int
) -> None:
    state = pam_edit.analyse(original)
    assert (state.planned, state.shape, pam_edit.install_problems(state)) == (
        shape,
        None,
        [],
    )
    new = pam_edit.insert(original)
    assert (
        new == f"{waiter_line(n)}\n{original}"
    )  # first: above the gate when there is one
    assert pam_edit.analyse(new).shape == shape
    assert pam_edit.after_install_problems(new) == []
    assert pam_edit.insert(new) == new  # already there: unchanged
    assert pam_edit.install_problems(pam_edit.analyse(new)) == []
    assert pam_edit.remove(new) == original
    assert pam_edit.after_remove_problems(original) == []


@pytest.mark.parametrize("u2f", U2F_WITH_OPTIONS)
@pytest.mark.parametrize(
    ("shape", "original", "n"), [o[:3] for o in OMARCHY if o[0] != "fingerprint"]
)
def test_pam_u2f_with_more_options_in_any_order_is_the_same_shape(
    shape: str,
    original: str,
    n: int,
    u2f: str,
    fake: FakeSystem,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C3's `pinverification=1` (and any other option, in any order): only `cue` is required."""
    text = original.replace(OMARCHY_U2F, u2f)
    state = pam_edit.analyse(text)
    assert (state.planned, state.cue, pam_edit.install_problems(state)) == (
        shape,
        True,
        [],
    )
    new = pam_edit.insert(text)
    assert new == f"{waiter_line(n)}\n{text}"
    assert pam_waiter.waiter_shape(new) == shape
    assert pam_edit.after_install_problems(new) == []
    assert pam_lands_on(new, waiter_line(n), 0) == "pam_unix.so"
    assert pam_edit.remove(new) == text
    systemctl_stub(tmp_path, monkeypatch)
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    assert system_checks.may_hide(new, pacman(tmp_path, "0.3.1-1.1"), pid) == (True, "")
    no_cue = text.replace(" cue", "")
    assert any(
        p.startswith("the pam_u2f line has no `cue`")
        for p in pam_edit.install_problems(pam_edit.analyse(no_cue))
    )


@pytest.mark.parametrize(("shape", "original", "n", "first"), OMARCHY)
def test_a_cancelled_request_lands_on_pam_unix_and_a_turn_runs_the_shape(
    shape: str, original: str, n: int, first: str
) -> None:
    """Spec v2.2: our exit 0 skips every module that asks the user, exactly; exit 1 goes on to them."""
    new = pam_edit.insert(original)
    ours = waiter_line(n)
    assert pam_lands_on(new, ours, 0) == "pam_unix.so"
    assert pam_lands_on(new, ours, 1) == first
    if shape != "fido2":  # the gate's own jump (lid shut) still
        after_reader = (
            "pam_u2f.so" if shape == "fingerprint+fido2" else "pam_unix.so"
        )  # skips only the reader
        assert pam_lands_on(new, OMARCHY_GATE, 0) == after_reader
        assert pam_lands_on(new, OMARCHY_GATE, 1) == "pam_fprintd.so"


UNKNOWN = {
    "pam_u2f above pam_fprintd without its gate": f"{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
    "the gate and pam_fprintd split by pam_u2f": f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
    "pam_u2f above the gate, nothing after the gate": f"{OMARCHY_U2F}\n{OMARCHY_GATE}\n{OMARCHY_REST}",
    "pam_fprintd without its gate (before the migration)": FINGERPRINT_BEFORE_GATE,
    "the gate without pam_fprintd": f"{OMARCHY_GATE}\n{OMARCHY_REST}",
    "a module between pam_fprintd and pam_u2f": FINGERPRINT_AND_FIDO2.replace(
        "auth      sufficient pam_u2f",
        "auth      optional pam_env.so\nauth      sufficient pam_u2f",
    ),
    "a module between the gate and pam_fprintd": FINGERPRINT_ONLY.replace(
        "auth      sufficient pam_fprintd",
        "auth      optional pam_env.so\nauth      sufficient pam_fprintd",
    ),
    "an include between the shape and pam_unix": FIDO2_ONLY.replace(
        "auth      required pam_unix",
        "@include common-auth\nauth      required pam_unix",
    ),
    "a module between the shape and pam_unix": FINGERPRINT_ONLY.replace(
        "auth      required pam_unix",
        "auth      optional pam_faildelay.so\nauth      required pam_unix",
    ),
    "pam_fprintd required, not sufficient": FINGERPRINT_ONLY.replace(
        "sufficient pam_fprintd", "required pam_fprintd"
    ),
    "an edited gate": FINGERPRINT_ONLY.replace(
        "quiet /usr/bin/omarchy", "/usr/bin/omarchy"
    ),
    "no pam_unix after pam_u2f": "auth      sufficient pam_u2f.so cue\nauth      required pam_deny.so\n",
    "pam_u2f required (a factor the skip must not jump)": FIDO2_ONLY.replace(
        "sufficient pam_u2f", "required pam_u2f"
    ),
    "pam_u2f requisite, with the reader": FINGERPRINT_AND_FIDO2.replace(
        "sufficient pam_u2f", "requisite pam_u2f"
    ),
    "pam_u2f [success=done default=die]": FIDO2_AFTER_FINGERPRINT.replace(
        "sufficient pam_u2f", "[success=done default=die] pam_u2f"
    ),
    "two pam_u2f lines in a row": f"auth      sufficient pam_u2f.so cue\n{FIDO2_ONLY}",
}


@pytest.mark.parametrize("text", UNKNOWN.values(), ids=UNKNOWN.keys())
def test_every_unknown_shape_is_refused_and_never_matches_the_waiter(text: str) -> None:
    state = pam_edit.analyse(text)
    assert state.planned is None
    assert any(
        p.startswith("the lines that ask the user are not a known shape")
        for p in pam_edit.install_problems(state)
    )
    assert pam_edit.insert(text) == text
    for n in (1, 2, 3, 4):  # our line on top, whatever its N
        on_top = f"{waiter_line(n)}\n{text}"
        assert pam_waiter.waiter_shape(on_top) is None
        assert (
            "our line is not directly above a known shape"
            in pam_edit.after_install_problems(on_top)
        )


@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
def test_a_different_n_is_not_our_shape(shape: str, original: str, n: int) -> None:
    for wrong in {1, 2, 3, 9} - {n}:
        text = f"{waiter_line(wrong)}\n{original}"
        state = pam_edit.analyse(text)
        assert (state.shape, state.planned, state.ours) == (None, shape, 1)
        assert any(
            p.startswith("our line is there but not directly above")
            for p in pam_edit.install_problems(state)
        )
        assert pam_edit.remove(text) == original  # uninstall takes out any N of ours


@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
def test_one_skip_too_many_does_not_land_on_auth_pam_unix(
    shape: str, original: str, n: int
) -> None:
    """Review I1: the simulated jump counts auth entries only; N+1 runs past pam_unix (and never
    "lands" on the account line below it)."""
    assert (
        pam_lands_on(f"{waiter_line(n + 1)}\n{original}", waiter_line(n + 1), 0)
        != "pam_unix.so"
    )
    assert (
        pam_lands_on(f"{waiter_line(n + 1)}\n{original}", waiter_line(n + 1), 0)
        == "bad jump"
    )
    assert (
        pam_lands_on(f"{waiter_line(n)}\n{original}", waiter_line(n), 0)
        == "pam_unix.so"
    )


@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
def test_a_backslash_continuation_is_refused(shape: str, original: str, n: int) -> None:
    """Review m3: Linux-PAM joins a line ending in a backslash with the next; no shape rule survives that."""
    glued = original.replace(
        "account   required pam_unix.so", "account   required pam_unix.so \\\n", 1
    )
    assert glued != original
    assert pam_edit.install_problems(pam_edit.analyse(glued))
    assert pam_edit.insert(glued) == glued
    assert pam_waiter.waiter_shape(f"{waiter_line(n)}\n{glued}") is None
    assert pam_waiter.waiter_shape(f"{waiter_line(n)}\n{original}") == shape


def test_a_gate_reader_or_u2f_line_outside_the_matched_shape_is_refused() -> None:
    """Review m4: [ours N=2][gate][fprintd][unix] ... [u2f] asks the user again after the shape."""
    text = f"{waiter_line(2)}\n{FINGERPRINT_ONLY}auth      sufficient pam_u2f.so cue\n"
    assert (
        pam_waiter.waiter_shape(f"{waiter_line(2)}\n{FINGERPRINT_ONLY}")
        == "fingerprint"
    )
    assert pam_waiter.waiter_shape(text) is None
    assert (
        "our line is not directly above a known shape"
        in pam_edit.after_install_problems(text)
    )
    gate_again = f"{waiter_line(1)}\n{FIDO2_ONLY}{OMARCHY_GATE}\n"
    assert pam_waiter.waiter_shape(gate_again) is None


@pytest.mark.parametrize(
    "jump",
    [
        "[success=1 default=ignore]",
        "[success=done default=die]",
        "[default=2 ok=1]",
        "[ok=done]",
    ],
)
@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
def test_a_jump_control_above_our_line_counts_as_running_first(
    shape: str, original: str, n: int, jump: str
) -> None:
    """Review m5: a jump above may skip our line (or the shape): the card must not hide."""
    text = f"auth      {jump} pam_succeed_if.so uid = 0\n{original}"
    assert pam_edit.analyse(text).talker_first
    assert pam_edit.analyse(pam_edit.insert(text)).talker_first
    assert not pam_edit.analyse(original).talker_first
    assert not pam_edit.analyse(
        f"auth      requisite pam_succeed_if.so uid = 0\n{original}"
    ).talker_first


def test_removal_keeps_later_omarchy_edits() -> None:
    installed = pam_edit.insert(TOWER)
    edited = (
        "auth      sufficient pam_fprintd.so\n" + installed
    )  # omarchy-setup-security-fingerprint
    assert pam_edit.remove(edited) == "auth      sufficient pam_fprintd.so\n" + TOWER


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (
            "auth required pam_unix.so\n",
            "the lines that ask the user are not a known shape (found 0 pam_u2f, 0 pam_fprintd",
        ),
        (
            TOWER.replace("pam_u2f.so cue", "pam_u2f.so"),
            "the pam_u2f line has no `cue`",
        ),
        (
            "auth sufficient pam_u2f.so cue\nauth sufficient pam_u2f.so cue\nauth required pam_unix.so\n",
            "the lines that ask the user are not a known shape (found 2 pam_u2f",
        ),
        (
            TOWER + "auth sufficient pam_u2f.so cue\n",
            "expected exactly one pam_u2f auth line, found 2",
        ),
        (
            FINGERPRINT_ONLY + "auth sufficient pam_u2f.so cue\n",
            "expected no pam_u2f auth line, found 1",
        ),
        (
            FINGERPRINT_ONLY + "auth sufficient pam_fprintd.so\n",
            "expected exactly one pam_fprintd auth line, found 2",
        ),
        (TOWER + OMARCHY_GATE + "\n", "expected no clamshell gate auth line, found 1"),
        (
            "auth sufficient pam_u2f.so cue\n",
            "the lines that ask the user are not a known shape",
        ),
        ("auth sufficient pam_u2f.so cue\n", "no pam_unix auth line"),
        (
            TOWER.replace(
                "auth      sufficient",
                f"{WAITER_LINE.replace('quiet_log ', '')}\nauth      sufficient",
            ),
            "a line naming auth-turn-pam that is not exactly ours",
        ),
        (
            f"{WAITER_LINE}\nauth optional pam_exec.so /x\n{TOWER}",
            "our line is there but not directly above pam_u2f",
        ),
    ],
)
def test_install_preconditions(text: str, problem: str) -> None:
    assert any(
        p.startswith(problem) for p in pam_edit.install_problems(pam_edit.analyse(text))
    )


def test_post_conditions() -> None:
    assert pam_edit.after_install_problems("") == [
        "the file is empty",
        "pam_unix is missing",
        "our line is not directly above a known shape",
    ]
    assert pam_edit.after_remove_problems(pam_edit.insert(TOWER)) == [
        "a line of ours is still there"
    ]


def pacman(tmp_path: Path, version: str, installed: int = 1_000) -> Path:
    local = tmp_path / "local"
    for d in local.glob("quickshell-*"):
        for f in d.iterdir():
            f.unlink()
        d.rmdir()
    (local / f"quickshell-{version}").mkdir(parents=True)
    (local / f"quickshell-{version}" / "desc").write_text(
        f"%NAME%\nquickshell\n\n%INSTALLDATE%\n{installed}\n"
    )
    (local / "quickshell-git-r1-1").mkdir(exist_ok=True)  # another package's name
    return local


def agent(
    fake: FakeSystem, *, started_ticks: int, deleted: bool = False, btime: int = 0
) -> int:
    """A running Quickshell in the fake /proc: boot time `btime`, started `started_ticks` after boot."""
    (fake.proc / "stat").write_text(f"cpu  1 2 3\nbtime {btime}\n")
    fake.process(1171075, "quickshell", start_ticks=started_ticks)
    exe = fake.proc / "1171075" / "exe"
    exe.unlink(missing_ok=True)
    exe.symlink_to(
        "/usr/bin/quickshell (deleted)" if deleted else "/usr/bin/quickshell"
    )
    return 1171075


def test_quickshell_version_from_the_pacman_database(tmp_path: Path) -> None:
    assert (
        system_checks.quickshell_version(pacman(tmp_path, "0.3.1-1.1")) == "0.3.1-1.1"
    )
    assert system_checks.quickshell_patched(tmp_path / "local")
    assert system_checks.quickshell_install_time(tmp_path / "local") == 1_000
    assert system_checks.quickshell_version(tmp_path / "nothing") is None


def test_both_patched_builds_pass_and_the_ones_between_do_not(
    fake: FakeSystem, tmp_path: Path
) -> None:
    hz = os.sysconf("SC_CLK_TCK")
    local = pacman(tmp_path, "0.3.1-1.4", installed=1_000)
    pid = agent(fake, started_ticks=1_100 * hz)  # started after the install
    assert system_checks.quickshell_patched(local)
    assert system_checks.agent_problem(pid, local) == ""
    for version in ("0.3.1-1.2", "0.3.1-1.3"):
        pacman(tmp_path, version, installed=1_000)
        assert not system_checks.quickshell_patched(local)
        assert "not the patched build" in system_checks.agent_problem(pid, local)


def test_quickshell_update_is_not_patched(tmp_path: Path) -> None:
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-1"))
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-2"))


def test_the_local_0_3_2_build_is_patched(tmp_path: Path) -> None:
    """quickshell-arch a712a1d: v0.3.2 with 0001 and 0002 rebased, plus the lock patch 0003."""
    assert system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-1.1"))
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.1-1.5"))


def test_the_running_agent_must_be_the_patched_build(
    fake: FakeSystem, tmp_path: Path
) -> None:
    """Plan review M2/F-14: the package on disk is not the shell that runs."""
    hz = os.sysconf("SC_CLK_TCK")
    local = pacman(tmp_path, "0.3.1-1.1", installed=1_000)
    pid = agent(fake, started_ticks=1_100 * hz)  # started after the install
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=999 * hz)  # btime's truncation: within 2 s
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=900 * hz)  # still the old binary
    assert "started before the patched build" in system_checks.agent_problem(pid, local)
    pid = agent(fake, started_ticks=1_100 * hz, deleted=True)  # replaced on disk since
    assert "replaced" in system_checks.agent_problem(pid, local)
    pacman(tmp_path, "0.3.2-1", installed=2_000)
    assert "not the patched build" in system_checks.agent_problem(pid, local)


def test_may_hide(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    installed = pam_edit.insert(TOWER)
    assert system_checks.may_hide(installed, local, pid) == (True, "")
    assert system_checks.may_hide(TOWER, local, pid) == (
        False,
        "the PAM waiter is not installed",
    )
    hide, why = system_checks.may_hide(installed.replace(" cue", ""), local, pid)
    assert (hide, why.startswith("the pam_u2f line has no `cue`")) == (False, True)
    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT_ONLY), local, pid) == (
        True,
        "",
    )  # no key: no cue
    assert system_checks.may_hide(
        pam_edit.insert(FINGERPRINT_AND_FIDO2), local, pid
    ) == (True, "")
    assert system_checks.may_hide(
        pam_edit.insert(FIDO2_AFTER_FINGERPRINT), local, pid
    ) == (True, "")
    extra = (
        pam_edit.insert(FINGERPRINT_ONLY) + "auth sufficient pam_u2f.so cue\n"
    )  # asks outside our skip
    assert system_checks.may_hide(extra, local, pid) == (
        False,
        "the PAM waiter is not installed",
    )
    pacman(tmp_path, "0.3.2-1")
    assert system_checks.may_hide(installed, local, pid) == (
        False,
        "Quickshell 0.3.2-1 is not the patched build",
    )


def test_may_hide_needs_the_helper_sandbox_the_waiter_relies_on(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan review F10/m5: without pam-u2f's drop-in (ProtectHome=yes) the waiter cannot see /run/user."""
    systemctl_stub(tmp_path, monkeypatch, protect_home="yes")
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    hide, why = system_checks.may_hide(pam_edit.insert(TOWER), local, pid)
    assert not hide
    assert why.startswith("polkit helper unit: ProtectHome=yes")
    assert system_checks.helper_sandbox_problems()[0].startswith(
        "polkit helper unit: ProtectHome=yes"
    )


def test_may_hide_reads_the_test_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert system_checks.may_hide()[0] is False  # test mode: no system file is read
    systemctl_stub(tmp_path, monkeypatch)
    pam = tmp_path / "polkit-1"
    pam.write_text(pam_edit.insert(TOWER))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
    monkeypatch.setenv(
        "OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", str(pacman(tmp_path, "0.3.1-1.1"))
    )
    assert system_checks.may_hide() == (True, "")


def test_talking_modules_before_our_line() -> None:
    for _, original, _, _ in OMARCHY:
        assert not pam_edit.analyse(
            pam_edit.insert(original)
        ).talker_first  # below our line: part of the shape
    after = pam_edit.insert(TOWER).replace(
        "auth      required pam_unix.so",
        "auth sufficient pam_fprintd.so\nauth      required pam_unix.so",
    )
    assert not pam_edit.analyse(after).talker_first  # after the key: it does not matter
    above = "auth      sufficient pam_u2f.so cue\n" + pam_edit.insert(FINGERPRINT_ONLY)
    assert pam_edit.analyse(above).talker_first  # a key prompt above our line


def test_fido2_set_up_after_install_system_on_the_reader() -> None:
    """omarchy-setup-security-fido2 after our install on a fingerprint file: pam_u2f lands above our
    N=2 line. Refused until uninstall + install puts N=3 above pam_u2f."""
    later = omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY))
    state = pam_edit.analyse(later)
    assert (state.shape, state.planned, state.talker_first) == (
        None,
        "fido2+fingerprint",
        True,
    )
    assert any(
        p.startswith(
            "our line is there but not directly above pam_u2f, the clamshell gate and pam_fprintd"
        )
        for p in pam_edit.install_problems(state)
    )
    assert (
        pam_edit.insert(pam_edit.remove(later))
        == f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}"
    )


def test_the_reader_set_up_after_install_system(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """omarchy-setup-security-fingerprint after our install: the gate and pam_fprintd land above our
    line. The reader is outside the shape under our line, so the waiter's rule says no (it falls back):
    the card never hides, the installer and --check say to install again, and uninstall + install puts ours on top."""
    later = omarchy_setup_fingerprint(pam_edit.insert(FIDO2_ONLY))
    state = pam_edit.analyse(later)
    assert (state.shape, state.planned, state.talker_first) == (
        None,
        "fingerprint+fido2",
        True,
    )
    assert any(
        p.startswith(
            "our line is there but not directly above the clamshell gate, pam_fprintd and pam_u2f"
        )
        for p in pam_edit.install_problems(state)
    )
    assert pam_edit.after_install_problems(later) == [
        "our line is not directly above a known shape"
    ]
    systemctl_stub(tmp_path, monkeypatch)
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    assert system_checks.may_hide(later, pacman(tmp_path, "0.3.1-1.1"), pid)[0] is False
    again = pam_edit.insert(pam_edit.remove(later))
    assert again == f"{waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}"


def test_helper_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    helper = tmp_path / "polkit-agent-helper-1"
    helper.touch()
    helper.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", str(helper))
    assert system_checks.helper_setuid() is False
    helper.chmod(0o4755)
    assert system_checks.helper_setuid() is True
    assert system_checks.helper_socket_active() is False  # no systemctl stub
    assert system_checks.helper_sandbox_problems() == [
        "cannot read the polkit helper unit (no systemctl)"
    ]
    systemctl_stub(tmp_path, monkeypatch)
    assert system_checks.helper_socket_active() is True
    assert system_checks.helper_sandbox_problems() == []


@pytest.mark.parametrize(
    "between", ["@include common-auth", "auth include", "@include"]
)
def test_a_line_pam_cannot_parse_between_ours_and_pam_u2f_breaks_adjacency(
    between: str,
) -> None:
    """Carried from the Task 5 review: a bare `@include` is not a PAM rule line but it is not a comment
    either; it must not be skipped as if it were not there."""
    text = TOWER.replace(
        "auth      sufficient", f"{WAITER_LINE}\n{between}\nauth      sufficient"
    )
    state = pam_edit.analyse(text)
    assert state.shape is None
    assert any(
        p.startswith("our line is there but not directly above")
        for p in pam_edit.install_problems(state)
    )
    assert pam_edit.after_install_problems(text) == [
        "our line is not directly above a known shape"
    ]
    # comments and blank lines between them are still fine
    quiet = TOWER.replace(
        "auth      sufficient", f"{WAITER_LINE}\n# note\n\nauth      sufficient"
    )
    assert pam_edit.analyse(quiet).shape == "fido2"


SAMPLES = [
    TOWER,
    pam_edit.insert(TOWER),
    pam_edit.insert(FINGERPRINT),
    pam_edit.insert(FINGERPRINT_ONLY),
    pam_edit.insert(FINGERPRINT_ONLY).replace(
        "auth      sufficient pam_fprintd", "# c\n\nauth      sufficient pam_fprintd"
    ),
    f"{waiter_line(3)}\n{FINGERPRINT_ONLY}",
    f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}",
    omarchy_setup_fingerprint(pam_edit.insert(FIDO2_ONLY)),
    pam_edit.insert(TOWER).replace(
        "auth      sufficient pam_u2f", "# c\n\nauth      sufficient pam_u2f"
    ),
    pam_edit.insert(TOWER).replace(
        "auth      sufficient pam_u2f", "@include x\nauth      sufficient pam_u2f"
    ),
    pam_edit.insert(TOWER).replace(
        "auth      sufficient pam_u2f", "auth include\nauth      sufficient pam_u2f"
    ),
    f"{WAITER_LINE}\n" + pam_edit.insert(TOWER),
    pam_edit.insert(TOWER) + WAITER_LINE + "\n",
    pam_edit.insert(TOWER) + WAITER_LINE.replace("quiet_log ", "") + "\n",
]


@pytest.mark.parametrize("text", SAMPLES)
def test_one_shape_rule_for_the_installer_and_the_waiter(text: str) -> None:
    """The final review's I2: the root waiter (installed copy) and the installer use one function."""
    assert pam_edit.analyse(text).shape == pam_waiter.waiter_shape(text)


def test_two_copies_of_our_line_are_not_adjacent_and_never_hide(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    twice = f"{WAITER_LINE}\n" + pam_edit.insert(TOWER)
    assert pam_edit.analyse(twice).shape is None
    assert system_checks.may_hide(twice, local, pid) == (
        False,
        "the PAM waiter is not installed",
    )
    assert pam_edit.after_install_problems(twice) == [
        "our line is not directly above a known shape"
    ]


@pytest.mark.parametrize(
    "above",
    [
        "auth      include   system-auth",
        "auth      substack  system-auth",
        "-auth     include   system-auth",
        "@include common-auth",
    ],
)
def test_an_include_before_our_line_never_hides(
    above: str, fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    assert not pam_edit.analyse(
        pam_edit.insert(TOWER) + "auth include system-auth\n@include x\n"
    ).talker_first


def test_a_bracketed_pam_u2f_argument_refuses_the_pin() -> None:
    """The PIN edit only understands plain options: a `[` among the arguments is left alone."""
    text = FIDO2_ONLY.replace("cue", "cue [foo=bar]")
    assert pam_edit.pin_of(text) is None
    assert pam_edit.pin_problems(text)
    assert pam_edit.set_pin(text, "required") == text


@pytest.mark.parametrize(
    ("text", "continued"),
    [
        (
            "auth      sufficient pam_u2f.so cue # note \\\n",
            False,
        ),  # the backslash is in the comment
        ("auth      sufficient pam_u2f.so cue \\\n", True),
        (
            "auth      sufficient pam_u2f.so cue \\  # note\n",
            True,
        ),  # Linux-PAM strips the comment first
        ("auth      sufficient pam_u2f.so cue\\\t\n", True),
        ("# a comment \\\n", False),
        ("auth      sufficient pam_u2f.so cue\n", False),
    ],
)
def test_a_continuation_is_judged_after_the_comment_is_stripped(
    text: str, continued: bool
) -> None:
    """Final review 2 M-4: Linux-PAM (_pam_line_assemble) cuts the line at `#`, then looks for a
    trailing backslash."""
    assert pam_waiter.has_continuation(text) is continued


APPROVE_DONE = "auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam"
APPROVE_DIE = (
    "auth [success=die default=ignore] pam_exec.so quiet quiet_log "
    "/usr/local/lib/remote-approval/approve-pam --was-refused"
)
# Main's first line today has no `quiet`: pam_exec then sends a pam_error on every non-zero exit.
APPROVE_DONE_LIVE = APPROVE_DONE.replace(" quiet", "")
# /etc/pam.d/polkit-1 on omarchy-main, read on 2 December 2026 (Legion and Asus carry the same head).
MAIN_LIVE = f"""{APPROVE_DONE_LIVE}
{APPROVE_DIE}
auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam
auth      sufficient pam_u2f.so debug cue authfile=/etc/fido2/fido2
auth      required pam_unix.so

account   required pam_unix.so
password  required pam_unix.so
session   required pam_unix.so
"""


@pytest.mark.parametrize(
    "line",
    [
        APPROVE_DONE,
        APPROVE_DIE,
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so quiet"),
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so quiet_log quiet"),
        APPROVE_DONE + "   # remote approval",
    ],
)
def test_the_two_approve_pam_lines_are_not_talkers(line: str) -> None:
    assert pam_edit.is_approve_pam_line(line)
    assert not pam_edit.analyse(f"{line}\n{TOWER}").talker_first


@pytest.mark.parametrize(
    "line",
    [
        APPROVE_DONE.replace("/usr/local/lib", "/tmp"),  # wrong path
        APPROVE_DONE.replace("approve-pam", "approve-pam2"),
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so stdout"),  # may talk
        APPROVE_DIE.replace("quiet_log", "stdout"),
        APPROVE_DONE.replace(
            "pam_exec.so", "pam_exec.so expose_authtok"
        ),  # reads the password
        APPROVE_DONE_LIVE,  # no quiet: pam_error on exit != 0
        APPROVE_DIE.replace("quiet quiet_log", "quiet_log"),
        APPROVE_DONE.replace("quiet", "quiet_log"),
        APPROVE_DONE.replace(
            "pam_exec.so quiet", "pam_exec.so quiet seteuid"
        ),  # any other option
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so log=/tmp/x"),
        APPROVE_DONE.replace("success=done", "success=1"),  # jumps into the stack
        APPROVE_DONE.replace("success=done", "success=2"),
        APPROVE_DONE.replace("default=ignore", "default=done"),
        APPROVE_DONE.replace(
            "[success=done default=ignore]", "[default=ignore success=done]"
        ),
        APPROVE_DONE.replace("[success=done default=ignore]", "sufficient"),
        APPROVE_DONE.replace("[success=done default=ignore]", "[success=done]"),
        APPROVE_DONE + " --was-refused",  # done takes no argument
        APPROVE_DIE.replace(" --was-refused", ""),  # die needs it
        APPROVE_DIE + " extra",
        APPROVE_DIE.replace("--was-refused", "--other"),
        APPROVE_DONE.replace(
            "pam_exec.so", "pam_exec.so /bin/true"
        ),  # another program first
        APPROVE_DONE.replace("pam_exec.so", "pam_u2f.so"),
        APPROVE_DONE.replace("pam_exec.so", "/lib/security/pam_exec.so"),
        APPROVE_DONE.replace("auth ", "-auth "),
        APPROVE_DONE.replace("auth ", "account "),
        "auth substack /usr/local/lib/remote-approval/approve-pam",  # a substack line
        "auth include remote-approval",
        "# " + APPROVE_DONE,  # a comment
        "",
    ],
)
def test_anything_else_near_approve_pam_is_not_the_exempt_shape(line: str) -> None:
    assert not pam_edit.is_approve_pam_line(line)


@pytest.mark.parametrize(
    "line",
    [
        APPROVE_DONE_LIVE,
        APPROVE_DONE.replace("success=done", "success=1"),
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so stdout"),
        APPROVE_DONE.replace("pam_exec.so", "pam_exec.so expose_authtok"),
        APPROVE_DONE + " --was-refused",
        "auth substack /usr/local/lib/remote-approval/approve-pam",
    ],
)
def test_a_near_miss_above_our_line_still_makes_a_talker_first(line: str) -> None:
    text = f"{line}\n{APPROVE_DIE}\n{pam_edit.insert(TOWER)}"
    assert pam_edit.analyse(text).talker_first


MAIN_LIVE_QUIET = MAIN_LIVE.replace(
    APPROVE_DONE_LIVE, APPROVE_DONE
)  # remote-approval adds `quiet`


def test_approve_pam_lines_with_quiet_above_the_waiter_do_not_set_talker_first() -> (
    None
):
    assert not pam_edit.analyse(MAIN_LIVE_QUIET).talker_first
    assert pam_edit.analyse(MAIN_LIVE_QUIET).shape == "fido2"
    bare = f"{APPROVE_DONE}\n{APPROVE_DIE}\n{TOWER}"
    state = pam_edit.analyse(bare)
    assert (state.planned, state.talker_first, pam_edit.install_problems(state)) == (
        "fido2",
        False,
        [],
    )
    assert pam_edit.remove(pam_edit.insert(bare)) == bare
    # Another jump next to them still counts.
    assert pam_edit.analyse(
        f"{APPROVE_DONE}\nauth [success=1 default=ignore] pam_succeed_if.so uid = 0\n{TOWER}"
    ).talker_first


def test_main_live_file_today_still_has_a_talker_first_until_quiet_is_written() -> None:
    state = pam_edit.analyse(MAIN_LIVE)
    assert state.talker_first
    assert state.shape == "fido2"


def test_the_waiter_judges_a_stack_with_approve_pam_above_as_it_does_without(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pam_waiter.waiter_shape reads only our line and what follows it; judge reads turn entries. Neither
    looks above our line, so neither needs the exemption."""
    assert pam_waiter.waiter_shape(MAIN_LIVE) == "fido2"
    assert pam_waiter.waiter_shape(MAIN_LIVE) == pam_waiter.waiter_shape(
        pam_edit.insert(TOWER)
    )
    assert pam_lands_on(MAIN_LIVE, waiter_line(1), 0) == "pam_unix.so"


def test_main_live_pam_file_cannot_hide_until_remote_approval_adds_quiet(
    fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.2.r7.g2b4501a-8.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    hide, why = system_checks.may_hide(
        MAIN_LIVE, local, pid
    )  # today's file: line 1 has no quiet
    assert not hide
    assert "runs before our line" in why
    assert system_checks.may_hide(MAIN_LIVE_QUIET, local, pid) == (
        True,
        "",
    )  # after the options-only edit
    hide, why = system_checks.may_hide(
        MAIN_LIVE_QUIET.replace("success=done", "success=1"), local, pid
    )
    assert not hide
    assert "runs before our line" in why


@pytest.mark.parametrize("version", ["0.3.2.r7.g2b4501a-3.1", "0.3.2.r7.g2b4501a-8.1"])
def test_the_omarchy_based_polkit_builds_are_patched(
    tmp_path: Path, version: str
) -> None:
    local = pacman(tmp_path, version)
    assert system_checks.quickshell_version(local) == version
    assert system_checks.quickshell_patched(local)


@pytest.mark.parametrize(
    "version",
    [
        "0.3.2.r7.g2b4501a-8",
        "0.3.2.r7.g2b4501a-8.2",
        "0.3.2.r7.g2b4501a-1.1",
        "0.3.2.r8.gffffff-8.1",
        "0.3.2-1",
    ],
)
def test_other_builds_are_not_patched(tmp_path: Path, version: str) -> None:
    assert not system_checks.quickshell_patched(pacman(tmp_path, version))
