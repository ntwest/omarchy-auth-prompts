"""install.py --system in a fake root: preconditions, dry run, the root step, check, uninstall.

The root step runs through a pkexec-queued stub that just runs the command (as the user), with
`--root` pointing /etc and /usr/local into the test's directory. Nothing touches the real PAM file.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import time
from typing import TYPE_CHECKING, Any, override

import pam_edit
import pytest
import system_apply
from conftest import (
    ASUS_POLKIT,
    ASUS_SYSTEM_AUTH,
    FIDO2_AFTER_FINGERPRINT,
    FIDO2_ONLY,
    FINGERPRINT_AND_FIDO2,
    FINGERPRINT_BEFORE_GATE,
    FINGERPRINT_ONLY,
    install_flat_release,
    omarchy_setup_fingerprint,
    run_waiter_child,
    systemctl_stub,
)
from pam_waiter import WAITER_LINE, Config, waiter_line

import install
from authprompts.install import install_core, install_system

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterator
    from pathlib import Path

    from pam_waiter import Shape

TOWER = FIDO2_ONLY  # this machine's file (the Omarchy sample)


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)

    def text(self) -> str:
        return "\n".join(self.lines)


class Sys:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp: Path = tmp_path
        self.monkeypatch: pytest.MonkeyPatch = monkeypatch
        self.root: Path = tmp_path / "sysroot"
        self.pam: Path = self.root / "etc/pam.d/polkit-1"
        self.pam.parent.mkdir(parents=True)
        self.pam.write_text(TOWER)
        self.pacman: Path = tmp_path / "pacman"
        self.quickshell("0.3.1-1.1")
        self.helper: Path = tmp_path / "polkit-agent-helper-1"
        self.helper.write_text("")
        self.helper.chmod(0o755)
        systemctl_stub(tmp_path, monkeypatch)
        self.pkexec_log: Path = tmp_path / "pkexec-queued.log"
        pq = tmp_path / "pkexec-queued"
        pq.write_text(f'#!/bin/sh\necho "$*" >> {self.pkexec_log}\nexec "$@"\n')
        pq.chmod(0o755)
        for var, value in (
            ("OMARCHY_AUTH_PROMPTS_PAM_FILE", self.pam),
            ("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", self.root),
            ("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", self.pacman),
            ("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", self.helper),
            ("OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED", pq),
        ):
            monkeypatch.setenv(var, str(value))
        self.home: Path = tmp_path / "home"
        # A running "quickshell" of this test (a copy of sleep under that name): the polkit agent.
        agent = tmp_path / "bin/quickshell"
        agent.parent.mkdir()
        shutil.copy("/usr/bin/sleep", agent)
        self.agent: subprocess.Popen[bytes] = subprocess.Popen([str(agent), "60"])

    def quickshell(self, version: str, installed: int = 1_000) -> None:
        for d in self.pacman.glob("quickshell-*"):
            for f in d.iterdir():
                f.unlink()
            d.rmdir()
        (self.pacman / f"quickshell-{version}").mkdir(parents=True)
        (self.pacman / f"quickshell-{version}" / "desc").write_text(
            f"%NAME%\nquickshell\n\n%INSTALLDATE%\n{installed}\n"
        )

    @property
    def target(self) -> Path:
        return self.root / "usr/local/lib/omarchy-auth-prompts"


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Sys]:
    s = Sys(tmp_path, monkeypatch)
    try:
        yield s
    finally:
        s.agent.kill()
        s.agent.wait()


@pytest.fixture
def user_side(system: Sys) -> Sys:
    install.install("t1", home=system.home, out=Out())
    return system


def test_refuses_without_the_user_side(system: Sys) -> None:
    with pytest.raises(install.InstallError, match="install the user side first"):
        install_system.system_install(home=system.home, out=Out())


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("quickshell", "is not the patched build"),
        ("old-shell", "started before the patched build was installed"),
        ("sandbox", "polkit helper unit: ProtectHome=yes"),
        ("setuid", "the polkit helper is setuid"),
        ("socket", "polkit-agent-helper.socket is not active"),
        ("two-u2f", "not a known shape \\(found 2 pam_u2f"),
        ("no-cue", "has no `cue`"),
    ],
)
def test_preconditions(user_side: Sys, damage: str, message: str) -> None:
    if damage == "quickshell":
        user_side.quickshell("0.3.2-1")
    elif damage == "old-shell":
        user_side.quickshell(
            "0.3.1-1.1", installed=int(time.time()) + 3600
        )  # installed after the shell started
    elif damage == "sandbox":
        systemctl_stub(user_side.tmp, user_side.monkeypatch, protect_home="yes")
    elif damage == "setuid":
        user_side.helper.chmod(0o4755)
    elif damage == "socket":
        systemctl_stub(user_side.tmp, user_side.monkeypatch, active=False)
    elif damage == "two-u2f":
        user_side.pam.write_text("auth sufficient pam_u2f.so cue\n" + TOWER)
    else:
        user_side.pam.write_text(TOWER.replace(" cue", ""))
    before = user_side.pam.read_text()
    with pytest.raises(install.InstallError, match=message):
        install_system.system_install(home=user_side.home, out=Out())
    assert not user_side.target.exists()
    assert user_side.pam.read_text() == before
    assert not user_side.pkexec_log.exists()  # the root step never started


@contextlib.contextmanager
def c1_wait(tmp_path: Path) -> Generator[None]:
    """A running `auth-turn wait` (a C1 one would ignore polkit entries)."""
    fake = tmp_path / "old/bin/auth-turn"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\nsleep 30\n")
    fake.chmod(0o755)
    child = subprocess.Popen([str(fake), "wait", "5"])
    try:
        yield
    finally:
        child.kill()
        child.wait()


def test_refuses_while_an_auth_turn_wait_runs(user_side: Sys) -> None:
    with (
        c1_wait(user_side.tmp),
        pytest.raises(install.InstallError, match="finish these first"),
    ):
        install_system.system_install(home=user_side.home, out=Out())


def test_the_user_side_install_refuses_too(system: Sys) -> None:
    """Plan review F-11: v2 entries start with the user side, so it checks as well."""
    with (
        c1_wait(system.tmp),
        pytest.raises(install.InstallError, match="finish these first"),
    ):
        install.install("t1", home=system.home, out=Out())


def test_dry_run_changes_nothing(user_side: Sys) -> None:
    out = Out()
    install_system.system_install(home=user_side.home, dry_run=True, out=out)
    assert f"  +{WAITER_LINE}" in out.lines
    assert user_side.pam.read_text() == TOWER
    assert not user_side.target.exists()


def test_install_check_reinstall_and_uninstall(user_side: Sys) -> None:
    out = Out()
    install_system.system_install(home=user_side.home, out=out)
    text = user_side.pam.read_text()
    assert text == pam_edit.insert(TOWER)
    assert sorted(p.name for p in user_side.pam.parent.iterdir()) == [
        "polkit-1"
    ]  # no backup in pam.d
    assert list(
        (user_side.root / "var/lib/omarchy-auth-prompts/backups").glob("polkit-1.*")
    )
    waiter = user_side.target / "bin/auth-turn-pam"
    assert oct(waiter.stat().st_mode & 0o777) == "0o755"
    assert (
        oct((user_side.target / "lib/pam_waiter.py").stat().st_mode & 0o777) == "0o644"
    )
    assert (user_side.target / "lib/fido_locks.py").is_file()
    assert (
        "ok   /etc/pam.d/polkit-1: shape fido2: our line is directly above pam_u2f and skips 1 line to pam_unix"
        in out.lines
    )
    install_system.system_install(
        home=user_side.home, out=Out()
    )  # again: one line, not two
    assert user_side.pam.read_text().count(WAITER_LINE) == 1
    omarchy = (
        "auth      sufficient pam_fprintd.so\n" + user_side.pam.read_text()
    )  # a later Omarchy edit
    user_side.pam.write_text(omarchy)
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert user_side.pam.read_text() == "auth      sufficient pam_fprintd.so\n" + TOWER
    assert not user_side.target.exists()


@pytest.mark.parametrize(
    ("original", "shape", "n"),
    [
        (FINGERPRINT_ONLY, "fingerprint", 2),
        (FINGERPRINT_AND_FIDO2, "fingerprint+fido2", 3),
        (FIDO2_AFTER_FINGERPRINT, "fido2+fingerprint", 3),
    ],
)
def test_install_check_and_uninstall_with_the_fingerprint_reader(
    user_side: Sys, original: str, shape: Shape, n: int
) -> None:
    """Spec v2.2: Omarchy's fingerprint files; our line goes first, above the gate or pam_u2f."""
    user_side.pam.write_text(original)
    out = Out()
    install_system.system_install(home=user_side.home, dry_run=True, out=out)
    assert f"  +{waiter_line(n)}" in out.lines
    assert user_side.pam.read_text() == original
    out = Out()
    install_system.system_install(home=user_side.home, out=out)
    assert user_side.pam.read_text() == f"{waiter_line(n)}\n{original}"
    assert (
        f"ok   /etc/pam.d/polkit-1: {pam_edit.describe(shape)}" in out.lines
    )  # --check names the shape
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert user_side.pam.read_text() == original
    assert not user_side.target.exists()


def test_install_check_and_uninstall_with_asus_checked_system_auth(
    user_side: Sys,
) -> None:
    user_side.pam.write_text(ASUS_POLKIT)
    (user_side.root / "etc/pam.d/system-auth").write_text(ASUS_SYSTEM_AUTH)
    out = Out()
    install_system.system_install(home=user_side.home, out=out)
    assert user_side.pam.read_text() == pam_edit.insert(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
    assert "ok   /etc/pam.d/polkit-1: shape fido2+system-auth" in out.text()
    (
        user_side.root / "etc/pam.d/system-auth"
    ).unlink()  # recovery must still remove our exact line
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert user_side.pam.read_text() == ASUS_POLKIT
    assert not user_side.target.exists()


def test_root_install_refuses_an_altered_asus_system_auth_fallback(
    user_side: Sys,
) -> None:
    user_side.pam.write_text(ASUS_POLKIT)
    (user_side.root / "etc/pam.d/system-auth").write_text(
        ASUS_SYSTEM_AUTH + "@include common-auth\n"
    )
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 1
    )
    assert user_side.pam.read_text() == ASUS_POLKIT
    assert not user_side.target.exists()


def test_refuses_an_unknown_shape_here_and_in_the_root_step(user_side: Sys) -> None:
    user_side.pam.write_text(FINGERPRINT_BEFORE_GATE)  # pam_fprintd without its gate
    with pytest.raises(install.InstallError, match="not a known shape"):
        install_system.system_install(home=user_side.home, out=Out())
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 1
    )
    assert user_side.pam.read_text() == FINGERPRINT_BEFORE_GATE
    assert not user_side.target.exists()


def test_check_after_the_reader_was_set_up_over_our_line(user_side: Sys) -> None:
    user_side.pam.write_text(FIDO2_ONLY)
    install_system.system_install(home=user_side.home, out=Out())
    user_side.pam.write_text(omarchy_setup_fingerprint(user_side.pam.read_text()))
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 1
    assert (
        "FAIL /etc/pam.d/polkit-1: our line is missing or not directly above a known shape"
        in out.text()
    )
    assert "warn /etc/pam.d/polkit-1: a module that talks to the user" in out.text()


def test_the_installed_waiter_runs_and_falls_back_outside_a_helper(
    user_side: Sys,
) -> None:
    """The installed copy imports from its own lib (pam_waiter, fido_locks) and its entry point runs;
    main() is bound to a test Config (F13 and the final review's I1: never the real /etc/pam.d, never
    the real journal)."""
    install_system.system_install(home=user_side.home, out=Out())
    pam_dir, proc = user_side.tmp / "waiter-pam.d", user_side.tmp / "waiter-proc"
    pam_dir.mkdir()
    (pam_dir / "polkit-1").write_text(pam_edit.insert(TOWER))
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "cgroup").write_text(
        "0::/user.slice/user-1000.slice/session-2.scope\n"
    )
    cfg = Config(
        proc=str(proc),
        run_user=str(user_side.tmp / "ru"),
        pam_dir=str(pam_dir),
        sys_hidraw=str(user_side.tmp / "no-sys"),
        dev=str(user_side.tmp / "no-dev"),
        log=False,
    )
    assert (
        run_waiter_child(
            cfg,
            paths=[user_side.target / "lib"],
            launcher=user_side.target / "bin/auth-turn-pam",
        )
        == 1
    )


def test_check_reports_drift(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    assert install_system.system_check(home=user_side.home, out=Out()) == 0
    (user_side.target / "lib/pam_waiter.py").write_text("# edited\n")
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 1
    assert "differs from the active release" in out.text()
    user_side.pam.write_text(
        user_side.pam.read_text().replace(
            "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\n", ""
        )
    )  # omarchy-remove-security-fido2
    user_side.quickshell("0.3.2-1")
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert "FAIL /etc/pam.d/polkit-1" in out.text()
    assert "warn Quickshell 0.3.2-1 is not the patched build" in out.text()


def test_the_root_step_rechecks_the_pam_file(user_side: Sys) -> None:
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    user_side.pam.write_text("auth required pam_unix.so\n")  # changed since the dry run
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 1
    )
    assert not user_side.target.exists()


def test_edit_pam_refuses_bad_text_and_undoes_a_bad_write(tmp_path: Path) -> None:
    pam = tmp_path / "etc/pam.d/polkit-1"
    pam.parent.mkdir(parents=True)
    pam.write_text(TOWER)
    out = Out()
    assert not system_apply.edit_pam(
        tmp_path, lambda text: "", pam_edit.after_install_problems, out
    )
    assert pam.read_text() == TOWER  # refused before writing
    calls: list[str] = []

    def fails_after_writing(text: str) -> list[str]:
        calls.append(text)
        return [] if len(calls) == 1 else ["simulated"]

    assert not system_apply.edit_pam(
        tmp_path, pam_edit.insert, fails_after_writing, out
    )
    assert pam.read_text() == TOWER  # the backup is back
    assert "put the backup back" in out.text()


def test_root_option_is_for_tests_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert system_apply.main(["uninstall", "--root", str(tmp_path)]) == 2


def test_trial_service_then_removal(user_side: Sys) -> None:
    install_system.system_trial(home=user_side.home, out=Out())
    trial = user_side.root / "etc/pam.d/auth-turn-trial"
    assert trial.read_text() == pam_edit.insert(TOWER)
    assert user_side.pam.read_text() == TOWER  # the real file is untouched
    assert (user_side.target / "bin/auth-turn-pam").is_file()
    install_system.system_uninstall(home=user_side.home, trial=True, out=Out())
    assert not trial.exists()
    assert not user_side.target.exists()  # polkit-1 does not use them


def test_trial_removal_keeps_files_polkit_uses(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_trial(home=user_side.home, out=Out())
    install_system.system_uninstall(home=user_side.home, trial=True, out=Out())
    assert (user_side.target / "bin/auth-turn-pam").is_file()
    assert WAITER_LINE in user_side.pam.read_text()


def test_the_way_back_without_polkit_is_a_rollback(user_side: Sys) -> None:
    """Controller ruling 1: `install.py rollback` needs no polkit prompt; the waiter then finds no
    companion and runs pam_u2f (tests/test_pam_waiter.py::test_not_listed_falls_back_after_the_claim_wait)."""
    install.install("t2", home=user_side.home, out=Out())
    install_system.system_install(home=user_side.home, out=Out())
    calls = user_side.pkexec_log.read_text()
    install.rollback(home=user_side.home, out=Out())
    assert install.load_manifest(install.Layout(user_side.home)) is not None
    assert (install.Layout(user_side.home).current.read_text().strip()) == "t1"
    assert user_side.pkexec_log.read_text() == calls  # no root step, no polkit card


def test_the_emergency_line_uninstalls_from_the_root_owned_copy(user_side: Sys) -> None:
    """Controller ruling 1: when polkit itself is broken the user types one sudo line; it runs the
    root-owned copy installed with the waiter (here without sudo, under the test root)."""
    install_system.system_install(home=user_side.home, out=Out())
    copy = user_side.target / "lib/system_apply.py"
    assert (
        install_system.EMERGENCY
        == "sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall"
    )
    done = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(copy),
            "uninstall",
            "--root",
            str(user_side.root),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert user_side.pam.read_text() == TOWER
    assert not user_side.target.exists()


def test_uninstall_runs_the_root_owned_copy_not_a_working_tree(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert (
        f"{user_side.target}/lib/system_apply.py uninstall"
        in user_side.pkexec_log.read_text().splitlines()[-1]
    )


def test_check_reports_stray_files_and_open_directories(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    (user_side.target / "polkit-dialog").mkdir()
    (user_side.target / "polkit-dialog/fido_locks.py").write_text("# planted\n")
    (user_side.target / "lib").chmod(0o777)
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 1
    assert (
        "polkit-dialog/fido_locks.py: not installed by install.py --system"
        in out.text()
    )
    assert (
        f"FAIL {user_side.target}/lib: not root-owned or writable by others"
        in out.text()
    )
    (user_side.target / "lib").chmod(0o755)


def test_a_missing_pam_file_changes_nothing(user_side: Sys) -> None:
    user_side.pam.unlink()
    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 1


def test_sudo_is_never_touched(user_side: Sys) -> None:
    sudo = user_side.root / "etc/pam.d/sudo"
    sudo.write_text("auth sufficient pam_u2f.so cue\nauth include system-auth\n")
    before = sudo.read_bytes(), sudo.stat().st_mtime_ns
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert (sudo.read_bytes(), sudo.stat().st_mtime_ns) == before


def test_the_root_owned_copy_answers_help_without_root(user_side: Sys) -> None:
    """Rereview 3: Task 18 checks the real copy the same way (stat, then `--help`, no root needed)."""
    install_system.system_install(home=user_side.home, out=Out())
    done = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            str(user_side.target / "lib/system_apply.py"),
            "--help",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert "install,uninstall,trial,trial-remove" in done.stdout


def test_a_failed_removal_is_reported_and_exits_non_zero(
    user_side: Sys, capfd: pytest.CaptureFixture[str]
) -> None:
    """Ruling F22: no rmtree(ignore_errors=True) followed by "removed"."""
    install_system.system_install(home=user_side.home, out=Out())
    lib = user_side.target / "lib"
    lib.chmod(0o555)  # its files cannot be unlinked
    try:
        assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 1
        err = capfd.readouterr()
        assert "FAILED" in err.err
        assert f"{lib}/" in err.err or str(lib) in err.err
        assert f"{user_side.target}: removed" not in err.out
    finally:
        lib.chmod(0o755)


def test_there_is_one_list_of_system_files() -> None:
    """Ruling F14: install.py reads system_apply.FILES and keeps no copy."""
    assert not hasattr(install, "SYSTEM_FILES")
    assert "bin/auth-turn-pam" in system_apply.FILES


def spy_fsync_dir(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    synced: list[Path] = []
    real = system_apply.fsync_dir

    def spy(path: Path) -> None:
        synced.append(path)
        real(path)

    monkeypatch.setattr(system_apply, "fsync_dir", spy)
    return synced


def test_exactly_one_pkexec_queued_call_per_install(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    assert len(user_side.pkexec_log.read_text().splitlines()) == 1


def recorder(ran: list[str], name: str) -> Callable[..., int]:
    def record(*_a: object, **_k: object) -> int:
        ran.append(name)
        return 0

    return record


@pytest.mark.parametrize(
    "argv",
    [
        ["install", "--dry-run"],
        ["install", "--check"],
        ["install", "--trial"],
        ["uninstall", "--trial"],
        ["install", "--system", "--trial", "--dry-run"],
        ["install", "--system", "--check", "--dry-run"],
        ["install", "--system", "--check", "--trial"],
    ],
)
def test_system_flags_need_system_and_exclude_each_other(
    user_side: Sys, monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    ran: list[str] = []
    monkeypatch.setenv("HOME", str(user_side.home))
    for name in (
        "install",
        "uninstall",
        "system_install",
        "system_trial",
        "system_uninstall",
        "system_check",
        "rollback",
    ):
        monkeypatch.setattr(
            install_system if name.startswith("system_") else install,
            name,
            recorder(ran, name),
        )
    with pytest.raises(SystemExit) as e:
        install.main(argv)
    assert e.value.code == 2
    assert not ran
    assert not user_side.pkexec_log.exists()


def test_a_symlinked_source_in_the_release_is_refused(user_side: Sys) -> None:
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    other = user_side.tmp / "other.py"
    other.write_text("# not the waiter\n")
    for rel in ("lib/pam_waiter.py", "VERSION"):
        victim = release / rel
        saved = victim.read_bytes() if victim.exists() else None
        victim.unlink(missing_ok=True)
        victim.symlink_to(other)
        assert (
            system_apply.main(
                ["install", "--release", str(release), "--root", str(user_side.root)]
            )
            == 1
        )
        assert user_side.pam.read_text() == TOWER
        victim.unlink()
        if saved is not None:
            victim.write_bytes(saved)


def test_a_reinstall_runs_the_root_owned_copy(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_install(home=user_side.home, out=Out())
    first, second = user_side.pkexec_log.read_text().splitlines()
    assert f"{user_side.target}/lib/system_apply.py" not in first
    assert f"{user_side.target}/lib/system_apply.py install --release" in second
    install_system.system_trial(home=user_side.home, out=Out())
    assert (
        f"{user_side.target}/lib/system_apply.py trial --release"
        in user_side.pkexec_log.read_text().splitlines()[-1]
    )


def test_full_uninstall_removes_the_trial_service_and_check_reports_it(
    user_side: Sys, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_trial(home=user_side.home, out=Out())
    trial = user_side.root / "etc/pam.d/auth-turn-trial"
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert f"{trial}: the trial service is present" in out.text()
    synced = spy_fsync_dir(
        monkeypatch
    )  # in this process: the root step is system_apply.main itself
    real_edit = system_apply.edit_pam

    def edit_then_forget(*args: Any, **kwargs: Any) -> bool:
        done = real_edit(*args, **kwargs)
        synced.clear()  # edit_pam syncs /etc/pam.d too: count only what follows
        return done

    monkeypatch.setattr(system_apply, "edit_pam", edit_then_forget)
    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 0
    assert not trial.exists()
    # the two polkit actions' unlinks (FIDO2 alone has the PIN's, spec v2.5/v2.6), then the trial unlink's
    actions = user_side.root / system_apply.ACTIONS_DIR
    assert synced == [actions, actions, trial.parent]


def test_trial_remove_syncs_the_directory(
    user_side: Sys, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_system.system_trial(home=user_side.home, out=Out())
    synced = spy_fsync_dir(monkeypatch)
    assert system_apply.main(["trial-remove", "--root", str(user_side.root)]) == 0
    assert (user_side.root / "etc/pam.d") in synced


def test_dry_run_and_real_run_word_the_change_differently(user_side: Sys) -> None:
    dry, real = Out(), Out()
    install_system.system_install(home=user_side.home, dry_run=True, out=dry)
    install_system.system_install(home=user_side.home, out=real)
    assert "Dry run: /etc/pam.d/polkit-1 would change like this:" in dry.lines
    assert "Planned change to /etc/pam.d/polkit-1:" in real.lines
    assert not any(line.startswith("Dry run") for line in real.lines)


def test_backups_do_not_collide_within_a_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as dt

    class Frozen(dt.datetime):
        @override
        @classmethod
        def now(cls, tz: dt.tzinfo | None = None) -> Frozen:
            return cls(2026, 10, 6, 12, 0, 0, 0)

    monkeypatch.setattr(system_apply.datetime, "datetime", Frozen)
    pam = tmp_path / "etc/pam.d/polkit-1"
    pam.parent.mkdir(parents=True)
    pam.write_text(TOWER)
    assert system_apply.edit_pam(
        tmp_path, pam_edit.insert, pam_edit.after_install_problems, Out()
    )
    assert system_apply.edit_pam(
        tmp_path, pam_edit.remove, pam_edit.after_remove_problems, Out()
    )
    backups = sorted((tmp_path / system_apply.BACKUPS).glob("polkit-1.*"))
    assert len(backups) == 2
    assert {b.read_text() for b in backups} == {TOWER, pam_edit.insert(TOWER)}


def test_an_error_after_the_rename_still_puts_the_backup_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pam = tmp_path / "etc/pam.d/polkit-1"
    pam.parent.mkdir(parents=True)
    pam.write_text(TOWER)
    real = system_apply.write_synced
    state = {"failed": False}

    def flaky(
        path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644
    ) -> None:
        real(path, text, like, mode)
        if path == pam and text != TOWER and not state["failed"]:
            state["failed"] = True
            raise OSError("simulated: the directory fsync failed")

    monkeypatch.setattr(system_apply, "write_synced", flaky)
    out = Out()
    assert not system_apply.edit_pam(
        tmp_path, pam_edit.insert, pam_edit.after_install_problems, out
    )
    assert pam.read_text() == TOWER
    assert "put the backup back" in out.text()


def test_check_reports_unexpected_directories_and_pycache_files(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    assert (
        install_system.system_check(home=user_side.home, out=Out()) == 0
    )  # the compiled files are expected
    (user_side.target / "lib/extra").mkdir()
    (user_side.target / "lib/__pycache__/evil.cpython-314.pyc").write_bytes(b"x")
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 1
    assert f"{user_side.target}/lib/extra: unexpected directory" in out.text()
    assert "evil.cpython-314.pyc: not installed by install.py --system" in out.text()


def test_the_installed_copy_does_not_put_polkit_dialog_on_the_path(
    user_side: Sys,
) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    code = "import runpy, sys; runpy.run_path(sys.argv[1], run_name='x'); print('\\n'.join(sys.path))"
    done = subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            "-c",
            code,
            str(user_side.target / "lib/system_apply.py"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert not any(line.endswith("polkit-dialog") for line in done.stdout.splitlines())


def test_a_symlinked_pam_file_is_refused(user_side: Sys) -> None:
    real = user_side.tmp / "real-polkit-1"
    real.write_text(TOWER)
    user_side.pam.unlink()
    user_side.pam.symlink_to(real)
    with pytest.raises(install.InstallError, match="not a regular file"):
        install_system.system_install(home=user_side.home, out=Out())
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 1
    )
    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 1
    assert real.read_text() == TOWER
    assert not user_side.target.exists()


# ---- the final review's I4: the user side never leaves the root half behind silently ------------


def test_user_uninstall_refuses_while_the_root_half_is_installed(
    user_side: Sys,
) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    with pytest.raises(install.InstallError) as e:
        install.uninstall(home=user_side.home, out=Out())
    assert "install.py uninstall --system" in str(e.value)
    assert install_system.EMERGENCY in str(e.value)
    assert (
        install.load_manifest(install.Layout(user_side.home)) is not None
    )  # nothing removed
    install.uninstall(
        home=user_side.home, ssh_config_only=True, out=Out()
    )  # the Include line only: fine
    out = Out()
    install.uninstall(home=user_side.home, force=True, out=out)
    assert install.load_manifest(install.Layout(user_side.home)) is None
    assert "install.py uninstall --system" in out.text()  # still told how
    assert user_side.target.exists()


def test_user_uninstall_after_the_root_half_is_gone(user_side: Sys) -> None:
    install_system.system_install(home=user_side.home, out=Out())
    install_system.system_uninstall(home=user_side.home, out=Out())
    install.uninstall(home=user_side.home, out=Out())
    assert install.load_manifest(install.Layout(user_side.home)) is None


def test_rollback_to_a_release_without_the_companion_refuses_while_the_root_half_is_installed(
    user_side: Sys,
) -> None:
    install.install("t2", home=user_side.home, out=Out())
    install_system.system_install(home=user_side.home, out=Out())
    (
        install.Layout(user_side.home).releases
        / "t1"
        / "authprompts/polkit/polkit_session.py"
    ).unlink()  # a pre-C2 release
    (
        install.Layout(user_side.home).releases / "t1" / "RELEASE.json"
    ).unlink()  # predates release hashes too
    with pytest.raises(install.InstallError) as e:
        install.rollback(home=user_side.home, out=Out())
    assert "install.py uninstall --system" in str(e.value)
    assert install_system.EMERGENCY in str(e.value)
    assert install.Layout(user_side.home).current.read_text().strip() == "t2"
    out = Out()
    install.rollback(home=user_side.home, force=True, out=out)
    assert install.Layout(user_side.home).current.read_text().strip() == "t1"
    assert "install.py uninstall --system" in out.text()


def test_cli_uninstall_and_rollback_print_the_commands_and_take_force(
    user_side: Sys, capsys: pytest.CaptureFixture[str]
) -> None:
    install.install("t2", home=user_side.home, out=Out())
    install_system.system_install(home=user_side.home, out=Out())
    (
        install.Layout(user_side.home).releases
        / "t1"
        / "authprompts/polkit/polkit_session.py"
    ).unlink()
    (
        install.Layout(user_side.home).releases / "t1" / "RELEASE.json"
    ).unlink()  # deliberately model a pre-C2 release
    capsys.readouterr()
    for argv in (["rollback", "--no-restart"], ["uninstall", "--no-restart"]):
        assert install.main(argv) == 1
        err = capsys.readouterr().err
        assert "install.py uninstall --system" in err
        assert install_system.EMERGENCY in err
    assert install.main(["rollback", "--no-restart", "--force"]) == 0
    assert install.main(["uninstall", "--no-restart", "--force"]) == 0
    assert install.load_manifest(install.Layout(user_side.home)) is None


# ---- spec v2.4/v2.6: the apply helper's polkit action ------------------------------------


def policy(s: Sys, action: str = system_apply.APPLY_ACTION) -> Path:
    return s.root / system_apply.policy_path(action)


def test_install_writes_the_apply_action_only_with_something_to_apply(
    user_side: Sys,
) -> None:
    import auth_apply

    user_side.pam.write_text(FINGERPRINT_AND_FIDO2)
    out = Out()
    install_system.system_install(home=user_side.home, out=out)
    assert policy(user_side).read_text() == system_apply.policy_text(
        system_apply.APPLY_ACTION
    )
    assert oct(policy(user_side).stat().st_mode & 0o777) == "0o644"
    assert (user_side.target / "bin/auth-prompts-apply").is_file()
    assert system_apply.action_ready(user_side.root, system_apply.APPLY_ACTION)
    assert f"ok   {policy(user_side)} (order now: finger-first, PIN: off)" in out.lines
    # the helper, as installed, puts the key first (run in-process: tests are not root)
    assert (
        auth_apply.apply(
            "key-first", user_side.root, owner=os.getuid(), out=lambda _: None
        )
        == 0
    )
    assert user_side.pam.read_text() == f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}"
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 0
    assert f"ok   {policy(user_side)} (order now: key-first, PIN: off)" in out.lines
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert not policy(user_side).exists()
    assert (
        user_side.pam.read_text() == FIDO2_AFTER_FINGERPRINT
    )  # uninstall leaves the chosen order


def test_fido2_alone_gets_both_pin_actions_and_the_reader_alone_none(
    user_side: Sys,
) -> None:
    """Spec v2.5/v2.6: the PIN works for FIDO2-only files (on: apply; off: pin-off); the order part
    still needs both methods."""
    out = Out()
    install_system.system_install(home=user_side.home, out=out)  # FIDO2 alone
    pin_off = policy(user_side, system_apply.PIN_OFF_ACTION)
    assert policy(user_side).read_text() == system_apply.policy_text(
        system_apply.APPLY_ACTION
    )
    assert pin_off.read_text() == system_apply.policy_text(system_apply.PIN_OFF_ACTION)
    assert f"ok   {policy(user_side)} (order now: n/a, PIN: off)" in out.lines
    assert (user_side.target / "bin/auth-prompts-pin-off").is_file()
    install_system.system_uninstall(home=user_side.home, out=Out())
    assert not policy(user_side).exists()
    assert not pin_off.exists()
    user_side.pam.write_text(FINGERPRINT_ONLY)
    install_system.system_install(home=user_side.home, out=Out())
    assert not policy(user_side).exists()  # nothing for the helpers to change
    assert not pin_off.exists()
    policy(user_side).parent.mkdir(parents=True, exist_ok=True)
    policy(user_side).write_text(system_apply.policy_text(system_apply.APPLY_ACTION))
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert (
        f"warn {policy(user_side)}: present, but its helper has nothing to change in polkit-1"
        in out.lines
    )


def test_check_reports_a_missing_action_and_an_order_mismatch(user_side: Sys) -> None:
    user_side.pam.write_text(FINGERPRINT_AND_FIDO2)
    install_system.system_install(home=user_side.home, out=Out())
    config = user_side.home / ".config/omarchy/shell.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('[polkit]\nauth-order = "key-first"\n')
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert (
        "warn [polkit] auth-order is key-first but /etc/pam.d/polkit-1 is finger-first (the polkit plugin "
        "applies it when no request is active)"
    ) in out.lines
    config.write_text('[polkit]\nsecurity-key-pin = "required"\n')
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert (
        "warn [polkit] security-key-pin is required but the pam_u2f line is off (the polkit plugin "
        "applies it when no request is active)"
    ) in out.lines
    user_side.pam.write_text(
        user_side.pam.read_text().replace(
            "pam_u2f.so cue", "pam_u2f.so cue pinverification=1"
        )
    )
    config.write_text('[polkit]\nsecurity-key-pin = "off"\n')
    out = Out()
    install_system.system_check(home=user_side.home, out=out)
    assert any(
        line.startswith(
            "warn [polkit] security-key-pin is off but the pam_u2f line requires the PIN: "
            "turning it off needs an administrator"
        )
        for line in out.lines
    )
    assert any(
        line.endswith(f": pkexec-queued {system_apply.PIN_OFF_HELPER}")
        for line in out.lines
    )  # review M-7
    policy(user_side).unlink()
    out = Out()
    assert install_system.system_check(home=user_side.home, out=out) == 1
    assert (
        f"FAIL {policy(user_side)}: missing (install.py install --system writes it; until then the polkit "
        "plugin ignores the [polkit] settings)"
    ) in out.lines


def test_install_and_uninstall_hold_the_apply_lock(
    user_side: Sys, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review m1: the root step takes the same lock as the helpers."""
    held: list[str] = []
    real = system_apply.locked

    @contextlib.contextmanager
    def spy(root: Path) -> Generator[None]:
        with real(root):
            held.append("in")
            yield
            held.append("out")

    monkeypatch.setattr(system_apply, "locked", spy)
    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 0
    )
    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 0
    assert held == ["in", "out", "in", "out"]


def test_the_root_step_takes_the_lock_before_it_reads_the_pam_file(
    user_side: Sys, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Final review 2 M-2: the installer's read and checks of polkit-1 are under the helpers' lock."""
    import fcntl

    release = install_core.active_release(install.Layout(user_side.home))
    assert release is not None
    held: list[bool] = []
    real_problem = system_apply.pam_file_problem

    def problem(path: Path) -> str | None:
        lock = user_side.root / system_apply.LOCK
        if not lock.exists():
            held.append(False)
        else:
            fd = os.open(lock, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
            except BlockingIOError:
                held.append(True)
            finally:
                os.close(fd)
        return real_problem(path)

    monkeypatch.setattr(system_apply, "pam_file_problem", problem)
    assert (
        system_apply.main(
            ["install", "--release", str(release), "--root", str(user_side.root)]
        )
        == 0
    )
    assert held
    assert all(held)


@pytest.mark.parametrize("dry_run", [True, False])
def test_the_plan_says_which_polkit_actions_it_installs(
    user_side: Sys, dry_run: bool
) -> None:
    """Final review 2 M-7: the user approves the root step, so the plan names each polkit action it
    writes, with its policy file and what it allows: the apply action runs a root helper without a
    password in the active session; the pin-off action needs an administrator."""
    out = Out()
    install_system.system_install(home=user_side.home, dry_run=dry_run, out=out)
    text = out.text()
    apply_policy = f"/{system_apply.policy_path(system_apply.APPLY_ACTION)}"
    pin_off_policy = f"/{system_apply.policy_path(system_apply.PIN_OFF_ACTION)}"
    assert (
        f"  {apply_policy} (allow_active yes): lets any program of yours in the active session run "
        f"{system_apply.APPLY_HELPER} as root without a password (it can only change the order or turn the "
        "PIN on)"
    ) in out.lines
    assert (
        f"  {pin_off_policy} (allow_active auth_admin): {system_apply.PIN_OFF_HELPER} as root, only with an "
        "administrator's approval (turning the PIN off)"
    ) in out.lines
    assert text.index("polkit actions") < text.index("Ways back")


# ---- the root half across the package layout -------------------------------------------------------
# The package release moves only user-side code. Each file the root half installs is byte-identical
# to what a flat-lib release installs, so the user release needs no root reinstall, except the files
# named in ROOT_EDITED_SINCE_FLAT: changed on purpose since the flat release, they need one
# `install.py install --system` per host, which `--check` says.

ROOT_EDITED_SINCE_FLAT = frozenset(
    {
        "bin/auth-prompts-apply",  # Ruff formatting changes the installed bytes
        "bin/auth-prompts-pin-off",  # Ruff formatting changes the installed bytes
        "bin/auth-turn-pam",  # Ruff formatting changes the installed bytes
        "lib/fido_locks.py",  # Ruff formatting changes the installed bytes
        "lib/auth_apply.py",  # privileged settings recheck the included fallback
        "lib/pam_edit.py",  # checked system-auth fallback shape
        "lib/pam_waiter.py",  # runtime checks the included fallback before it can skip pam_u2f
        "lib/system_apply.py",  # root rechecks the included fallback before and after editing
    }
)


def check_lines(system: Sys) -> tuple[int, list[str]]:
    out = Out()
    code = install_system.system_check(home=system.home, out=out)
    return code, out.lines


def test_the_installed_root_half_needs_no_reinstall_for_the_package_release(
    system: Sys, tmp_path: Path, flat_checkout: Path
) -> None:
    flat = install_flat_release(flat_checkout, system.home, tmp_path)
    install_system.system_install(home=system.home, out=Out())  # from the flat release
    assert len(system_apply.FILES) == 8
    for rel, (src, _) in system_apply.FILES.items():  # installed == flat checkout
        assert (system.target / rel).read_bytes() == (
            flat_checkout / src
        ).read_bytes(), rel
    installed = {rel: (system.target / rel).read_bytes() for rel in system_apply.FILES}

    install.install("pkg", home=system.home, out=Out())  # user release only
    for rel, (
        src,
        _,
    ) in system_apply.FILES.items():  # == what the package release carries
        same = installed[rel] == (install.REPO / src).read_bytes()
        assert same is (rel not in ROOT_EDITED_SINCE_FLAT), rel
    code, lines = check_lines(system)
    failed = [line for line in lines if line.startswith("FAIL")]
    assert (code == 0) is (not ROOT_EDITED_SINCE_FLAT), lines
    assert len(failed) == len(ROOT_EDITED_SINCE_FLAT), (
        failed
    )  # only the edited files, each named
    for rel in ROOT_EDITED_SINCE_FLAT:
        assert any(
            rel in line
            and "differs from the active release: run install.py install --system"
            in line
            for line in failed
        ), failed

    install_system.system_install(home=system.home, out=Out())  # the one root reinstall
    assert check_lines(system)[0] == 0

    install.rollback(home=system.home, out=Out())  # and back to the flat release
    assert install.Layout(system.home).current.read_text().strip() == flat
    assert (check_lines(system)[0] == 0) is (
        not ROOT_EDITED_SINCE_FLAT
    )  # the root copy is now ahead of it
    install.install("pkg-again", home=system.home, out=Out())
    assert check_lines(system)[0] == 0
    for rel, (
        src,
        _,
    ) in system_apply.FILES.items():  # root copies == the package release
        assert (system.target / rel).read_bytes() == (
            install.REPO / src
        ).read_bytes(), rel
    install_system.system_uninstall(home=system.home, out=Out())
    assert not system.target.exists()
    assert system.pam.read_text() == TOWER
