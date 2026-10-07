"""Spec v2.4: the key / fingerprint order. pam_edit.order_of/reorder (pure), the root helper
auth-prompts-apply (strict argv, root only, the installer's safety), and its polkit action."""

from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING

import auth_apply
import pam_edit
import pytest
import system_apply
from conftest import (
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
)
from pam_waiter import waiter_line

if TYPE_CHECKING:
    from collections.abc import Callable

    from pam_edit import Order

HELPER = Path(__file__).resolve().parent.parent / "bin/auth-prompts-apply"
KEY_FIRST, FINGER_FIRST = FIDO2_AFTER_FINGERPRINT, FINGERPRINT_AND_FIDO2


def installed(text: str) -> str:
    return pam_edit.insert(text)


# ---- the file's order (pure) ---------------------------------------------------------------

@pytest.mark.parametrize(("text", "order"), [
    (KEY_FIRST, "key-first"), (FINGER_FIRST, "finger-first"),
    (installed(KEY_FIRST), "key-first"), (installed(FINGER_FIRST), "finger-first"),
    (FIDO2_ONLY, None), (FINGERPRINT_ONLY, None), (installed(FIDO2_ONLY), None), (installed(FINGERPRINT_ONLY), None),
    (FINGERPRINT_BEFORE_GATE, None), (f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}", None),
])
def test_order_of(text: str, order: str | None) -> None:
    assert pam_edit.order_of(text) == order


@pytest.mark.parametrize("ours", [False, True])
def test_reorder_both_ways_moves_only_the_known_lines(ours: bool) -> None:
    key, finger = (installed(KEY_FIRST), installed(FINGER_FIRST)) if ours else (KEY_FIRST, FINGER_FIRST)
    assert pam_edit.reorder(finger, "key-first") == key          # Omarchy's own other order, byte for byte
    assert pam_edit.reorder(key, "finger-first") == finger
    assert pam_edit.reorder(key, "key-first") == key             # already so: unchanged
    assert pam_edit.after_order_problems(finger, key, "key-first") == []
    if ours:
        assert key.startswith(waiter_line(3))
        assert finger.startswith(waiter_line(3))


@pytest.mark.parametrize("u2f", U2F_WITH_OPTIONS)
def test_reorder_moves_the_pam_u2f_line_with_its_options_verbatim(u2f: str, tmp_path: Path) -> None:
    """C3's `pinverification=1` and any other option, in any order or spacing, move unchanged."""
    key, finger = (installed(KEY_FIRST.replace(OMARCHY_U2F, u2f)), installed(FINGER_FIRST.replace(OMARCHY_U2F, u2f)))
    assert pam_edit.order_of(key) == "key-first"
    assert pam_edit.reorder(finger, "key-first") == key
    assert pam_edit.reorder(key, "finger-first") == finger
    assert u2f + "\n" in pam_edit.reorder(finger, "key-first").splitlines(keepends=True)
    root = pam_root(tmp_path, finger)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_text() == key


def test_reorder_keeps_comments_between_the_lines_and_everything_around_them() -> None:
    text = "#%PAM-1.0\n# top\n" + FINGER_FIRST.replace(OMARCHY_FPRINTD, f"{OMARCHY_FPRINTD}\n# between")
    new = pam_edit.reorder(installed(text), "key-first")
    assert new.startswith(f"#%PAM-1.0\n# top\n{waiter_line(3)}\n{OMARCHY_U2F}\n{OMARCHY_GATE}\n{OMARCHY_FPRINTD}\n# between\n")
    assert pam_edit.analyse(new).shape == "fido2+fingerprint"
    assert pam_edit.after_order_problems(installed(text), new, "key-first") == []


@pytest.mark.parametrize("text", [FIDO2_ONLY, FINGERPRINT_ONLY, installed(FIDO2_ONLY), installed(FINGERPRINT_ONLY),
                                  FINGERPRINT_BEFORE_GATE, "auth required pam_unix.so\n",
                                  f"{waiter_line(2)}\n{FINGER_FIRST}",                     # our line, a wrong N
                                  FINGER_FIRST + f"{OMARCHY_U2F}\n"])                       # a second pam_u2f
def test_nothing_to_reorder_is_refused(text: str) -> None:
    assert pam_edit.order_problems(text)
    for order in ("key-first", "finger-first"):
        assert pam_edit.reorder(text, order) == text


def test_post_conditions_catch_a_lost_line_or_the_wrong_order() -> None:
    assert pam_edit.after_order_problems(FINGER_FIRST, FINGER_FIRST, "key-first") == ["the order is not key-first"]
    lost = KEY_FIRST.replace("session   required pam_unix.so\n", "")
    assert "a line other than ours changed" in pam_edit.after_order_problems(FINGER_FIRST, lost, "key-first")
    dropped = installed(KEY_FIRST).replace(waiter_line(3) + "\n", "")
    assert "our line is not directly above a known shape" in pam_edit.after_order_problems(
        installed(FINGER_FIRST), dropped, "key-first")


# ---- the helper ----------------------------------------------------------------------------

def pam_root(tmp_path: Path, text: str) -> Path:
    pam = tmp_path / system_apply.PAM
    pam.parent.mkdir(parents=True, exist_ok=True)
    pam.write_text(text)
    pam.chmod(0o644)
    return tmp_path


def backups(root: Path) -> list[Path]:
    return sorted((root / system_apply.BACKUPS).glob("polkit-1.*"))


@pytest.mark.parametrize(("before", "order", "after"), [
    (installed(FINGER_FIRST), "key-first", installed(KEY_FIRST)),
    (installed(KEY_FIRST), "finger-first", installed(FINGER_FIRST)),
    (FINGER_FIRST, "key-first", KEY_FIRST),                       # without our line too
])
def test_apply_changes_the_order_with_a_backup(tmp_path: Path, before: str, order: Order, after: str) -> None:
    root = pam_root(tmp_path, before)
    assert auth_apply.apply(order, root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_text() == after
    assert oct((root / system_apply.PAM).stat().st_mode & 0o777) == "0o644"
    [backup] = backups(root)
    assert backup.read_text() == before


def test_apply_in_the_order_already_there_changes_nothing(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(KEY_FIRST))
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert backups(root) == []


@pytest.mark.parametrize("text", [FIDO2_ONLY, FINGERPRINT_ONLY, installed(FIDO2_ONLY), installed(FINGERPRINT_ONLY),
                                  FINGERPRINT_BEFORE_GATE, f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
                                  "", "auth required pam_unix.so\n"])
@pytest.mark.parametrize("order", ["key-first", "finger-first"])
def test_apply_refuses_every_other_shape_and_changes_nothing(tmp_path: Path, text: str, order: Order) -> None:
    root = pam_root(tmp_path, text)
    said: list[str] = []
    assert auth_apply.apply(order, root, owner=os.getuid(), out=said.append) == 1
    assert (root / system_apply.PAM).read_text() == text
    assert not (root / system_apply.BACKUPS).exists()
    assert "refusing" in said[0]


def test_apply_refuses_a_file_it_should_not_trust(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    pam = root / system_apply.PAM
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid() + 1, out=said.append) == 1   # not root's
    pam.chmod(0o664)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # group-writable
    pam.chmod(0o644)
    real = tmp_path / "elsewhere"
    real.write_text(installed(FINGER_FIRST))
    pam.unlink()
    pam.symlink_to(real)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # a symlink
    pam.unlink()
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # missing
    assert real.read_text() == installed(FINGER_FIRST)
    assert not (root / system_apply.BACKUPS).exists()


def test_a_wrong_result_is_never_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    def lossy(text: str, order: Order) -> str:
        del order
        return text.replace("session   required pam_unix.so\n", "")

    monkeypatch.setattr(pam_edit, "reorder", lossy)
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1
    assert (root / system_apply.PAM).read_text() == installed(FINGER_FIRST)
    assert any("refusing, the result would be wrong" in s for s in said)


@pytest.mark.parametrize("argv", [[], ["key-first"], ["--order"], ["--order", "key"], ["--order", "KEY-FIRST"],
                                  ["--order", "key-first "], ["--order=key-first"], ["--order", "key-first", "x"],
                                  ["--order", "key-first", "--order", "finger-first"], ["key-first", "--order"],
                                  ["--order", "key-first", "--root", "/tmp"], ["--root", "/tmp", "--order", "key-first"],
                                  ["-h"], ["--help"], ["--order", ""], ["--order", "key-first\n"],
                                  ["--order", "/etc/pam.d/polkit-1"], ["--ORDER", "key-first"]])
def test_every_other_argv_exits_2_before_reading_anything(argv: list[str], monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    def never(*_a: object, **_k: object) -> int:
        raise AssertionError("apply ran")

    monkeypatch.setattr(auth_apply, "apply", never)
    assert auth_apply.main(argv) == 2
    assert auth_apply.USAGE in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason="the not-root refusal")
@pytest.mark.parametrize("word", ["key-first", "finger-first"])
def test_not_root_exits_1_before_reading_anything(word: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*_a: object, **_k: object) -> int:
        raise AssertionError("apply ran")

    monkeypatch.setattr(auth_apply, "apply", never)
    assert auth_apply.main(["--order", word]) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="the not-root refusal")
def test_the_launcher_runs_main_with_strict_argv() -> None:
    def run(*args: str) -> int:
        return subprocess.run([str(HELPER), *args], capture_output=True, timeout=30, check=False,
                              stdin=subprocess.DEVNULL).returncode

    assert run() == 2
    assert run("key-first") == 2
    assert run("--order", "key-first", "x") == 2
    assert run("--order", "key-first") == 1                       # not root: refused before any read


# ---- the polkit action ---------------------------------------------------------------------

def test_the_apply_action_allows_exactly_its_helper_in_the_active_session() -> None:
    action_id = "org.ntw.auth-prompts.apply"
    root = ET.fromstring(system_apply.policy_text(action_id).encode())   # well-formed, with polkit's DOCTYPE
    [action] = root.findall("action")
    assert action.get("id") == action_id == system_apply.APPLY_ACTION
    defaults = action.find("defaults")
    assert defaults is not None
    assert {d.tag: d.text for d in defaults} == {"allow_any": "auth_admin", "allow_inactive": "auth_admin",
                                                 "allow_active": "yes"}
    [exec_path] = [a.text for a in action.findall("annotate") if a.get("key") == "org.freedesktop.policykit.exec.path"]
    assert exec_path == system_apply.APPLY_HELPER == "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply"
    assert system_apply.FILES["bin/auth-prompts-apply"] == ("bin/auth-prompts-apply", 0o755)
    assert system_apply.policy_path(action_id) == "usr/share/polkit-1/actions/org.ntw.auth-prompts.apply.policy"


def test_action_ready_needs_the_exact_policy_and_the_helper(tmp_path: Path) -> None:
    action = system_apply.APPLY_ACTION
    assert not system_apply.action_ready(tmp_path, action)
    policy = tmp_path / system_apply.policy_path(action)
    policy.parent.mkdir(parents=True)
    policy.write_text(system_apply.policy_text(action))
    assert not system_apply.action_ready(tmp_path, action)              # no helper
    helper = tmp_path / system_apply.APPLY_HELPER.lstrip("/")
    helper.parent.mkdir(parents=True)
    helper.write_text("")
    assert system_apply.action_ready(tmp_path, action)
    policy.write_text(system_apply.policy_text(action).replace("yes", "no"))
    assert not system_apply.action_ready(tmp_path, action)              # not the policy this release writes


# ---- review m1/m2/m8: concurrent runs, backups, encoding ----------------------------------------

def test_parallel_runs_never_share_a_temp_file_or_restore_a_stale_backup(tmp_path: Path) -> None:
    """Review m1: the helpers can run in parallel without a password. The lock serialises them and
    every run's temp file is its own, so each run succeeds and the file is always a valid result."""
    from concurrent.futures import ThreadPoolExecutor

    root = pam_root(tmp_path, installed(FINGER_FIRST))
    orders: list[Order] = ["key-first", "finger-first"] * 10
    with ThreadPoolExecutor(4) as pool:                 # flock is per open file: threads contend as processes do
        codes = list(pool.map(_run_apply, [str(root)] * len(orders), orders))
    assert codes == [0] * 20
    assert (root / system_apply.PAM).read_text() in (installed(KEY_FIRST), installed(FINGER_FIRST))
    assert sorted(p.name for p in (root / system_apply.PAM).parent.iterdir()) == ["polkit-1"]   # no temp left


def _run_apply(root: str, order: Order) -> int:
    return auth_apply.apply(order, Path(root), owner=os.getuid(), out=lambda _: None)


def test_the_lock_is_held_around_read_check_and_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    root = pam_root(tmp_path, installed(FINGER_FIRST))
    seen: list[bool] = []
    real_edit = system_apply.edit_pam

    def edit(root_: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
             out: Callable[[str], None]) -> bool:
        fd = os.open(root / system_apply.LOCK, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append(False)
            except BlockingIOError:
                seen.append(True)                                      # held by the run itself
        finally:
            os.close(fd)
        return real_edit(root_, change, problems, out)

    monkeypatch.setattr(system_apply, "edit_pam", edit)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert seen == [True]
    assert oct((root / system_apply.LOCK).stat().st_mode & 0o777) == "0o600"


def test_backups_keep_the_newest_ten(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    for i in range(14):
        order: Order = "key-first" if i % 2 == 0 else "finger-first"
        assert auth_apply.apply(order, root, owner=os.getuid(), out=lambda _: None) == 0
    kept = backups(root)
    assert len(kept) == system_apply.BACKUPS_KEPT == 10
    assert kept[-1].read_text() == installed(KEY_FIRST)               # the newest: the file before the last run


def test_a_failed_restore_says_so_and_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    real_write = system_apply.write_synced
    calls: list[Path] = []

    def write(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
        calls.append(path)
        if path.name == "polkit-1" and len([c for c in calls if c.name == "polkit-1"]) == 2:
            raise OSError("disk full")                                 # the restore
        real_write(path, text, like, mode)

    checks: list[str] = []

    def after(before: str, new: str, order: Order) -> list[str]:
        del before, new, order
        checks.append("check")
        return [] if len(checks) == 1 else ["forced"]                   # the dry check passes, the re-check fails

    monkeypatch.setattr(system_apply, "write_synced", write)
    monkeypatch.setattr(pam_edit, "after_order_problems", after)
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1
    assert any("putting the backup back failed (disk full): restore" in line for line in said)


def test_the_file_is_read_and_written_as_utf8_whatever_the_locale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review m8: pkexec keeps LANG/LC_*; a comment with a non-ASCII character must survive."""
    text = installed(FINGER_FIRST) + "# Schlüssel zuerst\n"
    root = pam_root(tmp_path, text)
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.setenv("PYTHONIOENCODING", "ascii")
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_bytes().decode("utf-8").endswith("# Schlüssel zuerst\n")
