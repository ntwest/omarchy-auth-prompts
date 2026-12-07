"""pam_waiter (root): exit codes, obeying the entry, dirfd-relative reads, refusals, cgroup uid.

The waiter runs in a child process (`run_waiter`), so its os._exit codes and signal deaths are
observed exactly as pam_exec sees them. It never reads the environment for paths: every path comes
from a Config, pointed at the fake tree here.
"""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import signal
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pam_edit
import pam_waiter as w
import pytest
from conftest import (
    ASUS_POLKIT,
    ASUS_SYSTEM_AUTH,
    FIDO2_AFTER_FINGERPRINT,
    FINGERPRINT_AND_FIDO2,
    FINGERPRINT_BEFORE_GATE,
    FINGERPRINT_ONLY,
    OMARCHY_U2F,
    SYSLOG_TRAP_EXIT,
    U2F_WITH_OPTIONS,
    run_waiter_child,
    waiter_child_argv,
)

from authprompts.base import procs

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator

    from conftest import FakeSystem

REPO = Path(__file__).resolve().parent.parent
UID = os.getuid()
PAM_OK = f"{w.WAITER_LINE}\nauth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n"
ASUS_PAM_OK = pam_edit.insert(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
CGROUP = f"0::/system.slice/system-polkit\\x2dagent\\x2dhelper.slice/polkit-agent-helper@41-81921-1139633_1113947-{UID}.service\n"
HELPER, HELPER_START, COMPANION, COMPANION_START = 7000, 5000, 7100, 4900


def setup(
    fake: FakeSystem, tmp_path: Path, *, pam: str = PAM_OK, cgroup: str = CGROUP
) -> w.Config:
    (tmp_path / "pam.d").mkdir(exist_ok=True)
    (tmp_path / "pam.d" / "polkit-1").write_text(pam)
    (fake.proc / "self").mkdir(exist_ok=True)
    (fake.proc / "self" / "cgroup").write_text(cgroup)
    fake.process(HELPER, "polkit-agent-he", start_ticks=HELPER_START, uid=0)
    fake.process(COMPANION, "python3", start_ticks=COMPANION_START)
    turns = tmp_path / "ru" / str(UID) / "omarchy-auth-prompts" / "turns"
    turns.mkdir(parents=True, mode=0o700, exist_ok=True)
    turns.parent.chmod(0o700)
    return w.Config(
        proc=str(fake.proc),
        run_user=str(tmp_path / "ru"),
        pam_dir=str(tmp_path / "pam.d"),
        sys_hidraw=str(fake.sys_hidraw),
        dev=str(fake.dev),
        parent=HELPER,
        poll=0.02,
        claim_wait=0.3,
        safety_max=0.3,
        log=False,
    )


def turns_dir(cfg: w.Config) -> Path:
    return Path(cfg.run_user) / str(UID) / "omarchy-auth-prompts" / "turns"


def entry(
    cfg: w.Config,
    seq: int = 9,
    *,
    state: str = "waiting",
    cancelled: bool = False,
    helpers: list[list[int]] | None = None,
    deadline: float | None = None,
    **extra: object,
) -> Path:
    data: dict[str, object] = {
        "v": 2,
        "seq": seq,
        "kind": "polkit",
        "state": state,
        "label": "x",
        "requester": "y",
        "pid": COMPANION,
        "pid_start": COMPANION_START,
        "agent": [1139633, 1],
        "links": None,
        "helpers": [[HELPER, HELPER_START, 41]] if helpers is None else helpers,
        "since": time.time(),
        "deadline": time.time() + 60 if deadline is None else deadline,
        "cancelled": cancelled,
        "token": "auth-0001",
        **extra,
    }
    path = turns_dir(cfg) / f"{seq}.json"
    path.write_text(json.dumps(data))
    return path


def run_waiter(cfg: w.Config, timeout: float = 10) -> int:
    """The waiter's exit status as pam_exec sees it: the exit code, or -signal (conftest's harness:
    a test Config, syslog trapped)."""
    return run_waiter_child(cfg, timeout=timeout)


# ---- pure parts ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "unit"),
    [
        (CGROUP, w.HelperUnit(nr=41, peer=1139633, uid=UID)),
        (
            "0::/system.slice/polkit-agent-helper@2-8193-1000.service\n",
            w.HelperUnit(nr=2, peer=8193, uid=1000),
        ),
        ("0::/user.slice/user-1000.slice/session-2.scope\n", None),
        ("0::/system.slice/polkit-agent-helper@x-1-1000.service\n", None),
        ("", None),
    ],
)
def test_parse_helper_unit(text: str, unit: w.HelperUnit | None) -> None:
    assert w.parse_helper_unit(text) == unit


@pytest.mark.parametrize(
    ("pam", "shape"),
    [
        (PAM_OK, "fido2"),
        (
            PAM_OK.replace(
                "auth      sufficient pam_u2f.so",
                "# a comment\nauth      sufficient pam_u2f.so",
            ),
            "fido2",
        ),
        (
            PAM_OK.replace("sufficient pam_u2f.so", "sufficient pam_fprintd.so"),
            None,
        ),  # fido2 removed
        (
            PAM_OK.replace(
                w.WAITER_LINE, w.WAITER_LINE + "\nauth optional pam_exec.so /x"
            ),
            None,
        ),  # a line between
        (
            "auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n",
            None,
        ),  # not installed
        (PAM_OK.replace("quiet_log ", ""), None),  # not exactly ours
        # the final review's I2: one rule with pam_edit (PAM acts on lines pam_fields cannot parse)
        (
            PAM_OK.replace(
                "auth      sufficient pam_u2f.so",
                "\n  # c\n\nauth      sufficient pam_u2f.so",
            ),
            "fido2",
        ),
        (
            PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include common-auth"),
            None,
        ),  # @include between
        (
            PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include"),
            None,
        ),  # a bare @include
        (
            PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth include"),
            None,
        ),  # a truncated rule
        (f"{w.WAITER_LINE}\n{PAM_OK}", None),  # two copies of ours
        (PAM_OK + w.WAITER_LINE + "\n", None),  # a second copy elsewhere
        (
            PAM_OK + w.WAITER_LINE.replace("quiet_log ", "") + "\n",
            None,
        ),  # an edited copy elsewhere
        # spec v2.2: the fingerprint shapes, N = the shape's length, pam_unix right after
        (f"{w.waiter_line(2)}\n{FINGERPRINT_ONLY}", "fingerprint"),
        (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}", "fingerprint+fido2"),
        (f"{w.waiter_line(1)}\n{FINGERPRINT_ONLY}", None),  # N too small
        (f"{w.waiter_line(2)}\n{FINGERPRINT_AND_FIDO2}", None),  # would land on pam_u2f
        (f"{w.waiter_line(3)}\n{FINGERPRINT_ONLY}", None),  # would skip pam_unix
        (
            f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}",
            "fido2+fingerprint",
        ),  # FIDO2 after the reader
        (
            f"{w.waiter_line(1)}\n{FIDO2_AFTER_FINGERPRINT}",
            None,
        ),  # would land on the gate
        (
            f"{w.waiter_line(2)}\n{FIDO2_AFTER_FINGERPRINT}",
            None,
        ),  # would land on pam_fprintd
        (f"{w.waiter_line(2)}\n{FINGERPRINT_BEFORE_GATE}", None),  # no gate
        (
            PAM_OK.replace(
                "auth      required pam_unix.so", "auth      required pam_deny.so"
            ),
            None,
        ),  # no pam_unix after
        (
            PAM_OK.replace("sufficient pam_u2f", "required pam_u2f"),
            None,
        ),  # a required factor
        (
            f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2.replace('sufficient pam_u2f', 'requisite pam_u2f')}",
            None,
        ),
    ],
)
def test_waiter_shape(pam: str, shape: str | None) -> None:
    assert w.waiter_shape(pam) == shape


def test_waiter_accepts_only_the_checked_asus_system_auth_fallback() -> None:
    assert w.waiter_shape(ASUS_PAM_OK, ASUS_SYSTEM_AUTH) == "fido2+system-auth"
    assert w.waiter_shape(ASUS_PAM_OK) is None
    assert (
        w.waiter_shape(
            ASUS_PAM_OK, ASUS_SYSTEM_AUTH.replace("pam_unix.so", "pam_deny.so", 1)
        )
        is None
    )


def test_waiter_refuses_a_capped_system_auth_prefix(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path, pam=ASUS_PAM_OK)
    (tmp_path / "pam.d" / "system-auth").write_text(ASUS_SYSTEM_AUTH + "x" * 65536)
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 1


def test_our_line_and_its_n() -> None:
    assert w.waiter_line(1) == w.WAITER_LINE
    assert [w.waiter_skip(w.waiter_line(n)) for n in (1, 2, 3)] == [1, 2, 3]
    assert w.waiter_skip(w.waiter_line(1).replace("quiet_log ", "")) is None
    assert (
        w.waiter_skip(w.waiter_line(2).replace("default=ignore", "default=die")) is None
    )
    assert w.waiter_skip("auth sufficient pam_u2f.so cue") is None


@pytest.mark.parametrize(
    ("pam", "status"),
    [
        (
            f"{w.waiter_line(2)}\n{FINGERPRINT_ONLY}",
            0,
        ),  # a known shape: the cancel skips it
        (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}", 0),
        (
            f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2.replace(OMARCHY_U2F, U2F_WITH_OPTIONS[0])}",
            0,
        ),  # C3's PIN
        (
            f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT.replace(OMARCHY_U2F, U2F_WITH_OPTIONS[1])}",
            0,
        ),
        (f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}", 0),
        (
            f"{w.waiter_line(2)}\n{FINGERPRINT_BEFORE_GATE}",
            1,
        ),  # unknown: the stack runs as without us
        (f"{w.waiter_line(1)}\n{FIDO2_AFTER_FINGERPRINT}", 1),
        (f"{w.waiter_line(2)}\n{FINGERPRINT_AND_FIDO2}", 1),  # a different N
    ],
)
def test_a_cancelled_request_skips_only_a_known_shape(
    fake: FakeSystem, tmp_path: Path, pam: str, status: int
) -> None:
    cfg = setup(fake, tmp_path, pam=pam)
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == status


def test_a_cancelled_request_skips_asus_u2f_and_runs_system_auth(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path, pam=ASUS_PAM_OK)
    (tmp_path / "pam.d" / "system-auth").write_text(ASUS_SYSTEM_AUTH)
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 0


@pytest.mark.parametrize("between", ["@include common-auth", "auth include"])
def test_an_unparseable_line_between_ours_and_pam_u2f_runs_pam_u2f(
    fake: FakeSystem, tmp_path: Path, between: str
) -> None:
    cfg = setup(
        fake, tmp_path, pam=PAM_OK.replace(w.WAITER_LINE, f"{w.WAITER_LINE}\n{between}")
    )
    entry(cfg, cancelled=True)  # would skip: success=1 would skip `between`
    assert run_waiter(cfg) == 1


def test_two_copies_of_our_line_run_pam_u2f(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path, pam=f"{w.WAITER_LINE}\n{PAM_OK}")
    entry(cfg, cancelled=True)  # the first copy's skip would skip the second
    assert run_waiter(cfg) == 1


def test_pam_fields_with_a_bracketed_control() -> None:
    assert w.pam_fields(w.WAITER_LINE) == (
        "auth",
        "[success=1 default=ignore]",
        "pam_exec.so",
        ["quiet", "quiet_log", w.WAITER],
    )
    assert w.pam_fields("   # nothing") is None


# ---- exits ---------------------------------------------------------------------------------


def test_turn_exits_one(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn")
    assert run_waiter(cfg) == 1


def test_cancelled_exits_zero_and_promptly(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, cancelled=True)
    started = time.monotonic()
    assert run_waiter(cfg) == 0
    assert time.monotonic() - started < 3


def test_done_tombstone_exits_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="done")
    assert run_waiter(cfg) == 0


def test_orphan_helper_exits_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn", helpers=[[HELPER, HELPER_START, 41], [7001, 5100, 42]])
    assert run_waiter(cfg) == 0


def test_the_current_helper_is_newest_by_start_then_counter(
    fake: FakeSystem, tmp_path: Path
) -> None:
    """A helper-socket restart sets the counter back to 0: the newer helper is still the current one."""
    cfg = setup(fake, tmp_path)
    entry(
        cfg,
        state="turn",
        helpers=[[7001, HELPER_START - 100, 41], [HELPER, HELPER_START, 0]],
    )
    assert run_waiter(cfg) == 1  # current, not an orphan
    assert w.current_key((1, 5, 0)) > w.current_key((2, 4, 99))


def test_alarm_follows_the_deadline_within_its_bounds() -> None:
    cfg = w.Config()
    assert w.alarm_seconds(cfg, 1060.0, 1000.0) == 75
    assert w.alarm_seconds(cfg, 900.0, 1000.0) == 1
    assert w.alarm_seconds(cfg, 99999.0, 1000.0) == 600


def test_two_entries_listing_this_helper_run_pam_u2f(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, 9, cancelled=True)
    entry(cfg, 10, cancelled=True)
    assert run_waiter(cfg) == 1


def test_waits_while_waiting_then_obeys_turn(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    path = entry(cfg)
    child = subprocess.Popen(waiter_child_argv(cfg))
    time.sleep(0.5)
    assert child.poll() is None  # still waiting
    data = json.loads(path.read_text())
    data["state"] = "turn"
    path.write_text(json.dumps(data))
    assert child.wait(timeout=5) == 1


def test_turn_with_a_cancel_requested_waits_then_skips_on_the_mark(
    fake: FakeSystem, tmp_path: Path
) -> None:
    """Live fix 3, round 1: the companion writes `cancel_requested` at once on any cancel, also
    after it wrote `turn`; the waiter holds pam_u2f back until the cancel is marked, then skips."""
    cfg = setup(fake, tmp_path)
    path = entry(cfg, state="turn", cancel_requested=True)
    child = subprocess.Popen(waiter_child_argv(cfg))
    time.sleep(0.5)
    assert child.poll() is None  # not the turn: pam_u2f held back
    data = json.loads(path.read_text())
    data["cancelled"] = True
    path.write_text(json.dumps(data))
    assert child.wait(timeout=5) == 0  # skip the modules that ask the user


def test_judge_turn_with_cancel_requested_is_wait_and_the_mark_is_skip() -> None:
    me = procs.stat(os.getpid())
    assert me is not None

    turn = w.Seen(
        pid=me.pid,
        pid_start=me.start,
        state="turn",
        cancelled=False,
        deadline=0.0,
        helpers=((HELPER, HELPER_START, 41),),
    )

    mine = (HELPER, HELPER_START)
    assert w.judge([turn], mine, "/proc")[0] == "turn"
    assert w.judge([replace(turn, cancel_requested=True)], mine, "/proc")[0] == "wait"
    assert (
        w.judge([replace(turn, cancel_requested=True, cancelled=True)], mine, "/proc")[
            0
        ]
        == "skip"
    )
    assert (
        w.judge([replace(turn, state="waiting", cancel_requested=True)], mine, "/proc")[
            0
        ]
        == "wait"
    )


@pytest.mark.parametrize(
    ("value", "valid", "requested"),
    [
        (None, True, False),
        (True, True, True),
        (False, True, False),
        (1, False, False),
        ("true", False, False),
    ],
)
def test_cancel_requested_must_be_a_bool_and_absent_is_false(
    value: object, valid: bool, requested: bool
) -> None:
    data: dict[str, object] = {
        "v": 2,
        "kind": "polkit",
        "pid": 1,
        "pid_start": 2,
        "state": "turn",
        "cancelled": False,
        "deadline": 0,
        "helpers": [],
    }
    if value is not None:
        data["cancel_requested"] = value
    seen = w.parse_entry(json.dumps(data).encode())
    assert (seen is not None) == valid
    if seen is not None:
        assert seen.cancel_requested is requested


def test_a_malformed_cancel_requested_falls_back(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn", cancel_requested=1)  # not a bool: not an entry at all
    assert run_waiter(cfg) == 1


def test_not_listed_falls_back_after_the_claim_wait(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, helpers=[])
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert 0.25 <= time.monotonic() - started < 3


def test_dead_companion_falls_back(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg)
    (fake.proc / str(COMPANION) / "stat").unlink()
    assert run_waiter(cfg) == 1


def test_vanished_entry_falls_back(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    path = entry(cfg)
    child = subprocess.Popen(waiter_child_argv(cfg))
    time.sleep(0.3)
    path.unlink()
    assert child.wait(timeout=5) == 1


@pytest.mark.parametrize(
    "pam", ["", "auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n"]
)
def test_pam_file_without_our_line_right_before_u2f_exits_one_at_once(
    fake: FakeSystem, tmp_path: Path, pam: str
) -> None:
    cfg = setup(fake, tmp_path, pam=pam)
    entry(cfg, cancelled=True)  # would skip: ignored
    assert run_waiter(cfg) == 1


def test_the_trial_service_needs_the_trial_unit_and_only_it(
    fake: FakeSystem, tmp_path: Path
) -> None:
    trial = CGROUP.replace("polkit-agent-helper@", "auth-turn-trial@")
    cfg = setup(fake, tmp_path, cgroup=trial)
    (tmp_path / "pam.d" / "auth-turn-trial").write_text(PAM_OK)
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 1  # polkit-1 never takes the trial unit
    assert run_waiter(replace(cfg, service="auth-turn-trial")) == 0
    cfg = setup(fake, tmp_path)  # and the trial never takes a helper
    assert run_waiter(replace(cfg, service="auth-turn-trial")) == 1


def test_uid_comes_from_the_cgroup_not_pam_user(
    fake: FakeSystem, tmp_path: Path
) -> None:
    me = pwd.getpwuid(UID).pw_name
    other = next(p.pw_name for p in pwd.getpwall() if p.pw_uid != UID)
    cfg = setup(
        fake, tmp_path, cgroup=CGROUP.replace(f"-{UID}.service", "-4242.service")
    )
    entry(cfg, cancelled=True)  # the user's list, but uid 4242's is read
    assert (
        run_waiter_child(cfg, env={"PAM_USER": me}) == 1
    )  # PAM_USER names the list's owner: ignored
    cfg = setup(fake, tmp_path)
    assert (
        run_waiter_child(cfg, env={"PAM_USER": other}) == 0
    )  # PAM_USER names someone else: ignored
    cfg = setup(
        fake, tmp_path, cgroup="0::/user.slice/user-1000.slice/session-2.scope\n"
    )
    assert run_waiter(cfg) == 1  # not a helper at all


@pytest.mark.parametrize(
    "damage", ["symlink-dir", "mode", "symlink-entry", "fifo", "big", "links", "many"]
)
def test_refusals_fall_back(fake: FakeSystem, tmp_path: Path, damage: str) -> None:
    cfg = setup(fake, tmp_path)
    turns = turns_dir(cfg)
    path = entry(cfg, cancelled=True)
    if damage == "symlink-dir":
        real = turns.parent.parent / "elsewhere"
        turns.parent.rename(real)
        turns.parent.symlink_to(real)
    elif damage == "mode":
        turns.chmod(0o755)
    elif damage == "symlink-entry":
        target = tmp_path / "t.json"
        path.rename(target)
        path.symlink_to(target)
    elif damage == "fifo":
        os.mkfifo(turns / "10.json")
    elif damage == "big":
        path.write_text(json.dumps({**json.loads(path.read_text()), "pad": "x" * 5000}))
    elif damage == "links":
        os.link(path, tmp_path / "hardlink")
    else:
        for i in range(w.MAX_ENTRIES + 1):
            (turns / f".junk-{i}").touch()
    assert run_waiter(cfg) == 1


def test_unrelated_names_and_other_versions_are_ignored(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path)
    (turns_dir(cfg) / ".seq").write_text("9")
    (turns_dir(cfg) / "3.json").write_text(
        json.dumps({"v": 1, "seq": 3, "kind": "ssh"})
    )
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 0


# ---- every other path is non-zero -----------------------------------------------------------


def test_sigalrm_keeps_its_default_action(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, deadline=time.time() - 14.5)  # alarm(deadline - now + 15) = 1 s
    assert run_waiter(cfg) == -signal.SIGALRM


def test_sigterm_and_sigkill_are_non_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg)
    # SIGKILL and SIGTERM cannot be caught: the status is the signal's death. SIGINT raises
    # KeyboardInterrupt in Python, which main() turns into exit 1. A waiter that exited 0 on any of
    # them fails these exact assertions (F24).
    expected = {
        signal.SIGTERM: -signal.SIGTERM,
        signal.SIGKILL: -signal.SIGKILL,
        signal.SIGINT: 1,
    }
    for sig, status in expected.items():
        child = subprocess.Popen(waiter_child_argv(cfg))
        time.sleep(0.4)
        assert child.poll() is None  # still waiting: not an early exit
        child.send_signal(sig)
        assert child.wait(timeout=5) == status
        assert status != 0


@pytest.mark.parametrize("bad", ["{", "[]", '{"v": 2, "kind": "polkit"}'])
def test_garbage_entries_never_exit_zero(
    fake: FakeSystem, tmp_path: Path, bad: str
) -> None:
    cfg = setup(fake, tmp_path)
    (turns_dir(cfg) / "9.json").write_text(bad)
    assert run_waiter(cfg) == 1


def test_an_exception_inside_decide_exits_one(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, cancelled=True)
    assert (
        run_waiter_child(cfg, extra="w.judge = None") == 1
    )  # judge() now raises TypeError


def test_exit_zero_is_one_line() -> None:
    source = (REPO / "lib/pam_waiter.py").read_text()
    assert source.count("os._exit(0)") == 1
    assert "sys.exit" not in source
    assert "signal.signal(" not in source  # no handler: SIGALRM kills


def test_the_entry_point_runs_main_and_falls_back_outside_a_helper(
    fake: FakeSystem, tmp_path: Path
) -> None:
    """bin/auth-turn-pam's path setup and import, with main() bound to a test Config (never
    Config.real(): that would read the real /etc/pam.d and log to the real journal)."""
    launcher = REPO / "bin/auth-turn-pam"
    cfg = setup(fake, tmp_path)
    entry(cfg, cancelled=True)
    assert (
        run_waiter_child(cfg, launcher=launcher) == 0
    )  # the launcher really runs main(cfg)
    cfg = setup(
        fake, tmp_path, cgroup="0::/user.slice/user-1000.slice/session-2.scope\n"
    )
    assert run_waiter_child(cfg, launcher=launcher) == 1  # not in a helper unit


# The launcher alone: the harness above puts lib/ on sys.path and imports pam_waiter before it runs
# bin/auth-turn-pam, so the launcher's own sys.path line is never what found the module there.
LAUNCHER_CHILD = (
    "import importlib.abc, importlib.machinery, os, runpy, sys, syslog\n"
    "def _trap(*_a, **_k):\n"
    f"    os._exit({SYSLOG_TRAP_EXIT})\n"
    "syslog.openlog = syslog.syslog = _trap\n"
    "assert 'pam_waiter' not in sys.modules\n"
    "sys.path[:0] = [sys.argv[1]]\n"  # a decoy pam_waiter first, no lib/ anywhere
    "class _Main(importlib.abc.MetaPathFinder):\n"
    "    def find_spec(self, name, path=None, target=None):\n"
    "        if name != 'pam_waiter':\n"
    "            return None\n"
    "        spec = importlib.machinery.PathFinder.find_spec(name, path)\n"
    "        run = spec.loader.exec_module\n"
    "        def exec_module(module):\n"
    "            run(module)\n"
    "            def main(cfg=None):\n"  # never Config.real(): report and stop
    "                sys.stdout.write(sys.modules['pam_waiter'].__file__)\n"
    "                sys.stdout.flush()\n"
    "                os._exit(0)\n"
    "            module.main = main\n"
    "        spec.loader.exec_module = exec_module\n"
    "        return spec\n"
    "sys.meta_path.insert(0, _Main())\n"
    "runpy.run_path(sys.argv[2], run_name='__main__')\n"
    "os._exit(4)\n"
)


def test_the_launcher_finds_its_own_modules_first(tmp_path: Path) -> None:
    """Final review 2: bin/auth-turn-pam puts its own ../lib in front of sys.path. In a child without
    lib/ on sys.path and with a decoy pam_waiter first, the module it runs is the launcher's (its
    main() replaced on import: no real config, syslog trapped)."""
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    (decoy / "pam_waiter.py").write_text("import os\nos._exit(3)\n")
    launcher = REPO / "bin/auth-turn-pam"
    argv = ["/usr/bin/python3", "-I", "-c", LAUNCHER_CHILD, str(decoy), str(launcher)]
    done = subprocess.run(
        argv, capture_output=True, text=True, timeout=10, check=False, cwd=tmp_path
    )
    assert done.returncode == 0, done.stderr
    assert (
        Path(done.stdout).resolve()
        == (launcher.resolve().parent.parent / "lib/pam_waiter.py").resolve()
    )


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("polkit-1", "polkit-1"),
        ("auth-turn-trial", "auth-turn-trial"),
        ("sshd", "polkit-1"),
        (None, "polkit-1"),
    ],
)
def test_config_real_reads_only_an_allowlisted_pam_service(
    monkeypatch: pytest.MonkeyPatch, service: str | None, expected: str
) -> None:
    if service is None:
        monkeypatch.delenv("PAM_SERVICE", raising=False)
    else:
        monkeypatch.setenv("PAM_SERVICE", service)
    assert w.Config.real() == w.Config(service=expected)


# ---- the safety check ----------------------------------------------------------------------


def test_a_lock_free_opener_of_another_uid_delays_the_release(
    fake: FakeSystem, tmp_path: Path
) -> None:
    cfg = setup(fake, tmp_path)
    node = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.process(8000, "fwupd", uid=0, fds={"9": node})
    entry(cfg, state="turn")
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert time.monotonic() - started >= 0.3  # held back up to safety_max
    (fake.proc / "8000" / "fd" / "9").unlink()
    fake.process(
        8001, "fwupd", uid=UID, fds={"9": node}
    )  # the user's own: the companion saw it
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert time.monotonic() - started < 0.3 + 0.25


# ---- isolation: no test run of the waiter reaches the real journal or /etc/pam.d -------------

RUNNERS = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "execv", "execve", "spawnv"}
)


def test_no_test_executes_the_waiter_entry_point_directly() -> None:
    """bin/auth-turn-pam runs Config.real(): syslog to the real journal and the real /etc/pam.d. A test
    runs the waiter only through conftest.run_waiter_child (a test Config, syslog trapped)."""
    import ast

    found: list[str] = []
    for path in sorted((REPO / "tests").glob("*.py")):
        source = path.read_text()
        found.extend(
            f"{path.name}:{node.lineno}"
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in RUNNERS
            and node.args
            and "auth-turn-pam" in (ast.get_source_segment(source, node.args[0]) or "")
        )
    found += [
        f"{p.name}:{n}"
        for p in sorted((REPO / "tests").glob("*.sh"))
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if "auth-turn-pam" in line
    ]
    assert found == []


def test_a_waiter_run_that_would_log_fails_the_test(
    fake: FakeSystem, tmp_path: Path
) -> None:
    """The harness's syslog trap: a run with logging on that reaches _log exits 99, never 0 or 1."""
    cfg = setup(fake, tmp_path, pam="")  # "the lines below ours are not a known shape"
    assert run_waiter(replace(cfg, log=True)) == SYSLOG_TRAP_EXIT
    assert run_waiter(cfg) == 1  # the same run with logging off


def test_every_test_config_has_logging_off(fake: FakeSystem, tmp_path: Path) -> None:
    assert setup(fake, tmp_path).log is False
    with pytest.raises(AssertionError, match=r"real /etc/pam\.d"):
        waiter_child_argv(replace(setup(fake, tmp_path), pam_dir="/etc/pam.d"))


# ---- descriptors and listing bounds ---------------------------------------------------------


def open_fds() -> set[str]:
    return {p.name for p in Path("/proc/self/fd").iterdir()}


@pytest.mark.parametrize("damage", ["missing", "symlink"])
def test_open_turns_closes_every_fd_when_turns_is_missing_or_refused(
    fake: FakeSystem, tmp_path: Path, damage: str
) -> None:
    cfg = setup(fake, tmp_path)
    turns = turns_dir(cfg)
    turns.rmdir()
    if damage == "symlink":
        (tmp_path / "elsewhere").mkdir(mode=0o700)
        turns.symlink_to(tmp_path / "elsewhere")
    before = open_fds()
    for _ in range(20):  # the poll loop retries every 0.1 s
        if damage == "missing":
            assert w.open_turns(cfg, UID) is None
        else:
            with pytest.raises(w.Refused):
                w.open_turns(cfg, UID)
    assert open_fds() == before


def test_listing_stops_after_max_entries_plus_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    turns = tmp_path / "turns"
    turns.mkdir()
    for i in range(w.MAX_ENTRIES * 4):
        (turns / f".junk-{i}").touch()
    pulled: list[str] = []
    real = os.scandir

    @contextlib.contextmanager
    def counting(fd: int) -> Generator[Iterator[os.DirEntry[str]]]:
        with real(fd) as it:

            def each() -> Iterator[os.DirEntry[str]]:
                for d in it:
                    pulled.append(d.name)
                    yield d

            yield each()

    monkeypatch.setattr(w.os, "scandir", counting)
    fd = os.open(turns, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(w.Refused, match="too many names"):
            w.read_entries(fd, UID)
    finally:
        os.close(fd)
    assert len(pulled) == w.MAX_ENTRIES + 1
