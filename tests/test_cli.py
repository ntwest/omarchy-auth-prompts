"""auth-turn CLI: register, mark, wait, release, list, self-test (run as a program, in test mode)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from test_keyuse import UNIT, World

from authprompts.cli import auth_turn_cli
from authprompts.turns import turns

if TYPE_CHECKING:
    import pytest
    from conftest import FakeSystem

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BIN), *args], capture_output=True, text=True, check=False, timeout=30
    )


def test_register_list_mark_wait_release(tmp_path: Path) -> None:
    seq = run(
        "register",
        "--kind",
        "pkexec",
        "--pid",
        str(os.getpid()),
        "--label",
        "pkexec true",
    ).stdout.strip()
    assert seq.isdigit()
    assert (
        tmp_path / "rt/turns" / f"{seq}.json"
    ).exists()  # the test runtime, not /run/user
    listed = json.loads(run("list", "--json").stdout)
    assert [e["seq"] for e in listed["entries"]] == [int(seq)]
    assert (listed["polkit_busy"], listed["externals"]) == (False, [])
    assert run("mark", seq, "--state", "active").returncode == 0
    assert run("wait", seq, "--timeout", "1").returncode == 0
    assert run("release", seq).returncode == 0
    assert json.loads(run("list", "--json").stdout)["entries"] == []
    assert run("wait", seq, "--timeout", "1").returncode == 1  # gone


def test_wait_times_out_behind_another(tmp_path: Path) -> None:
    pid = str(os.getpid())
    run("register", "--kind", "ssh", "--pid", pid, "--label", "root@h")
    seq = run(
        "register", "--kind", "pkexec", "--pid", pid, "--label", "pkexec true"
    ).stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert "waiting for another authentication to finish: root@h" in done.stderr
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert logged["kind"] == "pkexec-turn-timeout"


def test_version_self_test_and_usage() -> None:
    assert run("--version").stdout == "dev\n"
    done = run("self-test")
    assert (done.returncode, done.stdout) == (0, "ok\n")
    assert run().returncode == 2
    assert run("frobnicate").returncode == 2


def test_ssh_gate_outside_ssh_exits_one_at_once() -> None:
    done = run("ssh-gate", "a@b", "b", "22")
    assert (done.returncode, done.stdout, done.stderr) == (1, "", "")


def test_list_by_place_with_polkit_entries(tmp_path: Path) -> None:
    tl = turns.TurnList()
    s = tl.register(
        "ssh", os.getpid(), "ntw@office-tower-omarchy", "claude (pid 4711) in foot"
    )
    tl.update(s["seq"], state="active")
    tl.register_polkit(
        os.getpid(),
        "Authorize running '/usr/bin/true'",
        "",
        agent=(1, 1),
        token="auth-1",
        limit=60,
    )
    out = run("list").stdout.splitlines()
    assert out == [
        "1 ssh    active   SSH login to ntw@office-tower-omarchy — claude (pid 4711) in foot",
        "2 polkit waiting  Authorize running '/usr/bin/true'",
    ]


def test_wait_names_the_polkit_request_it_waits_for(tmp_path: Path) -> None:
    tl = turns.TurnList()
    tl.register_polkit(
        os.getpid(),
        "Authorize running '/usr/bin/true'",
        "",
        agent=(1, 1),
        token="auth-1",
        limit=60,
    )
    seq = run(
        "register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x"
    ).stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert (
        "waiting for another authentication to finish: Authorize running '/usr/bin/true'"
        in done.stderr
    )


def test_wait_can_be_cancelled_without_a_notification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = tmp_path / "notify.log"
    (tmp_path / "notify").write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\necho 12\n'
    )
    (tmp_path / "notify").chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
    tl = turns.TurnList()
    tl.register("ssh", os.getpid(), "root@h", "claude (pid 1)")
    seq = run(
        "register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x"
    ).stdout.strip()
    waiter = subprocess.Popen(
        [str(BIN), "wait", seq, "--timeout", "30"], stderr=subprocess.PIPE, text=True
    )
    entry = next(entry for entry in tl.snapshot() if entry["seq"] == int(seq))
    start = str(entry["pid_start"])
    assert run("cancel", "--seq", seq, "--start", start).returncode == 0
    assert waiter.wait(timeout=10) == 130
    assert not sent.exists()
    assert waiter.stderr is not None
    assert "pkexec-queued: cancelled" in waiter.stderr.read()  # the cancel path ran
    log = tmp_path / "state/events.log"
    assert "pkexec-turn-timeout" not in (
        log.read_text() if log.exists() else ""
    )  # and logged no timeout
    assert (
        json.loads(run("list", "--json").stdout)["entries"][0]["label"] == "root@h"
    )  # the cancelled entry is gone


def test_list_shows_externals_and_unlisted_helper(
    fake: FakeSystem, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = World(fake, tmp_path)
    world.proc(os.getpid(), "auth-turn", start=50)
    world.proc(20, "brave", open_key=True)
    world.proc(
        70,
        "polkit-agent-helper-1",
        uid=0,
        start=60,
        cgroup=UNIT.format(nr=41, uid=1000),
    )
    tl = turns.TurnList()
    assert auth_turn_cli.list_turns(tl, as_json=True) == 0
    shown = json.loads(capsys.readouterr().out)
    ext = shown["externals"][0]
    assert (ext["name"], ext["long"], ext["use"], ext["pid"]) == (
        "Brave",
        "Brave (brave, pid 20)",
        "open",
        20,
    )
    assert shown["polkit_busy"] is True
    assert auth_turn_cli.list_turns(tl, as_json=False) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "  key    Brave (brave, pid 20) — has the key open, not queued"
    assert lines[-1].startswith(
        "  key    a polkit request (polkit-agent-he, pid 70) — not queued"
    )


def test_wait_holds_for_an_outside_key_user_and_an_unlisted_helper(
    fake: FakeSystem,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notify = (
        tmp_path / "notify"
    )  # a stub: the waiting notification never reaches the desktop
    notify.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" >> {tmp_path / "notify.log"}\necho 12\n'
    )
    notify.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(notify))
    world = World(fake, tmp_path)
    world.proc(os.getpid(), "auth-turn", start=50)
    world.proc(20, "brave", open_key=True)
    tl = turns.TurnList()
    seq = tl.register("pkexec", os.getpid(), "pkexec x", "")["seq"]
    assert auth_turn_cli.main(["wait", str(seq), "--timeout", "0.3"]) == 75
    assert (
        "pkexec-queued: waiting: security key in use by Brave (Ctrl-C to cancel)"
        in capsys.readouterr().err
    )
    shutil.rmtree(fake.proc / "20")  # Brave exits
    world.proc(
        70,
        "polkit-agent-helper-1",
        uid=0,
        start=60,
        cgroup=UNIT.format(nr=41, uid=1000),
    )
    seq = tl.register("pkexec", os.getpid(), "pkexec y", "")["seq"]
    assert auth_turn_cli.main(["wait", str(seq), "--timeout", "0.3"]) == 75
    assert "a polkit request" in capsys.readouterr().err


def test_no_type_checker_suppressions() -> None:
    """Global constraint: no type-checker suppression comment (type or pyright ignore) anywhere."""
    repo = BIN.parent.parent
    sources = [
        *repo.glob("*.py"),
        *(
            p
            for d in ("lib", "tests", "tools", "polkit-dialog", "ssh-askpass")
            for p in (repo / d).rglob("*.py")
        ),
        *(repo / "bin").iterdir(),
    ]
    marks = ("type" + ": ignore", "pyright" + ": ignore")
    found = [
        f"{p.relative_to(repo)}:{n}"
        for p in sources
        if p.is_file()
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1)
        if any(m in line for m in marks)
    ]
    assert found == []


def test_pam_settings_says_what_the_helpers_would_do(
    fake: FakeSystem,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Spec v2.4-v2.6 (review M3): the order and the PIN, whether each helper would change them (its
    own rules, its action installed), and the plugged-in key's PIN. The plugin never starts pkexec
    otherwise."""
    import pam_edit
    import system_apply
    from conftest import (
        ASUS_POLKIT,
        ASUS_SYSTEM_AUTH,
        FIDO2_AFTER_FINGERPRINT,
        FIDO2_ONLY,
        FINGERPRINT_AND_FIDO2,
        FINGERPRINT_ONLY,
        OMARCHY_U2F,
        omarchy_setup_fido2,
    )

    from authprompts.turns import keys

    pam, root = tmp_path / "polkit-1", tmp_path / "root"
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", str(root))
    nothing = {"keyPin": "unknown", "keyPlug": ""}

    def said(text: str) -> dict[str, object]:
        pam.write_text(text)
        assert auth_turn_cli.main(["pam-settings"]) == 0
        data: dict[str, object] = json.loads(capsys.readouterr().out)
        return data

    def install_action(action: str) -> None:
        policy = root / system_apply.policy_path(action)
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(system_apply.policy_text(action))
        helper = root / system_apply.ACTIONS[action][0].lstrip("/")
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text("")

    both = pam_edit.insert(FINGERPRINT_AND_FIDO2)
    assert said(both) == {
        "order": "finger-first",
        "orderReady": False,
        "pin": "off",
        "pinOnReady": False,
        "pinOffReady": False,
        **nothing,
    }  # no action installed
    install_action(system_apply.APPLY_ACTION)
    assert said(both) == {
        "order": "finger-first",
        "orderReady": True,
        "pin": "off",
        "pinOnReady": True,
        "pinOffReady": False,
        **nothing,
    }
    assert said(pam_edit.insert(FIDO2_AFTER_FINGERPRINT))["order"] == "key-first"
    fido2 = pam_edit.insert(FIDO2_ONLY)  # the PIN without an order
    assert said(fido2) == {
        "order": None,
        "orderReady": False,
        "pin": "off",
        "pinOnReady": True,
        "pinOffReady": False,
        **nothing,
    }
    install_action(system_apply.PIN_OFF_ACTION)
    on = fido2.replace(OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
    assert said(on) == {
        "order": None,
        "orderReady": False,
        "pin": "required",
        "pinOnReady": False,
        "pinOffReady": True,
        **nothing,
    }
    asus = pam_edit.insert(ASUS_POLKIT, ASUS_SYSTEM_AUTH)
    pam.with_name("system-auth").write_text(ASUS_SYSTEM_AUTH)
    assert said(asus) == {
        "order": None,
        "orderReady": False,
        "pin": "off",
        "pinOnReady": True,
        "pinOffReady": False,
        **nothing,
    }
    pam.with_name("system-auth").write_text(ASUS_SYSTEM_AUTH + "@include common-auth\n")
    assert said(asus) == {
        "order": None,
        "orderReady": False,
        "pin": None,
        "pinOnReady": False,
        "pinOffReady": False,
        **nothing,
    }
    pam.with_name("system-auth").unlink()
    assert said(FINGERPRINT_ONLY)["pin"] is None
    # the review's case: FIDO2 set up over a fingerprint-only install: the helper would refuse both
    late = said(omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY)))
    assert (late["order"], late["orderReady"], late["pinOnReady"]) == (
        "key-first",
        False,
        False,
    )
    node = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]), usb=(3, 7))
    identity = keys.plug_identity(str(node))
    assert identity is not None
    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=False))
    assert (said(fido2)["keyPin"], said(fido2)["keyPlug"]) == ("unset", identity[1])
    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=True))
    assert said(fido2)["keyPin"] == "set"
