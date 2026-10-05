"""askpass: prompt classification, trusted context, payload hygiene, the FIFO round trip."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import askpass
import pytest
import turns

if TYPE_CHECKING:
    from conftest import FakeSystem

BIN = Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"
CTX: askpass.Context = {"label": "root@h", "verified": True, "pinRetries": 8, "keyCount": 1}

# A stand-in for omarchy-shell: logs every call; on "summon" with a reply FIFO, answers $ANSWER.
SHELL_STUB = """#!/usr/bin/python3 -I
import json, os, sys, threading, time
with open(os.environ["STUB_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[2] == "summon":
    reply = json.loads(sys.argv[4]).get("reply", "")
    if reply and os.fork() == 0:
        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 1)
        os.dup2(null, 2)  # let the caller see the summon return at once, as the real shell does
        time.sleep(0.2)
        with open(reply, "w") as fifo:
            fifo.write(os.environ["ANSWER"] + "\\n")
        os._exit(0)
print("ok")
"""


@pytest.fixture
def shell_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    stub = tmp_path / "omarchy-shell"
    stub.write_text(SHELL_STUB)
    stub.chmod(0o755)
    log = tmp_path / "shell.log"
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(stub))
    monkeypatch.setenv("STUB_LOG", str(log))
    return log


def unverified() -> askpass.Context:
    return {"label": "h", "verified": False, "pinRetries": -1, "keyCount": 1}


def test_classify() -> None:
    c = askpass.classify
    assert c("Enter PIN for ED25519-SK key /home/ntw/.ssh/id_ed25519_sk_yk2: ", "") == "pin"
    assert c("Enter PIN for ECDSA-SK key /k: ", "") == "pin"
    assert c("(root@evil) Enter PIN for ED25519-SK key x: ", "") == "server"
    assert c("(root@host) Password: ", "") == "server"
    assert c("Please enter your PIN to continue", "") == "text"
    assert c("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", "") == "text"
    assert c("Confirm user presence for key ED25519-SK SHA256:x", "none") == "touch"
    assert c("Allow use of key?", "confirm") == "confirm"


def test_context_trusts_only_the_parent_ssh_entry(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.process(700, "ssh", start_ticks=42)
    fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
    monkeypatch.setenv("SSH_ASKPASS_LABEL", "spoofed@elsewhere")
    assert askpass.context() == {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": 1}
    tl = turns.TurnList()
    e = tl.register("ssh", 700, "root@office-tower-omarchy", "claude (pid 1)")
    tl.update(e["seq"], pin_retries=3)
    assert askpass.context() == {"label": "root@office-tower-omarchy", "verified": True, "pinRetries": 3, "keyCount": 1}
    fake.hidraw("hidraw3", bytes([0x06, 0xD0, 0xF1]))
    assert askpass.context()["pinRetries"] == -1           # two keys: whose tries?
    fake.process(700, "ssh", start_ticks=43)                # pid reused by another ssh
    assert askpass.context()["verified"] is False


def test_payload_cleans_and_marks_server_prompts() -> None:
    data = json.loads(askpass.payload("server", "(root@h) PIN:\n\N{RIGHT-TO-LEFT OVERRIDE}x", CTX, "/r"))
    assert (data["mode"], data["serverPrompt"], data["reply"]) == ("text", True, "/r")
    assert data["prompt"] == "(root@h) PIN: x"
    assert json.loads(askpass.payload("pin", "Enter PIN for ED25519-SK key k: ", CTX))["pinRetries"] == 8


def test_round_trip_through_the_fifo(shell_stub: Path, monkeypatch: pytest.MonkeyPatch,
                                     tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ANSWER", "OK:1234")
    monkeypatch.setattr(askpass, "context", unverified)
    assert askpass.main(["Enter PIN for ED25519-SK key k: "]) == 0
    assert capsys.readouterr().out == "1234\n"
    assert list((tmp_path / "rt/ssh-askpass").iterdir()) == []      # the FIFO is gone
    [call] = [json.loads(line) for line in shell_stub.read_text().splitlines()]
    assert call[:3] == ["shell", "summon", "ntw.ssh-askpass"]
    assert json.loads(call[3])["reply"].startswith(str(tmp_path / "rt/ssh-askpass/r."))


def test_cancel_returns_one(shell_stub: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ANSWER", "CANCEL")
    monkeypatch.setattr(askpass, "context", unverified)
    assert askpass.main(["(root@h) Password: "]) == 1
    assert capsys.readouterr().out == ""


def test_no_shell_in_test_mode_without_a_stub(tmp_path: Path) -> None:
    assert askpass.main(["Enter PIN for ED25519-SK key k: "]) == 1
    assert list((tmp_path / "rt/ssh-askpass").iterdir()) == []


def test_confirm_is_refused() -> None:
    env = {**os.environ, "SSH_ASKPASS_PROMPT": "confirm"}
    done = subprocess.run([str(BIN), "Allow use of key?"], capture_output=True, text=True, env=env, check=False)
    assert done.returncode == 1


def test_entry_point_version() -> None:
    assert subprocess.run([str(BIN), "--version"], capture_output=True, text=True, check=True).stdout == "dev\n"
