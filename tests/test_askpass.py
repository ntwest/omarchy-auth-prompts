"""askpass: prompt classification, trusted context, payload hygiene, the FIFO round trip."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import askpass
import procs
import pytest
import turns
from test_sshkey import ED25519_SK, write_sk

if TYPE_CHECKING:
    from conftest import FakeSystem

BIN = Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"
CTX: askpass.Context = {
    "label": "root@h",
    "verified": True,
    "pinRetries": 8,
    "keyCount": 1,
    "bio": False,
    "uvRetries": -1,
    "requestingProcess": None,
}
SHELL_QML = (
    Path(__file__).resolve().parent.parent / "ssh-askpass/plugin/shell.qml"
).read_text()

# A stand-in for omarchy-shell: logs every call; on "summon" with a reply FIFO, answers $ANSWER
# (nothing when unset; $ANSWER_TAIL splits the answer in two writes; $SUMMON_DELAY slows the
# summon; $SUMMON_FAIL makes it fail). A ["done"] line marks the summon returning.
SHELL_STUB = """#!/usr/bin/python3 -I
import json, os, sys, time
def log(entry):
    with open(os.environ["STUB_LOG"], "a") as fh:
        fh.write(json.dumps(entry) + "\\n")
log(sys.argv[1:])
if sys.argv[2] == "summon":
    reply = json.loads(sys.argv[4]).get("reply", "")
    time.sleep(float(os.environ.get("SUMMON_DELAY", "0")))
    log(["done"])
    if os.environ.get("SUMMON_FAIL"):
        sys.exit(0)
    if reply and os.environ.get("ANSWER") and os.fork() == 0:
        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 1)
        os.dup2(null, 2)  # let the caller see the summon return at once, as the real shell does
        time.sleep(0.2)
        with open(reply, "w") as fifo:
            tail = os.environ.get("ANSWER_TAIL")
            if tail is None:
                fifo.write(os.environ["ANSWER"] + "\\n")
            else:
                fifo.write(os.environ["ANSWER"])
                fifo.flush()
                time.sleep(0.5)
                fifo.write(tail)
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
    return {
        "label": "h",
        "verified": False,
        "pinRetries": -1,
        "keyCount": 1,
        "bio": False,
        "uvRetries": -1,
        "requestingProcess": None,
    }


def test_classify() -> None:
    c = askpass.classify
    assert (
        c("Enter PIN for ED25519-SK key /home/ntw/.ssh/id_ed25519_sk_yk2: ", "")
        == "pin"
    )
    assert c("Enter PIN for ECDSA-SK key /k: ", "") == "pin"
    assert c("(root@evil) Enter PIN for ED25519-SK key x: ", "") == "server"
    assert c("(root@host) Password: ", "") == "server"
    assert c("Please enter your PIN to continue", "") == "text"
    assert (
        c("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", "")
        == "text"
    )
    assert c("Confirm user presence for key ED25519-SK SHA256:x", "none") == "touch"
    assert c("Allow use of key?", "confirm") == "confirm"


def test_context_trusts_only_the_parent_ssh_entry(
    fake: FakeSystem, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.process(700, "ssh", start_ticks=42)
    fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
    monkeypatch.setenv("SSH_ASKPASS_LABEL", "spoofed@elsewhere")
    assert askpass.context() == {
        "label": "unverified host",
        "verified": False,
        "pinRetries": -1,
        "keyCount": 1,
        "bio": False,
        "uvRetries": -1,
        "requestingProcess": None,
    }
    tl = turns.TurnList()
    e = tl.register("ssh", 700, "root@office-tower-omarchy", "claude (pid 1)")
    tl.update(e["seq"], pin_retries=3)
    assert askpass.context() == {
        "label": "root@office-tower-omarchy",
        "verified": True,
        "pinRetries": 3,
        "keyCount": 1,
        "bio": False,
        "uvRetries": -1,
        "requestingMachine": "",
        "seatDetails": "",
        "outerJob": "",
        "turnIdentity": (700, 42),
        "requestingProcess": {
            "pid": 700,
            "start": 42,
            "program": "ssh",
            "requester": "claude (pid 1)",
            "source": "local process",
        },
    }
    tl.update(e["seq"], bio=True, uv_retries=2)
    assert (askpass.context()["bio"], askpass.context()["uvRetries"]) == (True, 2)
    fake.hidraw("hidraw3", bytes([0x06, 0xD0, 0xF1]))
    assert askpass.context()["pinRetries"] == -1  # two keys: whose tries?
    assert (askpass.context()["bio"], askpass.context()["uvRetries"]) == (False, -1)
    fake.process(700, "ssh", start_ticks=43)  # pid reused by another ssh
    assert askpass.context()["verified"] is False
    assert askpass.context()["requestingProcess"] is None


def test_context_relays_snapshotted_agent_context(fake: FakeSystem) -> None:
    fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.process(
        700,
        "ssh",
        start_ticks=42,
        env={"OMARCHY_AUTH_AGENT_CONTEXT": '{"agent":"Codex","reason":"review"}'},
    )
    fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
    turns.TurnList().register("ssh", 700, "ntw@host", "codex")
    assert askpass.context()["requestingProcess"] == {
        "pid": 700,
        "start": 42,
        "program": "ssh",
        "requester": "codex",
        "source": "local process",
        "agentContext": {"agent": "Codex", "reason": "review"},
    }


def test_seat_context_labels_remote_job_details_as_reported() -> None:
    from seat_context import PromptContext
    from seat_request_details import RemoteRequestDetails

    value = PromptContext(
        "a" * 32,
        "b" * 32,
        123,
        456,
        "Main",
        "Laptop",
        "ntw",
        "Main",
        "Owner key",
        "copy",
        time.monotonic() + 60,
        1,
        RemoteRequestDetails(
            321,
            654,
            "ssh-seat-remote",
            {"agent": "Codex", "reason": "verify"},
        ).encode(),
    )
    assert askpass.seat_context(value)["requestingProcess"] == {
        "pid": 321,
        "start": 654,
        "program": "ssh-seat-remote",
        "requester": "Laptop",
        "source": "remote job reported by Laptop",
        "reportedBy": "Laptop",
        "agentContext": {"agent": "Codex", "reason": "verify"},
    }


def test_seat_context_keeps_agent_context_without_a_remote_process() -> None:
    from seat_context import PromptContext
    from seat_request_details import RemoteRequestDetails

    value = PromptContext(
        "a" * 32,
        "b" * 32,
        123,
        456,
        "Main",
        "Laptop",
        "ntw",
        "Main",
        "Owner key",
        "copy",
        time.monotonic() + 60,
        1,
        RemoteRequestDetails(agent_context={"agent": "Codex"}).encode(),
    )
    assert askpass.seat_context(value)["requestingProcess"] == {
        "agentContext": {"agent": "Codex"}
    }


def test_payload_cleans_and_marks_server_prompts() -> None:
    data = json.loads(
        askpass.payload(
            "server", "(root@h) PIN:\n\N{RIGHT-TO-LEFT OVERRIDE}x", CTX, "/r"
        )
    )
    assert (data["mode"], data["serverPrompt"], data["reply"]) == ("text", True, "/r")
    assert data["prompt"] == "(root@h) PIN:\nx"
    assert data["requestingProcess"] is None
    assert (
        json.loads(askpass.payload("pin", "Enter PIN for ED25519-SK key k: ", CTX))[
            "pinRetries"
        ]
        == 8
    )


def test_payload_carries_the_fingerprint_facts() -> None:
    ctx: askpass.Context = {**CTX, "bio": True, "uvRetries": 2}
    data = json.loads(
        askpass.payload("touch", "Confirm user presence for key ED25519-SK x", ctx)
    )
    assert (data["bio"], data["uvRetries"]) == (True, 2)


def test_the_card_reads_the_fingerprint_facts_and_words_the_touch_view() -> None:
    """QML runs only in the live shell: pin the wiring of spec v2.2's SSH card."""
    assert "bio = p.bio === true" in SHELL_QML
    assert "AskpassModel.keyHint(waiting, keyCount, bio)" in SHELL_QML
    assert (
        "AskpassModel.fingerNote(bio && touchMode ? uvRetries : -1, keyCount)"
        in SHELL_QML
    )
    assert "finger: fingerNoteShown ? fingerInfo : null" in SHELL_QML


HOST_KEY = (
    "The authenticity of host 'office-tower-omarchy (100.64.0.7)' can't be established.\r\n"
    "ED25519 key fingerprint is SHA256:Xq3yN0m0eL3lF6vQwJ1c5p8Tg2kR7sD9aB4hU0iZ1oE.\n"
    "This key is not known by any other names.\n\n"
    "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
)


def test_payload_keeps_the_lines_of_a_host_key_question() -> None:
    lines = json.loads(askpass.payload("text", HOST_KEY, CTX, "/r"))["prompt"].split(
        "\n"
    )
    assert len(lines) == 4
    assert (
        lines[1]
        == "ED25519 key fingerprint is SHA256:Xq3yN0m0eL3lF6vQwJ1c5p8Tg2kR7sD9aB4hU0iZ1oE."
    )
    assert (
        lines[3]
        == "Are you sure you want to continue connecting (yes/no/[fingerprint])?"
    )


def test_payload_bounds_lines_and_total_length() -> None:
    prompt = "\n".join(f"line {i} " + "x" * 400 for i in range(20))
    shown = json.loads(askpass.payload("text", prompt, CTX))["prompt"]
    lines = shown.split("\n")
    assert len(lines) <= askpass.PROMPT_LINES
    assert all(len(line) <= askpass.PROMPT_LINE for line in lines)
    assert lines[-1].startswith("line 19 ")  # the question (last line) is kept


def test_next_step_after_a_pin_follows_the_key_files_touch_flag(tmp_path: Path) -> None:
    touch = write_sk(tmp_path / "touch", ED25519_SK, 0x05)
    no_touch = write_sk(tmp_path / "pin_only", ED25519_SK, 0x04)
    locked = write_sk(tmp_path / "locked", ED25519_SK, 0x04, cipher="aes256-ctr")
    assert askpass.next_step(f"Enter PIN for ED25519-SK key {touch}: ") == "touch"
    assert askpass.next_step(f"Enter PIN for ED25519-SK key {no_touch}: ") == "none"
    # flag unreadable (encrypted file, missing file): ssh's own touch notice decides
    assert askpass.next_step(f"Enter PIN for ED25519-SK key {locked}: ") == "maybe"
    assert (
        askpass.next_step(f"Enter PIN for ECDSA-SK key {tmp_path / 'absent'}: ")
        == "maybe"
    )


def test_next_step_after_a_passphrase_follows_the_key_type(tmp_path: Path) -> None:
    sk = write_sk(tmp_path / "sk", ED25519_SK, 0x05, cipher="aes256-ctr")
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "pw",
            "-C",
            "",
            "-f",
            str(tmp_path / "plain"),
        ],
        check=True,
        stdin=subprocess.DEVNULL,
    )
    assert askpass.next_step(f"Enter passphrase for key '{sk}': ") == "wait"
    assert (
        askpass.next_step(f"Enter passphrase for key '{tmp_path / 'plain'}': ")
        == "none"
    )
    assert (
        askpass.next_step(f"Enter passphrase for key '{tmp_path / 'absent'}': ")
        == "none"
    )


def test_next_step_is_none_for_other_prompts() -> None:
    assert askpass.next_step(HOST_KEY) == "none"
    assert askpass.next_step("(root@h) Password: ") == "none"
    assert json.loads(askpass.payload("text", "Password: ", CTX))["next"] == "none"
    assert (
        json.loads(
            askpass.payload("server", "(root@h) Enter PIN for ED25519-SK key k: ", CTX)
        )["next"]
        == "none"
    )


def _my_marker() -> Path:
    me = procs.stat(os.getpid())
    assert me is not None
    return askpass.pin_marker(me.pid, me.start)


def test_a_pin_answer_leaves_a_marker_for_its_ssh(
    shell_stub: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANSWER", "OK:1234")
    proc = spawn(PIN, STUB_LOG=str(shell_stub))
    assert proc.communicate(timeout=10)[0] == "1234\n"
    assert _my_marker().exists()


def test_a_pin_answer_clears_stale_markers(
    shell_stub: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stale = askpass.pin_marker(1, 1)
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.touch()
    old = time.time() - 60
    os.utime(stale, (old, old))
    monkeypatch.setenv("ANSWER", "OK:1234")
    proc = spawn(PIN, STUB_LOG=str(shell_stub))
    assert proc.communicate(timeout=10)[0] == "1234\n"
    assert not stale.exists()
    assert _my_marker().exists()


def test_the_touch_right_after_a_pin_shows_without_the_delay(shell_stub: Path) -> None:
    marker = _my_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    proc = spawn(
        "Confirm user presence",
        SSH_ASKPASS_PROMPT="none",
        STUB_LOG=str(shell_stub),
        OMARCHY_AUTH_ASKPASS_TOUCH_DELAY="5",
    )
    wait_for(lambda: len(calls(shell_stub)) >= 1, "summon without the delay", timeout=2)
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0
    assert not marker.exists()


def test_a_stale_marker_keeps_the_delay(shell_stub: Path) -> None:
    marker = _my_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()
    old = time.time() - 60
    os.utime(marker, (old, old))
    proc = spawn(
        "Confirm user presence",
        SSH_ASKPASS_PROMPT="none",
        STUB_LOG=str(shell_stub),
        OMARCHY_AUTH_ASKPASS_TOUCH_DELAY="5",
    )
    time.sleep(1)
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0
    assert calls(shell_stub) == []


GIT_USER = "Username for 'https://github.com': "


@pytest.mark.parametrize(
    ("parent", "prompt", "clear"),
    [
        ("git-remote-http", GIT_USER, True),
        ("git-remote-http", "Password for 'https://u@github.com': ", False),
        ("git-remote-http", "Username for 'a' x: ", False),
        ("ssh", GIT_USER, False),
        ("bash", GIT_USER, False),
    ],
)
def test_payload_clear_only_for_a_git_username_prompt(
    fake: FakeSystem, parent: str, prompt: str, clear: bool
) -> None:
    fake.process(700, parent)
    fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
    mode = askpass.classify(prompt, "")
    data = json.loads(
        askpass.payload(mode, prompt, CTX, "/r", clear=askpass.clear_echo(prompt, mode))
    )
    assert data["clear"] is clear


@pytest.mark.parametrize(
    ("parent", "prompt", "kind", "label"),
    [
        ("git-remote-http", GIT_USER, "git", "github.com"),
        (
            "git-remote-http",
            "Password for 'https://ntw@github.com': ",
            "git",
            "ntw@github.com",
        ),
        ("git-remote-http", "Enter PIN for ED25519-SK key k: ", "ssh", "unverified"),
        ("bash", GIT_USER, "ssh", "unverified"),
        ("ssh", GIT_USER, "ssh", "unverified"),
    ],
)
def test_payload_names_git_only_for_gits_own_prompt(
    fake: FakeSystem, parent: str, prompt: str, kind: str, label: str
) -> None:
    fake.process(700, parent)
    fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
    data = json.loads(
        askpass.payload(askpass.classify(prompt, ""), prompt, unverified(), "/r")
    )
    assert data["kind"] == kind
    assert (data["label"] if kind == "git" else "unverified") == label
    assert data["verified"] is False


def test_round_trip_through_the_fifo(
    shell_stub: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ANSWER", "OK:1234")
    monkeypatch.setattr(askpass, "context", unverified)
    assert askpass.main(["Enter PIN for ED25519-SK key k: "]) == 0
    assert capsys.readouterr().out == "1234\n"
    assert list((tmp_path / "rt/ssh-askpass").glob("r.*")) == []  # the FIFO is gone
    [call] = [c for c in calls(shell_stub) if c != ["done"]]
    assert call[:3] == ["shell", "summon", "ntw.ssh-askpass"]
    assert json.loads(call[3])["reply"].startswith(str(tmp_path / "rt/ssh-askpass/r."))


def test_cancel_returns_one(
    shell_stub: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ANSWER", "CANCEL")
    monkeypatch.setattr(askpass, "context", unverified)
    assert askpass.main(["(root@h) Password: "]) == 1
    assert capsys.readouterr().out == ""


def test_no_shell_in_test_mode_without_a_stub(tmp_path: Path) -> None:
    assert askpass.main(["Enter PIN for ED25519-SK key k: "]) == 1
    assert [
        path
        for path in (tmp_path / "rt/ssh-askpass").iterdir()
        if path.name != ".nobackup"
    ] == []


def test_confirm_is_refused() -> None:
    env = {**os.environ, "SSH_ASKPASS_PROMPT": "confirm"}
    done = subprocess.run(
        [str(BIN), "Allow use of key?"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert done.returncode == 1


def test_entry_point_version() -> None:
    assert (
        subprocess.run(
            [str(BIN), "--version"], capture_output=True, text=True, check=True
        ).stdout
        == "dev\n"
    )


def calls(log: Path) -> list[list[str]]:
    return (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )


def spawn(*args: str, **env: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [str(BIN), *args],
        stdout=subprocess.PIPE,
        text=True,
        env={**os.environ, "OMARCHY_AUTH_ASKPASS_REPLY": "1.5", **env},
    )


def wait_for(cond: object, what: str, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if callable(cond) and cond():
            return
        time.sleep(0.02)
    raise AssertionError(what)


PIN = "Enter PIN for ED25519-SK key k: "


def test_sigterm_in_pin_mode_hides_and_removes_the_fifo(
    shell_stub: Path, tmp_path: Path
) -> None:
    proc = spawn(PIN, STUB_LOG=str(shell_stub))
    d = tmp_path / "rt/ssh-askpass"
    wait_for(lambda: ["done"] in calls(shell_stub), "summon returned")
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    [fifo] = [path for path in d.iterdir() if path.name != ".nobackup"]
    assert stat.S_IMODE(fifo.stat().st_mode) == 0o600
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 1
    assert [path for path in d.iterdir() if path.name != ".nobackup"] == []
    assert calls(shell_stub)[-1][:3] == ["shell", "hide", "ntw.ssh-askpass"]


def test_a_pin_prompt_for_a_touch_only_key_is_refused_without_a_card(
    shell_stub: Path, tmp_path: Path
) -> None:
    # ssh asks for a PIN after a touch-only key's signature fails (the touch timed out): the key
    # needs no PIN, so a PIN card would only lead to another touch request
    key = write_sk(tmp_path / "id_touch", ED25519_SK, 0x01)
    proc = spawn(f"Enter PIN for ED25519-SK key {key}: ", STUB_LOG=str(shell_stub))
    out, _ = proc.communicate(timeout=10)
    assert proc.returncode == 1
    assert out == ""
    assert calls(shell_stub) == []


def test_a_pin_prompt_for_a_pin_key_still_shows_the_card(
    shell_stub: Path, tmp_path: Path
) -> None:
    key = write_sk(tmp_path / "id_pin", ED25519_SK, 0x05)
    proc = spawn(f"Enter PIN for ED25519-SK key {key}: ", STUB_LOG=str(shell_stub))
    wait_for(lambda: ["done"] in calls(shell_stub), "summon returned")
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 1
    assert calls(shell_stub)[0][1] == "summon"


def test_sigterm_during_a_slow_summon_hides_after_it(shell_stub: Path) -> None:
    proc = spawn(PIN, STUB_LOG=str(shell_stub), SUMMON_DELAY="1")
    wait_for(lambda: len(calls(shell_stub)) >= 1, "summon started")
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 1
    names = [c[1] if len(c) > 1 else c[0] for c in calls(shell_stub)]
    assert names == ["summon", "done", "hide"]


def test_touch_notice_stopped_within_the_delay_shows_no_card(shell_stub: Path) -> None:
    # ssh's first signature (no PIN) fails at once on a PIN key and stops its touch notice: no flash
    proc = spawn(
        "Confirm user presence",
        SSH_ASKPASS_PROMPT="none",
        STUB_LOG=str(shell_stub),
        OMARCHY_AUTH_ASKPASS_TOUCH_DELAY="5",
    )
    time.sleep(0.5)
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0
    assert calls(shell_stub) == []


def test_sigterm_in_touch_mode_hides_and_exits_zero(shell_stub: Path) -> None:
    proc = spawn(
        "Confirm user presence",
        SSH_ASKPASS_PROMPT="none",
        STUB_LOG=str(shell_stub),
        SUMMON_DELAY="1",
        OMARCHY_AUTH_ASKPASS_TOUCH_DELAY="0.2",
    )
    wait_for(lambda: len(calls(shell_stub)) >= 1, "summon started")
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0
    names = [c[1] if len(c) > 1 else c[0] for c in calls(shell_stub)]
    assert names == ["summon", "done", "hide"]


def test_reply_timeout_hides_and_removes_the_fifo(
    shell_stub: Path, tmp_path: Path
) -> None:
    proc = spawn(PIN, STUB_LOG=str(shell_stub), OMARCHY_AUTH_ASKPASS_REPLY="0.5")
    assert proc.wait(timeout=10) == 1
    assert [
        path
        for path in (tmp_path / "rt/ssh-askpass").iterdir()
        if path.name != ".nobackup"
    ] == []
    assert calls(shell_stub)[-1][:2] == ["shell", "hide"]


def test_a_split_answer_is_read_whole(shell_stub: Path) -> None:
    proc = spawn(PIN, STUB_LOG=str(shell_stub), ANSWER="OK:12", ANSWER_TAIL="34\n")
    assert proc.communicate(timeout=10)[0] == "1234\n"
    assert proc.returncode == 0


def test_an_answer_without_a_newline_is_a_cancel(shell_stub: Path) -> None:
    proc = spawn(
        PIN,
        STUB_LOG=str(shell_stub),
        ANSWER="OK:12",
        ANSWER_TAIL="",
        OMARCHY_AUTH_ASKPASS_REPLY="1",
    )
    assert proc.communicate(timeout=10)[0] == ""
    assert proc.returncode == 1


def test_failed_summon_hides(shell_stub: Path, tmp_path: Path) -> None:
    proc = spawn(PIN, STUB_LOG=str(shell_stub), SUMMON_FAIL="1")
    assert proc.wait(timeout=10) == 1
    assert [c[1] for c in calls(shell_stub) if len(c) > 1] == ["summon", "hide"]
    assert [
        path
        for path in (tmp_path / "rt/ssh-askpass").iterdir()
        if path.name != ".nobackup"
    ] == []
