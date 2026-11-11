"""Hook failures must prevent signing; every phase has immutable context."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

import pytest
from seat_agent_lab import BUILD, REPO, create_lab


def test_prompt_phases_keep_one_request_context(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        result = lab.login(key="sk")
        assert result.returncode == 0, (lab.agent_start, lab.messages, result.stderr)
        assert [message["phase"] for message in lab.messages] == [
            "prepare",
            "confirm",
            "pin",
            "touch",
            "finish",
            "completed",
        ]
        assert len({str(message["request"]) for message in lab.messages}) == 1
        assert all(
            message["context"] == lab.messages[0]["context"] for message in lab.messages
        )
        prompts = (tmp_path / "prompts").read_text()
        assert all(
            str(lab.messages[0]["request"]) in line for line in prompts.splitlines()
        )


def test_hook_failure_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.deny_phase = "prepare"
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_wrong_request_id_is_denied(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.wrong_id = True
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_expiry_during_final_approval_discards_signature(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        lab.lifetime = 0.1
        lab.phase_delay = 0.2
        assert lab.login().returncode != 0
        assert "finish" in [message["phase"] for message in lab.messages]


def test_stale_agent_start_is_denied(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.agent_start = "0"
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_expiry_while_final_reply_in_flight_discards_signature(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        lab.lifetime = 0.1
        lab.send_delay = 0.2
        assert lab.login().returncode != 0
        assert "finish" in [message["phase"] for message in lab.messages]


def test_broken_channel_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        lab.parent.shutdown(2)
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_callback_timeout_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.stall_phase = "confirm"
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_oversize_reply_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.raw_reply = b"x" * 16385
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_wrong_pin_clears_context_for_next_request(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        askpass = tmp_path / "askpass"
        original = askpass.read_text()
        askpass.write_text(original.replace("1234", "wrong"))
        assert lab.login(key="sk").returncode != 0
        assert lab.budget == 1
        askpass.write_text(original)
        assert lab.login(key="sk").returncode == 0
        ids = [
            message["request"]
            for message in lab.messages
            if message["phase"] == "prepare"
        ]
        assert len({str(identity) for identity in ids}) == 2


def test_agent_death_during_approval_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.stall_phase = "prepare"
        lab.load("sk")
        with ThreadPoolExecutor(max_workers=1) as pool:
            login = pool.submit(lab.login, key="sk")
            deadline = time.monotonic() + 5
            while not lab.messages and time.monotonic() < deadline:
                time.sleep(0.01)
            assert lab.messages
            lab.processes[0].terminate()
            assert login.result().returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_mismatched_agent_pid_is_denied(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.agent_pid = 0
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_expiry_during_dummy_signing_discards_signature(tmp_path: Path) -> None:
    with create_lab(tmp_path, dummy_delay=0.3) as lab:
        lab.load("sk")
        lab.lifetime = 0.15
        assert lab.login(key="sk").returncode != 0
        assert "pin" in (tmp_path / "sk-calls").read_text().splitlines()


def test_expiry_during_confirmation_prevents_sk_call(tmp_path: Path) -> None:
    with create_lab(tmp_path, confirm_delay=0.3) as lab:
        lab.load("sk")
        lab.lifetime = 0.15
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_expiry_during_notifier_cleanup_discards_signature(tmp_path: Path) -> None:
    with create_lab(
        tmp_path, dummy_no_pin=True, dummy_delay=0.05, notifier_delay=0.6
    ) as lab:
        lab.load("sk")
        lab.lifetime = 0.3
        assert lab.login(key="sk").returncode != 0
        assert (tmp_path / "sk-calls").read_text().splitlines() == ["pin"]
        assert "finish" in [message["phase"] for message in lab.messages]


def test_failed_request_releases_turn_owner(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        askpass = tmp_path / "askpass"
        askpass.write_text(askpass.read_text().replace("1234", "wrong"))
        assert lab.login(key="sk").returncode != 0
        assert lab.messages[-1]["phase"] == "failed"
        assert lab.released == [lab.messages[0]["request"]]
        assert lab.turn_owner is None
        assert all(
            message["context"] == lab.messages[0]["context"] for message in lab.messages
        )


def test_expired_request_terminal_cleanup(tmp_path: Path) -> None:
    with create_lab(tmp_path, confirm_delay=0.3) as lab:
        lab.load("sk")
        lab.lifetime = 0.15
        start = time.monotonic()
        assert lab.login(key="sk").returncode != 0
        assert time.monotonic() - start < 1.5
        assert lab.messages[-1]["phase"] == "failed"
        assert lab.turn_owner is None
        assert not (tmp_path / "sk-calls").exists()


def test_success_terminal_follows_cleanup(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        assert lab.login().returncode == 0
        assert [message["phase"] for message in lab.messages] == [
            "prepare",
            "confirm",
            "finish",
            "completed",
        ]
        assert lab.turn_owner is None


@pytest.mark.parametrize(
    "number", ["+1", " 1", "01", "1.0", "1e3", "-1", "18446744073709551616"]
)
def test_noncanonical_reply_deadline_is_rejected(tmp_path: Path, number: str) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        # Prefix uses the actual fresh ID, while only decimal encoding is malformed.
        original = lab.path / "askpass"
        assert original.exists()
        lab.raw_reply = b"dynamic:" + number.encode()
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_reply_nul_suffix_is_rejected(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        lab.raw_reply = b"dynamic:nul"
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_production_artifact_excludes_dummy_provider() -> None:
    if os.environ.get("OMARCHY_SEAT_AGENT_LAB") != "1":
        pytest.skip("private production compile runs with make test-seat-agent")
    from pathlib import Path

    scratch = Path(tempfile.mkdtemp(prefix="production-test-", dir=REPO / ".seat-agent-build"))
    (scratch / ".nobackup").touch()
    output = scratch / "production"
    result = subprocess.run(
        [
            "/bin/bash",
            str(REPO / "ssh/seat-agent/build.sh"),
            "--mode",
            "production",
            "--source",
            str(REPO / ".seat-agent-build/upstream/openssh-10.6p1"),
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not (output / "source/regress/misc/sk-dummy/sk-dummy.so").exists()
    assert (
        "SEAT_DUMMY"
        not in (output / "source/regress/misc/sk-dummy/sk-dummy.c").read_text()
    )
    manifest = json.loads((output / "manifest.json").read_text())
    assert manifest["mode"] == "production"
    assert manifest["version"] == "10.6p1"
    assert set(manifest["patches"]) == {"context.patch"}
    assert "#define ENABLE_SK_INTERNAL /**/" in (output / "source/config.h").read_text()
    assert (output / "run-seat-agent").is_file()
    assert output != BUILD


def test_callback_failure_cannot_resume_signing(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        lab.raw_reply = b"{}"
        assert lab.login(key="sk").returncode != 0
        lab.raw_reply = None
        start = time.monotonic()
        assert lab.login(key="sk").returncode != 0
        assert time.monotonic() - start < 1.5
        assert not (tmp_path / "sk-calls").exists()
        assert lab.turn_owner is None


def test_successful_terminal_requires_acknowledgement(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        lab.terminal_delay = 1
        start = time.monotonic()
        assert lab.login().returncode == 0
        assert 1 <= time.monotonic() - start < 2


def startup_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    banner: str = "OpenSSH_10.6p1, OpenSSL fixture",
    mode: str = "production",
    changed: str = "",
) -> None:
    import hashlib
    import runpy

    def ssh_version(
        *args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["/usr/bin/ssh", "-V"], 0, "", banner)

    monkeypatch.setattr(subprocess, "run", ssh_version)
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "mode": mode,
                "version": "10.6p1",
                "source_tree_sha256": "47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e",
            }
        )
    )
    for name in ("omarchy-seat-agent", "ssh-sk-helper", "run-seat-agent"):
        (tmp_path / name).write_bytes(b"inert fixture")
    entries = [
        f"{hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()}  {name}"
        for name in (
            "omarchy-seat-agent",
            "ssh-sk-helper",
            "run-seat-agent",
            "manifest.json",
        )
    ]
    (tmp_path / "artifacts.sha256").write_text("\n".join(entries) + "\n")
    if changed:
        (tmp_path / changed).write_bytes(b"changed")
    namespace = runpy.run_path(str(REPO / "ssh/seat-agent/start.py"))
    validate: object = namespace["validate"]
    assert callable(validate)
    validate(tmp_path)


def test_production_startup_refuses_proof_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="production metadata"):
        startup_check(tmp_path, monkeypatch, mode="proof")


def test_production_startup_refuses_incompatible_installed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="installed OpenSSH"):
        startup_check(tmp_path, monkeypatch, banner="OpenSSH_10.5p1, OpenSSL fixture")


def test_production_startup_refuses_changed_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="digest mismatch"):
        startup_check(tmp_path, monkeypatch, changed="ssh-sk-helper")


def test_production_startup_accepts_reviewed_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    startup_check(tmp_path, monkeypatch)


@pytest.mark.parametrize("invalid", [False, True])
def test_production_validate_only_never_executes_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalid: bool
) -> None:
    import runpy
    import sys

    startup_check(tmp_path, monkeypatch)
    wrapper = tmp_path / "run-seat-agent"
    wrapper.write_bytes((REPO / "ssh/seat-agent/start.py").read_bytes())
    if invalid:
        (tmp_path / "manifest.json").write_text('{"schema":1,"mode":"proof"}')
    (tmp_path / "artifacts.sha256").write_text("".join(
        f"{hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()}  {name}\n"
        for name in ("omarchy-seat-agent", "ssh-sk-helper", "run-seat-agent", "manifest.json")))
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("validate-only attempted to execute an agent")
    monkeypatch.setattr(os, "execve", forbidden)
    monkeypatch.setattr(sys, "argv", [str(wrapper), "--validate-only"])
    if invalid:
        with pytest.raises(SystemExit) as exc:
            runpy.run_path(str(wrapper), run_name="__main__")
        assert exc.value.code == 2
    else:
        runpy.run_path(str(wrapper), run_name="__main__")


@pytest.mark.parametrize("failure", ["malformed", "timeout"])
def test_broken_finish_keeps_turn_through_notifier_cleanup(
    tmp_path: Path, failure: str
) -> None:
    with create_lab(
        tmp_path,
        dummy_no_pin=True,
        dummy_delay=0.2,
        notifier_delay=1.0 if failure == "malformed" else 3.5,
    ) as lab:
        lab.load("sk")
        if failure == "malformed":
            lab.raw_reply = b"{}"
            lab.raw_reply_phase = "finish"
        else:
            lab.drop_reply_phase = "finish"
        with ThreadPoolExecutor(max_workers=1) as pool:
            login = pool.submit(lab.login, key="sk")
            deadline = time.monotonic() + 5
            while not any(message["phase"] == "finish" for message in lab.messages):
                assert not login.done(), "login must reach the delayed cleanup path"
                assert time.monotonic() < deadline, lab.messages
                time.sleep(0.005)
            request = lab.messages[0]["request"]
            cleanup = tmp_path / "notifier-done"
            assert not cleanup.exists()
            while not cleanup.exists():
                assert lab.turn_owner == request, (
                    "callback EOF released the turn before notifier cleanup"
                )
                assert not login.done(), "login returned before notifier cleanup"
                assert lab.processes[0].poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.005)
            assert login.result(timeout=5).returncode != 0
        deadline = time.monotonic() + 1
        while lab.turn_owner is not None and time.monotonic() < deadline:
            time.sleep(0.005)
        assert lab.turn_owner is None
        assert lab.processes[0].poll() is None
        assert [message["phase"] for message in lab.messages] == [
            "prepare",
            "confirm",
            "pin",
            "touch",
            "finish",
        ]
        calls = (tmp_path / "sk-calls").read_text()
        assert lab.login(key="sk").returncode != 0
        assert (tmp_path / "sk-calls").read_text() == calls


def test_initial_prepare_can_wait_longer_than_two_seconds(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.stall_phase = "prepare"
        lab.load("sk")
        started = time.monotonic()
        assert lab.login(key="sk").returncode == 0
        assert time.monotonic() - started > 2.0
        assert (tmp_path / "sk-calls").exists()
        assert lab.messages[-1]["phase"] == "completed"


def test_queued_prepare_expiry_never_calls_provider(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.stall_phase = "prepare"
        lab.lifetime = 0.1
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


@pytest.mark.parametrize("cancel_during", ["handoff", "retry"])
def test_post_pin_touch_stays_cancellable_beyond_three_seconds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel_during: str) -> None:
    import signal
    import socket
    import threading

    import procs
    import settings
    from seat_agent_lab import Json
    from seat_context import ContextStore, PromptContext
    from seat_supervisor import SeatHooks
    from test_seat_prompt_context import unlocked
    from turns import TurnList

    unlocked(monkeypatch, tmp_path)
    runtime = settings.runtime_dir()
    shell = tmp_path / "shell"
    cards = tmp_path / "cards"
    shell.write_text(
        '#!/usr/bin/python3 -I\nimport os,sys,json\n'
        'if sys.argv[1:]==["lock","status"]: print(json.dumps(dict.fromkeys(["locked","requested","pending","sessionLocked","secure"],False)))\n'
        'elif sys.argv[1:]==["ssh-askpass-seat","status"]: print(json.dumps({"version":3,"completeContext":True,"requestCleanup":True,"combinedApproval":True},separators=(",",":")))\n'
        'else:\n'
        ' p=json.loads(sys.argv[4])\n'
        f' with open({str(cards)!r},"a") as log: log.write(json.dumps(p)+"\\n")\n'
        ' if p.get("mode") =="approve-pin" and os.fork()==0:\n'
        '  null=os.open(os.devnull,os.O_RDWR);os.dup2(null,1);os.dup2(null,2)\n'
        '  with open(p["reply"],"w") as fifo: fifo.write("OK:"+"1234"+"\\n")\n'
        '  os._exit(0)\n'
        ' print("ok")\n'
    )
    shell.chmod(0o700)
    endpoint = tmp_path / "context"
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(endpoint))
    endpoint.chmod(0o600)
    listener.listen()
    listener.settimeout(0.05)
    stop = threading.Event()
    askpass = tmp_path / "askpass"
    store = ContextStore(askpass)
    hooks = SeatHooks()
    contexts: list[PromptContext] = []
    handoff = threading.Event()
    cancelled = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            with connection:
                store.serve(connection)

    serving = threading.Thread(target=serve)
    serving.start()
    helper: procs.Proc | None = None
    try:
        with create_lab(tmp_path, dummy_delay=0.5) as lab:
            def admit(message: dict[str, Json]) -> bool:
                phase = message["phase"]
                request = message["request"]
                assert isinstance(phase, str)
                assert isinstance(request, str)
                if phase == "prepare":
                    ctx = PromptContext("c" * 32, request, lab.agent_pid, int(lab.agent_start), "Main", "Laptop", "ntw", "Basement", "Owner key", "Copy files", lab.deadline, 1)
                    contexts.append(ctx)
                    store.set(ctx)
                ctx = contexts[-1]
                store.phase = phase
                if phase in ("completed", "failed"):
                    hooks.terminal(ctx, phase == "completed")
                    store.clear()
                    return True
                if phase == "touch" and hooks.pin_seen and cancel_during == "handoff":
                    handoff.set()
                    assert cancelled.wait(1.5), "cancel before starting the replacement notifier"
                allowed = hooks.phase(ctx, phase)
                if phase == "prepare" and allowed:
                    assert hooks.seq is not None
                    store.begin_pin(hooks.seq)
                return allowed and store.admission(phase)

            lab.on_event = admit
            askpass.write_text(
                '#!/usr/bin/python3 -I\nimport sys,os\n'
                f'sys.path[:0]=[{str(REPO / "lib")!r},{str(REPO / "polkit-dialog")!r}]\n'
                f'os.environ.update(OMARCHY_AUTH_PROMPTS_TEST="1",OMARCHY_AUTH_PROMPTS_RUNTIME={str(runtime)!r},OMARCHY_AUTH_PROMPTS_SHELL={str(shell)!r},SSH_SEAT_CONTEXT={str(endpoint)!r})\n'
                'from askpass import main\nsys.exit(main(sys.argv[1:]))\n'
            )
            lab.load("sk")
            with ThreadPoolExecutor(max_workers=1) as pool:
                login = pool.submit(lab.login, key="sk")
                if cancel_during == "handoff":
                    assert handoff.wait(3)
                    payloads: list[dict[str, object]] = [json.loads(line) for line in cards.read_text().splitlines()]
                    pin = next(payload for payload in payloads if payload.get("mode") == "approve-pin")
                    seq, start = pin["cancelSeq"], pin["cancelStart"]
                    assert isinstance(seq, str)
                    assert isinstance(start, str)
                    # This is the exact numeric argv used by Escape after the PIN FIFO is consumed.
                    result = subprocess.run([str(REPO / "bin/auth-turn"), "cancel", "--seq", seq, "--start", start], capture_output=True, timeout=1, check=False)
                    assert result.returncode == 0
                    cancelled.set()
                else:
                    until = time.monotonic() + 5
                    while time.monotonic() < until:
                        calls = tmp_path / "sk-calls"
                        if calls.exists() and "pin" in calls.read_text().splitlines():
                            helper = next((p for p in procs.processes() if p.ppid == lab.agent_pid and p.comm == "ssh-sk-helper"), None)
                            if helper is not None:
                                os.kill(helper.pid, signal.SIGSTOP)
                                break
                        assert not login.done(), "PIN retry must reach the fake provider"
                        time.sleep(0.01)
                    assert helper is not None
                    time.sleep(3.3)
                    assert not login.done()
                    payloads = [json.loads(line) for line in cards.read_text().splitlines()]
                    pin_index = next(i for i, payload in enumerate(payloads) if payload.get("mode") == "approve-pin")
                    touch = next((payload for payload in payloads[pin_index + 1:] if payload.get("mode") == "touch"), None)
                    try:
                        assert touch is not None, "PIN submission must start a persistent touch notifier"
                        assert touch["seatDetails"] == contexts[0].label()
                        reply = touch["reply"]
                        assert isinstance(reply, str)
                        fifo = os.open(reply, os.O_WRONLY | os.O_NONBLOCK)
                        try:
                            os.write(fifo, b"CANCEL\n")  # Escape uses this same live reply path.
                        finally:
                            os.close(fifo)
                        until = time.monotonic() + 2
                        while time.monotonic() < until and not any(e.get("cancel_requested") for e in TurnList().live()):
                            time.sleep(0.01)
                        assert any(e.get("cancel_requested") for e in TurnList().live())
                    finally:
                        if procs.alive(helper.pid, helper.start):
                            os.kill(helper.pid, signal.SIGCONT)
                assert login.result(timeout=5).returncode != 0
            assert lab.messages[-1]["phase"] == "failed"
            assert "completed" not in [message["phase"] for message in lab.messages]
            until = time.monotonic() + 2
            while TurnList().live() and time.monotonic() < until:
                time.sleep(0.01)
            assert not TurnList().live()
            if cancel_during == "handoff":
                assert not (tmp_path / "sk-calls").exists()
    finally:
        cancelled.set()
        if helper is not None and procs.alive(helper.pid, helper.start):
            os.kill(helper.pid, signal.SIGCONT)
        hooks.cancel()
        stop.set()
        serving.join(timeout=2)
        listener.close()


def test_combined_pin_precedes_first_provider_attempt(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        assert lab.login(key="sk").returncode == 0
        phases = [message["phase"] for message in lab.messages]
        assert phases == ["prepare", "confirm", "pin", "touch", "finish", "completed"]
        assert (tmp_path / "sk-calls").read_text().splitlines() == ["pin"]


@pytest.mark.parametrize("phase", ["pin", "touch", "completed"])
def test_combined_invalid_admission_discards_signature(tmp_path: Path, phase: str) -> None:
    with create_lab(tmp_path) as lab:
        lab.deny_phase = phase
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        calls = tmp_path / "sk-calls"
        if phase in ("pin", "touch"):
            assert not calls.exists()
        else:
            assert calls.read_text().splitlines() == ["pin"]


def test_combined_empty_pin_never_calls_provider(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        askpass = tmp_path / "askpass"
        askpass.write_text(askpass.read_text().replace('printf "1234', 'printf "'))
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_native_handoff_deadline_clamps_and_restores_original_ceiling(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        assert lab.login(key="sk").returncode == 0
        rows = [json.loads(line) for line in (tmp_path / "events").read_text().splitlines()]
        deadlines = {row["event"]["phase"]: row["reply"]["deadline_ms"] for row in rows}
        assert deadlines["pin"] < deadlines["prepare"]
        assert deadlines["touch"] == deadlines["prepare"] == deadlines["completed"]


def test_native_expired_pin_handoff_never_calls_provider(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        askpass = tmp_path / "askpass"
        askpass.write_text(askpass.read_text().replace('*) printf', '*) sleep 5.1; printf'))
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_native_forbids_arbitrary_deadline_extension(tmp_path: Path) -> None:
    from seat_agent_lab import Json
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        def extend(message: dict[str, Json]) -> bool:
            if message["phase"] == "touch":
                lab.deadline += 1
            return True
        lab.on_event = extend
        assert lab.login(key="sk").returncode != 0
        assert not (tmp_path / "sk-calls").exists()


def test_cancel_at_terminal_barrier_discards_delivered_pin_signature(tmp_path: Path) -> None:
    import threading

    from seat_agent_lab import Json
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        finishing = threading.Event()
        cancel = threading.Event()
        def admission(message: dict[str, Json]) -> bool:
            if message["phase"] == "completed":
                finishing.set()
                assert cancel.wait(2)
                return False
            return True
        lab.on_event = admission
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(lab.login, key="sk")
            assert finishing.wait(3)
            assert (tmp_path / "sk-calls").read_text().splitlines() == ["pin"]
            assert not pending.done()
            cancel.set()
            returned_signatures = int(pending.result().returncode == 0)
            assert returned_signatures == 0


def test_native_expiry_after_delayed_notifier_prevents_provider(tmp_path: Path) -> None:
    """Pause the proof agent inside notify_start after its third request-owned fork."""
    source = tmp_path / "notifier-delay.c"
    preload = tmp_path / "notifier-delay.so"
    source.write_text('''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
pid_t fork(void) {
    static unsigned calls;
    pid_t (*real_fork)(void) = (pid_t (*)(void))dlsym(RTLD_NEXT, "fork");
    pid_t child = real_fork();
    if (child > 0 && getenv("SSH_SEAT_REQUEST") != NULL && ++calls == 3) {
        int fd = open(getenv("SEAT_NOTIFIER_DONE"), O_WRONLY|O_CREAT, 0600);
        if (fd >= 0) close(fd);
        struct timespec delay = {0, 500000000};
        nanosleep(&delay, NULL);
    }
    return child;
}
''')
    subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-o", str(preload), str(source), "-ldl"], check=True, capture_output=True)
    with create_lab(tmp_path, agent_preload=preload) as lab:
        lab.lifetime = 0.3
        lab.load("sk")
        assert lab.login(key="sk").returncode != 0
        assert (tmp_path / "notifier-done").exists()
        assert not (tmp_path / "sk-calls").exists()
        assert [message["phase"] for message in lab.messages] == ["prepare", "confirm", "pin", "touch", "failed"]
