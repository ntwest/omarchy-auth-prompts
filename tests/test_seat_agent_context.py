"""Hook failures must prevent signing; every phase has immutable context."""

from __future__ import annotations

import json
import os
import subprocess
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
            "touch",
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
        assert (tmp_path / "sk-calls").read_text().splitlines() == ["no-pin"]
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
    output = REPO / ".seat-agent-build/production-task1"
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


def test_terminal_event_does_not_wait_for_reply(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load()
        lab.terminal_delay = 1
        start = time.monotonic()
        assert lab.login().returncode == 0
        assert time.monotonic() - start < 0.8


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
