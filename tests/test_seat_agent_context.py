"""Hook failures must prevent signing; every phase has immutable context."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

from seat_agent_lab import create_lab


def test_prompt_phases_keep_one_request_context(tmp_path: Path) -> None:
    with create_lab(tmp_path) as lab:
        lab.load("sk")
        result = lab.login(key="sk")
        assert result.returncode == 0, (lab.agent_start, lab.messages, result.stderr)
        assert [message["phase"] for message in lab.messages] == ["prepare", "confirm", "touch", "pin", "touch", "finish"]
        assert len({str(message["request"]) for message in lab.messages}) == 1
        assert all(message["context"] == lab.messages[0]["context"] for message in lab.messages)
        prompts = (tmp_path / "prompts").read_text()
        assert all(str(lab.messages[0]["request"]) in line for line in prompts.splitlines())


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
        lab.stall_phase = "prepare"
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
        ids = [message["request"] for message in lab.messages if message["phase"] == "prepare"]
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
    with create_lab(tmp_path, dummy_no_pin=True, dummy_delay=0.05, notifier_delay=0.6) as lab:
        lab.load("sk")
        lab.lifetime = 0.3
        assert lab.login(key="sk").returncode != 0
        assert (tmp_path / "sk-calls").read_text().splitlines() == ["no-pin"]
        assert "finish" in [message["phase"] for message in lab.messages]
