"""settings: overrides only in test mode; tools only through stubs while the test flag is set."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from authprompts.base import settings

if TYPE_CHECKING:
    import pytest


def test_test_mode_uses_the_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert settings.test_mode()
    assert settings.runtime_dir() == tmp_path / "rt"
    assert settings.state_dir() == tmp_path / "state"
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1.5")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_IDLE", "garbage")
    assert settings.seconds("grace") == 1.5
    assert settings.seconds("idle") == 2.0
    monkeypatch.setenv("OMARCHY_AUTH_TURN_LOG", str(tmp_path / "log"))
    assert settings.gate_log() == tmp_path / "log"


def test_no_stub_means_no_tool(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in settings.TOOLS:
        assert settings.tool(name) is None
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tmp_path / "stub"))
    assert settings.tool("fido2-token") == str(tmp_path / "stub")


def test_runtime_under_run_user_is_not_test_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(
        "OMARCHY_AUTH_PROMPTS_RUNTIME", f"/run/user/{os.getuid()}/elsewhere"
    )
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tmp_path / "stub"))
    assert not settings.test_mode()
    assert settings.runtime_dir() == Path(
        f"/run/user/{os.getuid()}/omarchy-auth-prompts"
    )
    assert settings.seconds("grace") == 10.0
    assert (
        settings.tool("fido2-token") is None
    )  # the flag alone still keeps the real tool away
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", "relative/dir")
    assert not settings.test_mode()


def test_leaked_overrides_are_ignored_outside_test_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert not settings.test_mode()
    assert settings.runtime_dir() == Path(
        f"/run/user/{os.getuid()}/omarchy-auth-prompts"
    )
    assert settings.state_dir() == Path.home() / ".local/state/omarchy-auth-prompts"
    assert settings.seconds("grace") == 10.0
    assert settings.gate_log() is None
    assert settings.tool("notify") == "/usr/share/omarchy/bin/omarchy-notification-send"


def test_release_version_from_a_checkout() -> None:
    assert settings.release_version() == "dev"


def test_new_tools_and_timings_have_defaults() -> None:
    assert settings.seconds("notice_grace") == 1.5
    assert settings.seconds("polkit_limit") == 60.0
    assert settings.seconds("claim_wait") == 2.0
    assert settings.seconds("tombstone_max") == 30.0
    assert settings.seconds("cancel_ack") == 1.0
    assert settings.seconds("key_scan") == 0.25
    assert settings.seconds("confirm_scan") == 0.025
    assert settings.tool("systemctl") is None
    assert settings.tool("pkexec-queued") is None


def test_system_files_only_through_test_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in settings.FILES:
        assert settings.file(name) == tmp_path / "rt" / f"no-such-{name}"
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(tmp_path / "polkit-1"))
    assert settings.file("pam-polkit") == tmp_path / "polkit-1"
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
    assert settings.file("pam-polkit") == Path("/etc/pam.d/polkit-1")
    assert settings.file("system-root") == Path("/")
    assert settings.tool("pkexec-queued") == str(
        Path(settings.__file__).resolve().parents[2] / "bin/pkexec-queued"
    )
