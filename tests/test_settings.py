"""settings: overrides only in test mode; tools only through stubs while the test flag is set."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

import settings

if TYPE_CHECKING:
    import pytest


def test_test_mode_uses_the_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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


def test_runtime_under_run_user_is_not_test_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", f"/run/user/{os.getuid()}/elsewhere")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tmp_path / "stub"))
    assert not settings.test_mode()
    assert settings.runtime_dir() == Path(f"/run/user/{os.getuid()}/omarchy-auth-prompts")
    assert settings.seconds("grace") == 10.0
    assert settings.tool("fido2-token") is None      # the flag alone still keeps the real tool away
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_RUNTIME", "relative/dir")
    assert not settings.test_mode()


def test_leaked_overrides_are_ignored_outside_test_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_GRACE", "1")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert not settings.test_mode()
    assert settings.runtime_dir() == Path(f"/run/user/{os.getuid()}/omarchy-auth-prompts")
    assert settings.state_dir() == Path.home() / ".local/state/omarchy-auth-prompts"
    assert settings.seconds("grace") == 10.0
    assert settings.gate_log() is None
    assert settings.tool("notify") == "/usr/share/omarchy/bin/omarchy-notification-send"


def test_release_version_from_a_checkout() -> None:
    assert settings.release_version() == "dev"
