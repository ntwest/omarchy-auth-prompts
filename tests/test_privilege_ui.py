"""Inactive privilege popup contract and release staging."""

from __future__ import annotations

import json
import os
import pwd
import subprocess
from pathlib import Path

import install

ROOT = Path(__file__).resolve().parent.parent


def test_privilege_models_enforce_request_lifecycle() -> None:
    for script in (
        ROOT / "ssh-askpass/plugin/test-privilege-model.js",
        ROOT / "ssh-askpass/privilege-plugin/test-transport-model.js",
    ):
        done = subprocess.run(["node", str(script)], capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr


def test_privilege_plugin_is_separate_from_ssh_and_has_request_cleanup() -> None:
    manifest = json.loads((ROOT / "ssh-askpass/privilege-plugin/manifest.json").read_text())
    shell = (ROOT / "ssh-askpass/privilege-plugin/shell.qml").read_text()
    ssh = (ROOT / "ssh-askpass/plugin/shell.qml").read_text()
    assert manifest["id"] == "ntw.privilege-seat"
    assert manifest["entryPoints"]["panel"] == "shell.qml"
    assert 'target: "privilege-seat"' in shell
    assert "TransportModel.fromVerifiedProcess" in shell
    assert 'command: ["/usr/libexec/omarchy-privilege/privilege-popup-verify"]' in shell
    assert "TransportModel.transition" not in shell
    assert "PrivilegeCard" in shell
    assert "WlrKeyboardFocus.Exclusive" in shell
    assert "card.focusInput()" in shell
    assert "function focusInput()" in (ROOT / "ssh-askpass/plugin/PrivilegeCard.qml").read_text()
    assert 'target: "ssh-askpass-seat"' in ssh
    assert "version: 3" in ssh


def test_privilege_plugin_is_staged_as_an_inactive_release(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    assert home != Path(pwd.getpwuid(os.getuid()).pw_dir)
    install.install("privilege-ui-fixture", home=home, out=lambda _: None)
    layout = install.Layout(home)
    plugin = layout.plugins / "ntw.privilege-seat"
    assert plugin.is_dir()
    assert not plugin.is_symlink()
    expected_files = [
        *install.PLUGINS["ntw.privilege-seat"][1],
        *install.PLUGIN_GENERATED.get("ntw.privilege-seat", {}),
    ]
    assert sorted(
        str(path.relative_to(plugin)) for path in plugin.rglob("*") if path.is_file()
    ) == sorted(expected_files)
    assert (plugin / "PrivilegeCard.qml").read_bytes() == (
        ROOT / "ssh-askpass/plugin/PrivilegeCard.qml"
    ).read_bytes()
    assert (layout.plugins / "ntw.ssh-askpass/shell.qml").read_bytes() == (
        ROOT / "ssh-askpass/plugin/shell.qml"
    ).read_bytes()
