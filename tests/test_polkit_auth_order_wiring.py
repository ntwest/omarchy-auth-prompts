"""The polkit card's wiring for the [polkit] settings (spec v2.4, v2.6): QML runs only in the live
shell, so these read PolkitAgent.qml and pin what the handlers call."""

from __future__ import annotations

import re

from test_polkit_card_wiring import QML, body


def test_the_settings_come_from_the_users_own_file_never_a_theme() -> None:
    """Review M1: Color.shellValues merges the theme's shell.toml; only userShellValues is the user's."""
    assert 'Color.userShellValues["polkit.auth-order"]' in QML
    assert not re.search(r'Color\.shellValues\["polkit\.(auth-order|security-key-pin)"\]', QML)


def test_one_probe_then_one_step_then_a_new_probe() -> None:
    """Spec v2.6: each setting on its own, never while a request is active, no retry loop."""
    check = body("checkAuthSettings")
    assert 'InstallPaths.authTurn === "" || polkitAgent.isActive' in check
    assert "authProbe.running || authStepProc.running" in check            # one helper at a time
    assert "command: [InstallPaths.authTurn, \"pam-settings\"]" in QML
    probe = QML[QML.index("id: authProbe"):QML.index("id: authStepProc")]
    assert "var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text)," in probe
    assert "active: polkitAgent.isActive, attempted: root.authAttempted" in probe
    assert "root.runAuthStep(PolkitModel.nextAuthStep(state))" in probe
    run = body("runAuthStep")
    assert run.index("done[step.key] = step.value") < run.index("authStepProc.running = true")
    assert "Qt.callLater(checkAuthSettings)" in run                         # a notice-only step goes on too
    step = QML[QML.index("id: authStepProc"):QML.index("PolkitAgent {")]
    assert "PolkitModel.authStepNotice(root.authStep, exitCode)" in step
    assert step.count("Qt.callLater(root.checkAuthSettings)") == 2         # after an exit, and a failed start
    assert "if (!running && !root.authStepStarted)" in step
    assert "root.checkAuthSettings()" in body("onIsActiveChanged")
    assert "onAuthOrderSettingChanged: checkAuthSettings()" in QML


def test_programs_by_absolute_path_and_notices_without_a_shell() -> None:
    """Review m8: pkexec and the notifier are not looked up on the user's PATH."""
    assert "Quickshell.execDetached([PolkitModel.NOTIFY," in body("postAuthNotice")
    assert '"pkexec"' not in QML.split("Spec v2.4/v2.6", 1)[1]
