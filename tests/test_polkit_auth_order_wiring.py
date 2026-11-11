"""The polkit card's wiring for the [polkit] settings (spec v2.4, v2.6): QML runs only in the live
shell, so these read PolkitAgent.qml and pin what the handlers call."""

from __future__ import annotations

import re
from pathlib import Path

from test_polkit_card_wiring import QML, body


def test_the_settings_come_from_the_users_own_file_never_a_theme() -> None:
    """Review M1: Color.shellValues merges the theme's shell.toml; only userShellValues is the user's."""
    assert 'Color.userShellValues["polkit.auth-order"]' in QML
    assert 'Color.userShellValues["polkit.security-key-pin"]' in QML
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
    assert "Quickshell.execDetached(PolkitModel.notifyCommand(n.urgency, n.summary, n.body))" in body("postAuthNotice")
    assert "authStepProc.command = step.command" in body("runAuthStep")
    model = (Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js").read_text()
    assert 'var PKEXEC = "/usr/bin/pkexec"' in model
    assert not re.search(r'command\s*:\s*\[\s*["\']pkexec["\']', QML + model)


def test_the_pin_setting_runs_through_the_same_steps() -> None:
    """Spec v2.5/v2.6: what this shell applied is remembered (a later drift is noticed, never silently
    re-applied), and a refusal keeps the plugin checking until the key's reading changes."""
    assert "return {order: authOrderSetting, pin: authPinSetting}" in body("authSettings")
    changed = QML[QML.index("onAuthPinSettingChanged: {"):QML.index("function authSettings")]
    assert "authApplied = PolkitModel.forgetPin(authApplied)" in changed       # no false drift after off -> required
    assert "authAttempted = PolkitModel.forgetPin(authAttempted)" in changed
    assert "checkAuthSettings()" in changed
    probe = QML[QML.index("id: authProbe"):QML.index("id: authStepProc")]
    assert "applied: root.authApplied" in probe
    assert "root.authRefusalPending = PolkitModel.pinRefusalPending(state)" in probe
    step = QML[QML.index("id: authStepProc"):QML.index("PolkitAgent {")]
    assert step.index("if (exitCode === 0) {") < step.index("ok[root.authStep.key] = root.authStep.value")
    assert "running: root.authRefusalPending" in QML
    assert "auth-prompts-pin-off" not in QML                               # the plugin never runs it


def test_the_pin_tries_line_and_the_wrong_pin_word() -> None:
    assert "companionPinRetries = msg.pinRetries" in body("companionSaid")
    assert "companionPinRetries = -1" in body("resetSnapshot")
    assert ("pin: pinRequested && !errorFlash ? PolkitModel.pinTriesNote(companionPinRetries, "
            "securityKeyDeviceCount) : null") in QML
    sync = body("syncFromFlow")
    assert sync.index('pc.send("pin-failed")') < sync.index("if (responseRequired) {")   # before pinSubmitted resets
    assert "prompt: currentPrompt, failed: failed, message: currentSupplementary" in sync


def test_every_notice_of_the_plugin_is_an_omarchy_action_from_one_notifier() -> None:
    """Final review 2 M-6: Omarchy shows `omarchy-action` toasts in Do Not Disturb (the critical
    drift and refusal notices must not be hidden), and the plugin runs the notifier the Python side
    runs (settings.TOOLS), by absolute path, from one constant."""
    from pathlib import Path

    import settings

    model = (Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js").read_text()
    assert f'var NOTIFY = "{settings.TOOLS["notify"][0]}"' in model
    assert model.count("omarchy-notification-send") == 1
    assert "omarchy-notification-send" not in QML
    assert QML.count("PolkitModel.notifyCommand(") == 3                  # auth notices, blocked, orphan
