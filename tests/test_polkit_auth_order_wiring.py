"""The polkit card's wiring for the [polkit] settings (spec v2.4, v2.6): QML runs only in the live
shell, so these read PolkitAgent.qml and pin what the handlers call."""

from __future__ import annotations

import re
from pathlib import Path

from test_polkit_card_wiring import AUTH_SETTINGS, QML, body


def test_the_settings_come_from_the_users_own_file_never_a_theme() -> None:
    """Review M1: Color.shellValues merges the theme's shell.toml; only userShellValues is the user's."""
    assert 'Color.userShellValues["polkit.auth-order"]' in AUTH_SETTINGS
    assert 'Color.userShellValues["polkit.security-key-pin"]' in AUTH_SETTINGS
    assert not re.search(
        r'Color\.shellValues\["polkit\.(auth-order|security-key-pin)"\]',
        QML + AUTH_SETTINGS,
    )


def test_one_probe_then_one_step_then_a_new_probe() -> None:
    """Spec v2.6: each setting on its own, never while a request is active, no retry loop."""
    s = AUTH_SETTINGS
    check = body("check", s)
    assert 'InstallPaths.authTurn === "" || requestActive' in check
    assert "authProbe.running || authStepProc.running" in check  # one helper at a time
    assert 'command: [InstallPaths.authTurn, "pam-settings"]' in s
    probe = s[s.index("id: authProbe") : s.index("id: authStepProc")]
    assert (
        "var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text),"
        in probe
    )
    assert "active: root.requestActive, attempted: root.authAttempted" in probe
    assert "root.runAuthStep(PolkitModel.nextAuthStep(state))" in probe
    run = body("runAuthStep", s)
    assert run.index("done[step.key] = step.value") < run.index(
        "authStepProc.running = true"
    )
    assert "Qt.callLater(check)" in run  # a notice-only step goes on too
    step = s[s.index("id: authStepProc") :]
    assert "PolkitModel.authStepNotice(root.authStep, exitCode)" in step
    assert (
        step.count("Qt.callLater(root.check)") == 2
    )  # after an exit, and a failed start
    assert "if (!authStepProc.running && !root.authStepStarted)" in step
    assert "Qt.callLater(authSettings.check)" in body(
        "onIsActiveChanged"
    )  # requestActive updated first
    assert (
        "requestActive: polkitAgent.isActive" in QML
    )  # never while a request is active
    assert "onAuthOrderSettingChanged: check()" in s


def test_programs_by_absolute_path_and_notices_without_a_shell() -> None:
    """Review m8: pkexec and the notifier are not looked up on the user's PATH."""
    assert "blockedNoticeProc.command = PolkitModel.notifyCommand(" in QML
    assert "postAuthNotice" not in QML
    assert "authStepProc.command = step.command" in body("runAuthStep", AUTH_SETTINGS)
    model = (
        Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js"
    ).read_text()
    assert 'var PKEXEC = "/usr/bin/pkexec"' in model
    assert not re.search(r'command\s*:\s*\[\s*["\']pkexec["\']', QML + model)


def test_the_pin_setting_runs_through_the_same_steps() -> None:
    """Spec v2.5/v2.6: what this shell applied is remembered (a later drift is noticed, never silently
    re-applied), and a refusal keeps the plugin checking until the key's reading changes."""
    s = AUTH_SETTINGS
    assert "return {order: authOrderSetting, pin: authPinSetting}" in body(
        "authSettings", s
    )
    changed = s[
        s.index("onAuthPinSettingChanged: {") : s.index("function authSettings")
    ]
    assert (
        "authApplied = PolkitModel.forgetPin(authApplied)" in changed
    )  # no false drift after off -> required
    assert "authAttempted = PolkitModel.forgetPin(authAttempted)" in changed
    assert "check()" in changed
    probe = s[s.index("id: authProbe") : s.index("id: authStepProc")]
    assert "applied: root.authApplied" in probe
    assert "root.authRefusalPending = PolkitModel.pinRefusalPending(state)" in probe
    step = s[s.index("id: authStepProc") :]
    assert step.index("if (exitCode === 0) {") < step.index(
        "ok[root.authStep.key] = root.authStep.value"
    )
    assert "running: root.authRefusalPending" in s
    assert "auth-prompts-pin-off" not in QML + s  # the plugin never runs it


def test_the_pin_tries_line_and_the_wrong_pin_word() -> None:
    assert "companionPinRetries = msg.pinRetries" in body("companionSaid")
    assert "companionPinRetries = -1" in body("resetSnapshot")
    assert (
        "pin: pinRequested && !errorFlash ? PolkitModel.pinTriesNote(companionPinRetries, "
        "securityKeyDeviceCount) : null"
    ) in QML
    sync = body("syncFromFlow")
    assert sync.index('pc.send("pin-failed")') < sync.index(
        "if (responseRequired) {"
    )  # before pinSubmitted resets
    assert (
        "prompt: currentPrompt, failed: failed, message: currentSupplementary" in sync
    )


def test_every_notice_of_the_plugin_is_an_omarchy_action_from_one_notifier() -> None:
    """Only the post-unlock blocked-request summary uses the shared notifier."""
    from pathlib import Path

    from authprompts.base import settings

    model = (
        Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js"
    ).read_text()
    assert f'var NOTIFY = "{settings.TOOLS["notify"][0]}"' in model
    assert model.count("omarchy-notification-send") == 1
    assert "omarchy-notification-send" not in QML
    assert QML.count("PolkitModel.notifyCommand(") == 1
