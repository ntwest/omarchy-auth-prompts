// The [polkit] settings (spec v2.4/v2.6), owned by PolkitAgent.qml: it sets requestActive and calls
// check() when a request ends.
import QtQuick
import Quickshell.Io
import qs.Commons as Commons
import "PolkitModel.js" as PolkitModel
import "InstallPaths.js" as InstallPaths

Item {
  id: root

  // A polkit request is on screen or waiting: no probe or step runs then.
  property bool requestActive: false

  // Spec v2.4/v2.6: the [polkit] settings in the user's own ~/.config/omarchy/shell.toml (never a
  // theme's: Commons.Color.userShellValues), applied by a root helper. Checked shortly after the plugin
  // loads, when a setting changes and when a request ends: one probe (`auth-turn pam-settings`, as
  // the user), then the next step (PolkitModel.nextAuthStep), then a new probe, until nothing is
  // left. Never while a polkit request is active; each value once; results are logged.
  readonly property string authOrderSetting: PolkitModel.authOrderSetting(Commons.Color.userShellValues["polkit.auth-order"])
  readonly property string authPinSetting: PolkitModel.pinSetting(Commons.Color.userShellValues["polkit.security-key-pin"])
  property var authApplied: ({})
  property bool authRefusalPending: false
  property var authAttempted: ({})
  property var authStep: ({})
  property bool authStepStarted: false
  onAuthOrderSettingChanged: check()
  onAuthPinSettingChanged: {
    authApplied = PolkitModel.forgetPin(authApplied)
    authAttempted = PolkitModel.forgetPin(authAttempted)
    check()
  }

  function authSettings() {
    return {order: authOrderSetting, pin: authPinSetting}
  }

  function check() {
    if (InstallPaths.authTurn === "" || requestActive) return
    if (authProbe.running || authStepProc.running) return
    authProbe.running = true
  }

  function logAuthNotice(n) {
    console.log("omarchy polkit: " + n.summary + " — " + n.body)
  }

  function runAuthStep(step) {
    if (!step.kind) return
    var done = Object.assign({}, authAttempted)
    done[step.key] = step.value
    authAttempted = done
    authStep = step
    if (step.kind === "notify") {
      logAuthNotice(step.notice)
      Qt.callLater(check)
      return
    }
    authStepStarted = false
    authStepProc.command = step.command
    authStepProc.running = true
  }

  Timer {
    interval: 3000
    running: true
    repeat: false
    onTriggered: root.check()
  }

  // A PIN refusal waits for the key's reading to change (a PIN set, then an ssh login reads it).
  Timer {
    interval: 60000
    running: root.authRefusalPending
    repeat: true
    onTriggered: root.check()
  }

  Process {
    id: authProbe
    command: [InstallPaths.authTurn, "pam-settings"]
    stdout: StdioCollector { id: authProbeOut; waitForEnd: true }
    onExited: {
      var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text),
                   active: root.requestActive, attempted: root.authAttempted, applied: root.authApplied}
      root.authRefusalPending = PolkitModel.pinRefusalPending(state)
      root.runAuthStep(PolkitModel.nextAuthStep(state))
    }
  }

  Process {
    id: authStepProc
    onStarted: root.authStepStarted = true
    onExited: (exitCode, exitStatus) => {
      console.log("omarchy polkit: " + root.authStep.command.join(" ") + ": exit " + exitCode)
      if (exitCode === 0) {
        const ok = Object.assign({}, root.authApplied)
        ok[root.authStep.key] = root.authStep.value
        root.authApplied = ok
      }
      root.logAuthNotice(PolkitModel.authStepNotice(root.authStep, exitCode))
      Qt.callLater(root.check)
    }
    // A program that cannot be started emits no exited: say so, and go on with the next step.
    onRunningChanged: if (!authStepProc.running && !root.authStepStarted) {
      root.logAuthNotice(PolkitModel.authStepNotice(root.authStep, -1))
      Qt.callLater(root.check)
    }
  }
}
