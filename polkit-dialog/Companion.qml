// One request's companion (auth-turn polkit-session, one per cookie), created by PolkitAgent.qml.
// The cookie and label go on stdin, never argv, in a start line written only after the companion's
// first lock reading (it carries `locked`). It ends when its own flow completes (stdin EOF).
import QtQuick
import Quickshell
import Quickshell.Io
import "PolkitModel.js" as PolkitModel
import "InstallPaths.js" as InstallPaths

Item {
  id: companion
  // What the companion says, when it ends, and its first lock reading (or the timeout that stands in
  // for one) go to the card, which owns the request.
  signal heard(string cookie, string line)
  signal processEnded(string cookie)
  signal lockRead(string cookie, string lockState)
  signal lockAssumed(string cookie)

  property var flowObj: null
  property string cookie: ""
  property string startLine: ""
  property string said: ""   // the last state it said (an Item's own `state` is taken)
  property bool ended: false
  property bool startWritten: false
  property var pending: []
  property string message: ""
  property string actionId: ""
  // The start line carries the card's first lock reading, so it is written only after one (or its
  // timeout, which counts as unlocked, as today): a companion that started before the reading
  // could promote on its first tick, before any `locked` word reached it.
  property bool lockKnown: false

  function startWith(locked) {
    if (lockKnown) return
    lockKnown = true
    startLine = PolkitModel.companionStartLine(cookie, message, actionId, locked)
    writeStart()
  }

  // The start line goes first, then any word sent before it (a PAM event or a cancel can come
  // before the process has started): Process.write is dropped until the process exists.
  function writeStart() {
    if (startWritten || !lockKnown || !proc.running) return
    startWritten = true
    proc.write(startLine)
    for (var i = 0; i < pending.length; i++) proc.write(pending[i] + "\n")
    pending = []
    if (ended) proc.stdinEnabled = false
  }

  function send(word) {
    if (ended) return
    if (startWritten) proc.write(word + "\n")
    else pending = pending.concat([word])
  }

  function finish() {
    if (ended) return
    ended = true
    if (startWritten) proc.stdinEnabled = false   // EOF: the request is over
  }

  Process {
    id: lockProbe
    command: ["omarchy-hyprland-session-locked"]
    onExited: function(exitCode) {
      var lockState = PolkitModel.sessionLockState(exitCode)
      companion.startWith(lockState === "locked")
      companion.lockRead(companion.cookie, lockState)
    }
  }

  Timer {
    interval: PolkitModel.lockProbeMs()
    running: !companion.lockKnown
    onTriggered: {
      // No reading yet: start held (an unknown lock must not let the first tick promote), and let
      // the first reading release it. Unknown means allowed only once a reading exists.
      console.warn("omarchy polkit: no session lock reading in time, request held until one comes")
      companion.startWith(true)
      companion.lockAssumed(companion.cookie)
    }
  }

  Process {
    id: proc
    command: [InstallPaths.authTurn, "polkit-session"]
    stdinEnabled: true
    stdout: SplitParser {
      onRead: function(data) { companion.heard(companion.cookie, data) }
    }
    onStarted: companion.writeStart()
    onExited: companion.processEnded(companion.cookie)
    // A process that fails to start never exits: clean it up here.
    onRunningChanged: if (!running && !companion.startWritten) companion.processEnded(companion.cookie)
  }

  Connections {
    target: companion.flowObj
    ignoreUnknownSignals: true
    function onIsCompletedChanged() {
      if (companion.flowObj && companion.flowObj.isCompleted) companion.finish()
    }
  }

  // The flow object can go away without a last isCompleted change reaching us.
  Timer {
    interval: 1000
    repeat: true
    running: !companion.ended
    onTriggered: if (!companion.flowObj || companion.flowObj.isCompleted) companion.finish()
  }

  Component.onCompleted: {
    lockProbe.running = true
    proc.running = true
    writeStart()   // the process object exists at once unless the shell is still reloading
  }
}
