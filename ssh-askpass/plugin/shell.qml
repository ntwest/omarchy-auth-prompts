// SSH askpass dialog for the Omarchy shell, styled like ntw.polkit.
//
// omarchy-ssh-askpass (OpenSSH's SSH_ASKPASS) summons this panel with a JSON
// payload; nothing secret travels in it:
//   {"mode":"pin"|"text"|"touch", "prompt":"...", "label":"...", "verified":bool,
//    "serverPrompt":bool, "clear":bool, "pinRetries":int, "keyCount":int, "bio":bool, "uvRetries":int,
//    "labelStyle":"...", "reply":"<fifo>"}
// The label is trusted only when "verified" (it came from the ssh's turn entry). All text is
// shown as plain text.
// For pin/text the typed answer goes back through the reply FIFO (a 0600 pipe in
// a 0700 directory under $XDG_RUNTIME_DIR) on a child process's stdin, as
// "OK:<answer>" or "CANCEL". Touch mode only shows the key; ssh ends it by
// killing the askpass, which then calls hide.

import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import qs.Ui
import "AskpassModel.js" as AskpassModel
import "InstallPaths.js" as InstallPaths

Item {
  id: root

  IpcHandler {
    target: "ssh-askpass-seat"
    function status(): string {
      return JSON.stringify({version: 3, completeContext: true, requestCleanup: true, combinedApproval: true})
    }
  }

  // Injected by the Omarchy plugin host.
  property var shell: null
  property var manifest: null

  property string fontFamily: Style.font.menuFamily
  // Same surfaces as the polkit dialog, but its own accent, so a remote SSH login never looks
  // like a local root prompt: the polkit accent's opposite hue follows the theme. Grey themes
  // use blue. A colliding or low-contrast theme override selects another visible accent.
  // Override with [ssh-askpass] accent / border in shell.toml.
  property color preferredAccent: {
    var override = Color.pick("ssh-askpass.accent", "")
    if (override) return override
    var a = Color.polkit.accent
    if (a.hslSaturation < 0.2) return "#3fa7d6"
    return Qt.hsla((a.hslHue + 0.5) % 1, Math.min(a.hslSaturation, 0.85), Math.min(Math.max(a.hslLightness, 0.58), 0.72), 1)
  }
  property color background: Color.polkit.background
  property color foreground: Color.polkit.text
  property color accent: selectAccent(preferredAccent, [Color.polkit.accent])
  property var borderSpec: Border.surfaceSpec("ssh-askpass", "border", accent, Math.max(1, Style.space(2)), "border-alpha")
  property color scrim: Color.polkit.scrim
  readonly property int cornerRadius: Style.cornerRadius
  property int contentMargin: Style.spacing.panelPadding
  property int fieldHeight: Math.max(Style.space(42), Style.spacing.controlHeight)

  property bool opened: false
  property string mode: "pin"
  property string prompt: ""
  property string label: ""
  property string requestingMachine: ""
  property string seatDetails: ""
  property string requestKey: ""
  property var cancelArgs: []
  // The label came from the ssh's turn entry; false: "unverified host" and the warning box.
  property bool verified: false
  // A prompt the server sent (keyboard-interactive): shown as text, never in PIN mode.
  property bool serverPrompt: false
  property bool clearPrompt: false
  // The askpass predicts another prompt right after this one (see AskpassModel.afterSubmit).
  property string nextPrompt: "none"
  // A preview ("preview": true in the payload): drawn from the payload, writes no reply, takes no
  // input; Escape closes it. See AskpassModel.previewOptions.
  property bool preview: false
  // "git" for git's own HTTPS prompt (the askpass checked its parent), else "ssh".
  property string kind: "ssh"
  property var previewOpts: AskpassModel.previewOptions({})
  // Answered, holding the card for the predicted next prompt.
  property bool waiting: false
  property int pinRetries: -1
  // The gate's reading of the one plugged-in key (spec v2.2): a fingerprint sensor with fingers
  // enrolled, and its fingerprint tries. The touch view then asks for a finger and counts those.
  property bool bio: false
  property int uvRetries: -1
  // "Next: ..." from `auth-turn list --json`, polled while the card is open.
  property string queueText: ""
  property string replyPath: ""
  property bool submitted: false
  // "reverse" (accent fill, dark text) or "plain" (card background, accent text): [ssh-askpass]
  // label-style in shell.toml, or a payload's labelStyle (used for previews).
  property string labelStyleOverride: ""
  // FIDO keys plugged in (from the askpass); with the polkit dialog's setting it decides the pulse.
  property int keyCount: 0
  // [polkit] security-key-icon-blink, shared with the polkit dialog: always | multiple | never.
  readonly property bool blinkKey: {
    var s = String(Color.shellValues["polkit.security-key-icon-blink"] || "").trim().toLowerCase()
    if (s === "always") return true
    if (s === "never" || s === "none" || s === "off") return false
    return keyCount > 1
  }
  readonly property bool labelReversed: (labelStyleOverride || Color.pick("ssh-askpass.label-style", "reverse")) !== "plain"
  readonly property bool touchMode: mode === "touch"
  // The key view: a touch, or holding for ssh's next prompt (dimmed key, no field, like polkit's).
  readonly property bool keyView: touchMode || waiting
  // A login as root gets a warning under the card, in the theme's urgent colour; so does a prompt
  // with no matching turn entry, which could be anything.
  readonly property bool rootLogin: AskpassModel.warnUnverified(verified, kind) || (kind !== "git" && /^root@/.test(label))
  readonly property var pinInfo: AskpassModel.pinNote(mode === "pin" ? pinRetries : -1, keyCount)
  readonly property bool pinNoteShown: pinInfo.level !== "none" && !waiting
  readonly property var fingerInfo: AskpassModel.fingerNote(bio && touchMode ? uvRetries : -1, keyCount)
  readonly property bool fingerNoteShown: fingerInfo.level !== "none" && !waiting
  // Shown in clear: a host-key question, or what the askpass marked "clear" (a git username);
  // every other answer (PIN, server password, key passphrase) is masked.
  readonly property bool clearText: AskpassModel.showClear(mode, serverPrompt, prompt, clearPrompt)
  // Same glyph and hint as the polkit dialog: [polkit] security-key-icon / -hint in shell.toml.
  readonly property string securityKeyGlyph: glyphFromSetting(Color.shellValues["polkit.security-key-icon"], "U+F43D")
  // Always shown (unlike polkit's optional hint): say what the touch is for.
  readonly property string touchHint: AskpassModel.keyHint(waiting, keyCount, bio)
  readonly property string sshAction: waiting ? "Waiting for SSH login" : touchMode ? touchHint :
    mode === "confirm" ? "Press Enter to approve SSH" : mode === "approve-pin" ? "Enter PIN and approve SSH" :
    mode === "pin" ? "Enter PIN to log in" : "Answer to log in"
  // Keep the action control below the complete route and approval context, like the remote
  // privilege card. The control still uses the polkit-sized key square or a wide input field.
  readonly property int cardHeight: fieldHeight + contentMargin * 2
  readonly property int inputCardWidth: Math.min(Style.space(540), panel.width - Style.gapsOut * 2)
  readonly property int cardWidth: keyView ? cardHeight : inputCardWidth
  // Whether the question fits the field, measured with the field's font against its width (the
  // input card's width less its margins and the padlock column).
  readonly property bool questionFits: questionMetrics.advanceWidth <= inputCardWidth - contentMargin * 2 - Style.space(40)
  readonly property string placeholder: AskpassModel.placeholder(mode, prompt, serverPrompt, questionFits)
  // The lines above the question (host, fingerprint), shown in full under the card.
  readonly property string promptDetail: AskpassModel.promptDetail(mode, prompt, serverPrompt, questionFits)
  readonly property var messages: AskpassModel.cardMessages({keyView: keyView, hint: touchHint,
                                                              finger: fingerNoteShown ? fingerInfo : null,
                                                              pin: pinNoteShown ? pinInfo : null,
                                                              detail: promptDetail, action: sshAction, queue: queueText, seatDetails: seatDetails, requestingMachine: requestingMachine})
  readonly property var displayMessages: messages
  readonly property var diagnostics: AskpassModel.diagnosticMessages({seatDetails: seatDetails})
  property bool diagnosticsExpanded: false
  onRequestKeyChanged: diagnosticsExpanded = false


  function glyphFromSetting(value, fallback) {
    var s = String(value || "").trim()
    var match = s.match(/^U\+([0-9A-Fa-f]{4,6})$/)
    if (match) {
      var cp = parseInt(match[1], 16)
      if (cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF)) return String.fromCodePoint(cp)
    } else if (s && Array.from(s).length === 1) {
      return s
    }
    return fallback ? glyphFromSetting(fallback) : ""
  }

  function linearChannel(value) {
    return value <= 0.04045 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4)
  }

  function luminance(value) {
    return 0.2126 * linearChannel(value.r) + 0.7152 * linearChannel(value.g) +
           0.0722 * linearChannel(value.b)
  }

  function contrast(first, second) {
    var a = luminance(first)
    var b = luminance(second)
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
  }

  function colorDistance(first, second) {
    return Math.hypot(first.r - second.r, first.g - second.g, first.b - second.b)
  }

  function selectAccent(preferred, exclusions) {
    var choices = [preferred, Qt.rgba(0.25, 0.65, 0.84, 1), Qt.rgba(0.67, 0.40, 0.81, 1),
                   Qt.rgba(0.91, 0.63, 0.24, 1), Qt.rgba(0.13, 0.45, 0.52, 1),
                   Qt.rgba(0.39, 0.23, 0.52, 1)]
    var best = choices[0]
    var bestScore = -1
    for (var index = 0; index < choices.length; index++) {
      var candidate = choices[index]
      var readability = contrast(candidate, background)
      var separation = 2
      for (var other = 0; other < exclusions.length; other++)
        separation = Math.min(separation, colorDistance(candidate, exclusions[other]))
      if (candidate.a >= 0.9 && readability >= 3 && separation >= 0.28) return candidate
      var score = Math.min(candidate.a / 0.9, readability / 3, separation / 0.28)
      if (score > bestScore) { best = candidate; bestScore = score }
    }
    return best
  }

  function accentTextColor(fill) {
    return contrast(Qt.rgba(20 / 255, 20 / 255, 20 / 255, 1), fill) >=
           contrast(Qt.rgba(1, 1, 1, 1), fill) ? "#141414" : "#ffffff"
  }

  // Keeps line breaks (a host-key question's lines); drops carriage returns.
  function boundedLines(value, maximum) {
    return String(value === undefined || value === null ? "" : value).replace(/\r/g, "").substring(0, maximum)
  }

  function bounded(value, maximum) {
    return String(value === undefined || value === null ? "" : value).replace(/[\r\n]+/g, " ").substring(0, maximum)
  }

  // The label pill above the card, worded like polkit's "Authorize running ...":
  // "Authorize SSH: root@office-tower-omarchy", or "Authorize SSH: unverified host".
  function labelText() {
    return AskpassModel.labelText(label, verified, kind)
  }

  function open(payloadJson) {
    var p = ({})
    try { p = JSON.parse(payloadJson || "{}") || ({}) } catch (e) { p = ({}) }
    if (p.action === "close") {
      if (AskpassModel.closeMatches(requestKey, p.requestKey)) dismiss(false)
      return
    }
    requestKey = /^[0-9a-f]{12}$/.test(String(p.requestKey || "")) ? String(p.requestKey) : ""
    // A new request replaces any unanswered one; tell its askpass it was cancelled.
    if (opened && replyPath && !submitted) reply("CANCEL")
    var m = String(p.mode || "pin")
    mode = ["pin", "text", "touch", "confirm", "approve-pin"].indexOf(m) === -1 ? "pin" : m
    prompt = boundedLines(p.prompt, 1700)
    label = bounded(p.label, 120)
    requestingMachine = bounded(p.requestingMachine, 120)
    seatDetails = bounded(p.seatDetails, 1800)
    cancelArgs = AskpassModel.cancelCommand(InstallPaths.authTurn, p.cancelSeq, p.cancelStart)
    verified = p.verified === true
    kind = p.kind === "git" ? "git" : "ssh"
    serverPrompt = p.serverPrompt === true
    clearPrompt = p.clear === true
    nextPrompt = String(p.next || "none")
    var n = Math.round(Number(p.keyCount))
    keyCount = isFinite(n) && n >= 0 && n < 100 ? n : 0
    var r = Math.round(Number(p.pinRetries))
    pinRetries = isFinite(r) && r >= 0 && r < 100 ? r : -1
    bio = p.bio === true
    var u = Math.round(Number(p.uvRetries))
    uvRetries = isFinite(u) && u >= 0 && u < 100 ? u : -1
    labelStyleOverride = ["reverse", "plain"].indexOf(String(p.labelStyle || "")) === -1 ? "" : String(p.labelStyle)
    preview = p.preview === true
    previewOpts = AskpassModel.previewOptions(preview ? p : {})
    if (seatDetails && !preview && cancelArgs.length === 0) return
    replyPath = preview ? "" : String(p.reply || "")
    if (!preview && (mode !== "touch" || replyPath) && !AskpassModel.replyPathOk(replyPath)) {
      console.warn("ntw.ssh-askpass: refusing reply path", replyPath)
      replyPath = ""
      return
    }
    handoffTimer.stop()
    waiting = preview && p.waiting === true
    submitted = false
    answerInput.text = ""
    queueText = preview ? AskpassModel.previewQueue(p.queue) : ""
    opened = true
    Qt.callLater(refocus)
  }

  // Called by the shell's hide (the askpass calls it when ssh is done with a touch).
  function close() {
    handoffTimer.stop()
    waiting = false
    if (replyPath && !submitted) reply("CANCEL")
    opened = false
    queueText = ""
    answerInput.text = ""
  }

  function dismiss(cancelRequest) {
    if (cancelRequest !== false && !preview && cancelArgs.length) {
      var cancellation = cancelProcess.createObject(root, {command: ["timeout", "1"].concat(cancelArgs)})
      if (cancellation) cancellation.running = true
    }
    close()
    if (root.shell && typeof root.shell.hide === "function")
      root.shell.hide((root.manifest && root.manifest.id) || "ntw.ssh-askpass")
  }

  function reply(message) {
    if (!replyPath) return
    replyProc.message = message + "\n"
    // Only into an existing FIFO: if the askpass is gone, a plain redirect would create a regular
    // file holding the answer. The timeout covers a FIFO whose reader has already exited.
    replyProc.command = ["timeout", "5", "sh", "-c", "[ -p \"$1\" ] && [ -O \"$1\" ] && dd of=\"$1\" conv=nocreat status=none", "sh", replyPath]
    replyPath = ""
    replyProc.running = true
  }

  function submitResponse() {
    if (touchMode || submitted || preview) return
    if (mode === "approve-pin" && answerInput.text.length === 0) return
    submitted = true
    reply("OK:" + (mode === "confirm" ? "yes" : answerInput.text))
    answerInput.text = ""
    var then = AskpassModel.afterSubmit(mode, nextPrompt, seatDetails !== "" && cancelArgs.length > 0)
    if (then.view === "close") {
      dismiss(false)
      return
    }
    // No close and reopen: the next summon updates the card in place.
    if (then.view === "touch") mode = "touch"
    else waiting = true
    Qt.callLater(refocus)
    if (then.ms > 0) {
      handoffTimer.interval = then.ms
      handoffTimer.restart()
    }
  }

  // A predicted prompt that never came (a wrong PIN, an unreadable flag): close.
  Timer {
    id: handoffTimer
    interval: 3000
    onTriggered: root.dismiss(false)
  }

  function refocus() {
    if (!opened) return
    if (keyView) keyCatcher.forceActiveFocus()
    else answerInput.forceActiveFocus()
  }

  // Writes the answer into the askpass's FIFO on stdin, so it never appears in argv.
  Process {
    id: replyProc
    property string message: ""
    stdinEnabled: true
    onStarted: {
      write(message)
      message = ""
      stdinEnabled = false
    }
    onExited: stdinEnabled = true
  }

  // Each request owns its cancellation command; another card need not wait for it to exit.
  Component {
    id: cancelProcess
    Process { onExited: destroy() }
  }

  // The queue line: who waits behind this prompt, from the installed auth-turn (none from the repo).
  Process {
    id: queueProc
    command: [InstallPaths.authTurn, "list", "--json"]
    stdout: StdioCollector { id: queueOut; waitForEnd: true }
    onExited: root.queueText = root.opened ? AskpassModel.nextLine(AskpassModel.queueEntries(queueOut.text)) : ""
  }

  Timer {
    interval: 1000
    repeat: true
    triggeredOnStart: true
    running: root.opened && !root.preview && InstallPaths.authTurn !== ""
    onTriggered: if (!queueProc.running) queueProc.running = true
  }

  TextMetrics {
    id: questionMetrics
    font.family: root.fontFamily
    font.pixelSize: Style.font.body
    text: AskpassModel.question(root.prompt, root.serverPrompt)
  }

  PanelWindow {
    id: panel
    visible: root.opened
    anchors { top: true; bottom: true; left: true; right: true }
    color: "transparent"
    WlrLayershell.namespace: "omarchy-ssh-askpass"
    WlrLayershell.layer: WlrLayer.Overlay
    WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive
    exclusionMode: ExclusionMode.Ignore

    Rectangle {
      anchors.fill: parent
      color: root.scrim
    }

    // Preview backdrop: an empty theme-coloured window with the theme's window border, so a
    // screenshot shows the card alone.
    Rectangle {
      visible: root.preview && root.previewOpts.backdrop
      width: AskpassModel.PREVIEW_BACKDROP.width
      height: AskpassModel.PREVIEW_BACKDROP.height
      anchors.centerIn: parent
      color: root.background
      border.color: root.previewOpts.border || root.accent
      border.width: root.previewOpts.borderWidth
    }

    MouseArea {
      anchors.fill: parent
      onClicked: root.refocus()
    }

    Flickable {
      id: promptScroll
      anchors.fill: parent
      contentWidth: width
      contentHeight: promptStack.height
      clip: true
      boundsBehavior: Flickable.StopAtBounds
      Item {
        id: promptStack
        width: promptScroll.width
        height: Math.max(promptScroll.height, root.cardHeight + contextHeading.height + Style.space(10) + (root.rootLogin ? rootWarningBox.height + Style.space(10) : 0) + (contextCard.visible ? contextCard.height + Style.space(8) : 0) + (diagnosticsCard.visible ? diagnosticsCard.height + Style.space(8) : 0) + Style.space(32))
        BorderSurface {
          id: card
          width: root.cardWidth
          height: root.cardHeight
          radius: root.cornerRadius
          anchors.centerIn: parent
          anchors.verticalCenterOffset: (contextHeading.height + Style.space(10) +
                                         (root.rootLogin ? rootWarningBox.height + Style.space(10) : 0) +
                                         (contextCard.visible ? contextCard.height + Style.space(8) : 0) -
                                         (diagnosticsCard.visible ? diagnosticsCard.height + Style.space(8) : 0)) / 2
          color: root.background
          borderSpec: root.borderSpec
          padding: root.contentMargin

          MouseArea { anchors.fill: parent; onClicked: root.refocus() }

          Item {
            id: keyCatcher
            anchors.fill: parent
            focus: true
            Keys.priority: Keys.BeforeItem
            Keys.onPressed: function(event) {
              if (event.key === Qt.Key_Escape) {
                root.dismiss()
                event.accepted = true
              } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                root.submitResponse()
                event.accepted = true
              }
            }
          }

          // Touch mode: the key alone, pulsing, as in the polkit dialog.
          OpticalGlyph {
            id: waitingGlyph
            anchors.centerIn: parent
            width: Math.round(root.fieldHeight * 0.7)
            height: width
            visible: root.keyView
            text: root.securityKeyGlyph
            fontFamily: root.fontFamily
            fontSize: Math.round(root.fieldHeight * 0.7)
            color: root.waiting ? Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.4) : root.accent

            SequentialAnimation {
              running: root.touchMode && root.opened && root.blinkKey
              loops: Animation.Infinite
              onRunningChanged: if (!running) waitingGlyph.opacity = 1
              NumberAnimation { target: waitingGlyph; property: "opacity"; to: 0.25; duration: 450; easing.type: Easing.InOutSine }
              NumberAnimation { target: waitingGlyph; property: "opacity"; to: 1; duration: 450; easing.type: Easing.InOutSine }
            }
          }

          Row {
            visible: !root.keyView
            anchors.fill: parent
            anchors.topMargin: card.contentTopInset
            anchors.rightMargin: card.contentRightInset
            anchors.bottomMargin: card.contentBottomInset
            anchors.leftMargin: card.contentLeftInset
            spacing: Style.space(14)

            Text {
              // The key for a security key PIN, the padlock for anything else ssh asks.
              textFormat: Text.PlainText
              text: root.mode === "pin" ? root.securityKeyGlyph : ""
              color: root.accent
              font.family: root.fontFamily
              font.pixelSize: Style.font.iconLarge
              width: Style.space(26)
              height: root.fieldHeight
              horizontalAlignment: Text.AlignHCenter
              verticalAlignment: Text.AlignVCenter
            }

            Item {
              width: parent.width - Style.space(40)
              height: root.fieldHeight

              TextInput {
                id: answerInput
                anchors.fill: parent
                verticalAlignment: TextInput.AlignVCenter
                activeFocusOnPress: true
                clip: true
                selectionColor: Util.alpha(root.accent, 0.45)
                selectedTextColor: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.iconLarge
                echoMode: root.clearText ? TextInput.Normal : TextInput.Password
                passwordCharacter: "•"
                color: root.foreground
                cursorVisible: activeFocus && !root.submitted
                readOnly: root.submitted || root.preview || root.mode === "confirm"
                enabled: root.opened
                onAccepted: root.submitResponse()
                Keys.onPressed: function(event) {
                  if (event.key === Qt.Key_Escape) {
                    root.dismiss()
                    event.accepted = true
                  }
                }
              }

              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                text: root.placeholder
                color: root.foreground
                opacity: 0.36
                font.family: root.fontFamily
                font.pixelSize: root.mode === "pin" ? Style.font.iconLarge : Style.font.body
                elide: Text.ElideRight
                visible: answerInput.text.length === 0
              }

              Rectangle {
                width: Math.max(1, Style.space(2))
                height: Style.space(24)
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                color: root.foreground
                visible: answerInput.activeFocus && answerInput.text.length === 0 && !root.submitted
              }

              MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.LeftButton
                onClicked: answerInput.forceActiveFocus()
              }
            }
          }
        }

        Rectangle {
          id: contextHeading
          width: Math.min(labelTextItem.implicitWidth + Style.space(24), panel.width - Style.gapsOut * 2)
          height: Math.max(Style.space(28), labelTextItem.implicitHeight + Style.space(8))
          anchors.horizontalCenter: card.horizontalCenter
          anchors.bottom: root.rootLogin ? rootWarningBox.top : contextCard.visible ? contextCard.top : card.top
          anchors.bottomMargin: Style.space(root.rootLogin ? 6 : 10)
          radius: root.cornerRadius
          // Reversed, like the root warning: the dialog's accent as the fill.
          color: root.labelReversed ? root.accent : root.background

          Text {
            id: labelTextItem
            textFormat: Text.PlainText
            anchors.fill: parent
            anchors.leftMargin: Style.space(12)
            anchors.rightMargin: Style.space(12)
            text: root.labelText()
            // Choose dark or light text by measured contrast with the accent fill.
            color: root.labelReversed ? root.accentTextColor(root.accent) : root.accent
            font.bold: root.labelReversed
            font.family: root.fontFamily
            font.pixelSize: Style.font.bodySmall
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
          }
        }

        // The complete verified context precedes the action control. This mirrors the remote root
        // card's heading, route, submitted description, seat, expiry, state, then input order.
        Rectangle {
          id: contextCard
          visible: root.displayMessages.length > 0
          width: root.inputCardWidth
          height: Math.min(messageColumn.implicitHeight + Style.space(10) * 2,
                           Math.max(Style.space(120), panel.height - root.cardHeight - Style.space(root.rootLogin ? 110 : 76)))
          anchors.horizontalCenter: card.horizontalCenter
          anchors.bottom: card.top
          anchors.bottomMargin: Style.space(8)
          radius: root.cornerRadius
          color: root.background
          border.color: root.accent
          border.width: Math.max(1, Style.space(1))

          Flickable {
            anchors.fill: parent
            anchors.margins: Style.space(10)
            clip: true
            contentWidth: width
            contentHeight: messageColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: messageColumn
              width: parent.width
              spacing: Style.space(7)

              Repeater {
                model: root.displayMessages
                delegate: Rectangle {
                  required property var modelData
                  readonly property bool description: modelData.level === "description"
                  width: messageColumn.width
                  height: (description ? Math.min(Style.space(160), messageText.implicitHeight) : messageText.implicitHeight) + (description ? Style.space(16) : 0)
                  radius: description ? root.cornerRadius : 0
                  color: root.background
                  border.color: description ? root.accent : "transparent"
                  border.width: description ? Math.max(1, Style.space(1)) : 0

                  Flickable {
                    anchors.fill: parent
                    anchors.margins: parent.description ? Style.space(8) : 0
                    contentWidth: width
                    contentHeight: messageText.implicitHeight
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                  Text {
                    id: messageText
                    width: parent.width
                    textFormat: Text.PlainText
                    text: modelData.text
                    horizontalAlignment: ["text", "route", "metadata", "description"].indexOf(modelData.level) !== -1 ? Text.AlignLeft : Text.AlignHCenter
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                    color: modelData.level === "error" || modelData.level === "warn" ? Color.polkit.textError : root.foreground
                    opacity: modelData.level === "muted" || modelData.level === "metadata" ? 0.66 : 1
                    font.bold: modelData.level === "error" || modelData.level === "route"
                    font.family: modelData.level === "description" ? "monospace" : root.fontFamily
                    font.pixelSize: ["text", "metadata", "description"].indexOf(modelData.level) !== -1 ? Style.font.bodySmall : Style.font.body
                  }
                  }
                }
              }
            }
          }
        }


        Rectangle {
          id: diagnosticsCard
          visible: root.diagnostics.length > 0
          width: root.inputCardWidth
          height: diagnosticsColumn.implicitHeight + Style.space(20)
          anchors.horizontalCenter: card.horizontalCenter
          anchors.top: card.bottom
          anchors.topMargin: Style.space(8)
          color: root.background
          radius: root.cornerRadius
          Column {
            id: diagnosticsColumn
            width: parent.width - Style.space(20)
            x: Style.space(10)
            y: Style.space(10)
            spacing: Style.space(7)
            Text {
              width: parent.width
              textFormat: Text.PlainText
              text: (root.diagnosticsExpanded ? "▾ " : "▸ ") + "Diagnostics"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.bodySmall
              activeFocusOnTab: true
              Accessible.role: Accessible.Button
              Accessible.name: "Diagnostics"
              Accessible.description: root.diagnosticsExpanded ? "Expanded" : "Collapsed"
              Keys.onPressed: function(event) {
                if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter || event.key === Qt.Key_Space) {
                  root.diagnosticsExpanded = !root.diagnosticsExpanded
                  event.accepted = true
                } else if (event.key === Qt.Key_Escape) {
                  root.dismiss()
                  event.accepted = true
                }
              }
              MouseArea { anchors.fill: parent; onClicked: root.diagnosticsExpanded = !root.diagnosticsExpanded }
            }
            Repeater {
              model: root.diagnosticsExpanded ? root.diagnostics : []
              delegate: Text {
                required property var modelData
                width: diagnosticsColumn.width
                textFormat: Text.PlainText
                text: modelData.text
                color: root.foreground
                font.family: "monospace"
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WrapAnywhere
              }
            }
          }
        }
        // Between the "Authorize SSH" heading and the verified context.
        Rectangle {
          id: rootWarningBox
          visible: root.rootLogin
          width: Math.min(rootWarning.implicitWidth + Style.space(24), panel.width - Style.gapsOut * 2)
          height: Math.max(Style.space(28), rootWarning.implicitHeight + Style.space(8))
          anchors.horizontalCenter: card.horizontalCenter
          anchors.bottom: contextCard.visible ? contextCard.top : card.top
          anchors.bottomMargin: Style.space(10)
          radius: root.cornerRadius
          // Solid red with white text (about 6.5:1 contrast): red text on the dark card was hard to
          // read. Override with [ssh-askpass] root-warning / root-warning-text in shell.toml.
          color: Color.pick("ssh-askpass.root-warning", "#b91c1c")

          Text {
            id: rootWarning
            textFormat: Text.PlainText
            anchors.fill: parent
            anchors.leftMargin: Style.space(12)
            anchors.rightMargin: Style.space(12)
            text: root.verified ? "!! SSH ROOT ACCESS REQUESTED !!" : "!! UNVERIFIED SSH PROMPT !!"
            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            color: Color.pick("ssh-askpass.root-warning-text", "#ffffff")
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
            font.bold: true
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
          }
        }

        // A preview is marked on screen, so it can never pass for a real prompt.
        Rectangle {
          visible: root.preview && root.previewOpts.tag
          width: previewTagText.implicitWidth + Style.space(8) * 2
          height: previewTagText.implicitHeight + Style.space(3) * 2
          anchors.right: card.right
          anchors.top: card.top
          anchors.margins: Style.space(4)
          radius: Style.space(3)
          color: root.foreground
          opacity: 0.85

          Text {
            id: previewTagText
            anchors.centerIn: parent
            textFormat: Text.PlainText
            text: "PREVIEW"
            color: root.background
            font.bold: true
            font.family: root.fontFamily
            font.pixelSize: Math.round(Style.font.bodySmall * 0.75)
          }
        }
      }
    }
  }
}
