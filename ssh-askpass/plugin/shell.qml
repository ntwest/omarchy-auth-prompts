// SSH askpass dialog for the Omarchy shell, styled like ntw.polkit.
//
// omarchy-ssh-askpass (OpenSSH's SSH_ASKPASS) summons this panel with a JSON
// payload; nothing secret travels in it:
//   {"mode":"pin"|"text"|"touch", "prompt":"...", "label":"...", "verified":bool,
//    "serverPrompt":bool, "clear":bool, "pinRetries":int, "keyCount":int, "labelStyle":"...", "reply":"<fifo>"}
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

  // Injected by the Omarchy plugin host.
  property var shell: null
  property var manifest: null

  property string fontFamily: Style.font.menuFamily
  // Same surfaces as the polkit dialog, but its own accent, so a remote SSH login never looks
  // like a local root prompt: the polkit accent's opposite hue (it follows the theme), kept light
  // enough for the dark label text. Grey themes have no hue to turn, so they get a fixed blue.
  // Override with [ssh-askpass] accent / border in shell.toml.
  property color accent: {
    var override = Color.pick("ssh-askpass.accent", "")
    if (override) return override
    var a = Color.polkit.accent
    if (a.hslSaturation < 0.2) return "#3fa7d6"
    return Qt.hsla((a.hslHue + 0.5) % 1, Math.min(a.hslSaturation, 0.85), Math.min(Math.max(a.hslLightness, 0.58), 0.72), 1)
  }
  property color background: Color.polkit.background
  property color foreground: Color.polkit.text
  property var borderSpec: Border.surfaceSpec("ssh-askpass", "border", accent, Math.max(1, Style.space(2)), "border-alpha")
  property color scrim: Color.polkit.scrim
  readonly property int cornerRadius: Style.cornerRadius
  property int contentMargin: Style.spacing.panelPadding
  property int fieldHeight: Math.max(Style.space(42), Style.spacing.controlHeight)

  property bool opened: false
  property string mode: "pin"
  property string prompt: ""
  property string label: ""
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
  property var previewOpts: AskpassModel.previewOptions({})
  // Answered, holding the card for the predicted next prompt.
  property bool waiting: false
  property int pinRetries: -1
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
  readonly property bool rootLogin: !verified || /^root@/.test(label)
  readonly property var pinInfo: AskpassModel.pinNote(mode === "pin" ? pinRetries : -1, keyCount)
  readonly property bool pinNoteShown: pinInfo.level !== "none" && !waiting
  // Shown in clear: a host-key question, or what the askpass marked "clear" (a git username);
  // every other answer (PIN, server password, key passphrase) is masked.
  readonly property bool clearText: AskpassModel.showClear(mode, serverPrompt, prompt, clearPrompt)
  // Same glyph and hint as the polkit dialog: [polkit] security-key-icon / -hint in shell.toml.
  readonly property string securityKeyGlyph: glyphFromSetting(Color.shellValues["polkit.security-key-icon"], "U+F43D")
  // Always shown (unlike polkit's optional hint): say what the touch is for.
  readonly property string touchHint: AskpassModel.keyHint(waiting, keyCount)
  readonly property bool showStatusText: keyView && touchHint.length > 0
  readonly property int hintHeight: (showStatusText || pinNoteShown) ? Style.space(26) : 0
  readonly property int cardHeight: fieldHeight + contentMargin * 2 + hintHeight
  readonly property int cardWidth: keyView
    ? (showStatusText ? Math.max(cardHeight - hintHeight, Math.ceil(hintMetrics.advanceWidth) + contentMargin * 2) : cardHeight)
    : Math.min(Style.space(312), Math.max(Style.space(260), panel.width - Style.gapsOut * 2))
  // Whether the question fits the field, measured with the field's font against its width (the
  // card's width less its margins and the padlock column).
  readonly property bool questionFits: questionMetrics.advanceWidth <= cardWidth - contentMargin * 2 - Style.space(40)
  readonly property string placeholder: AskpassModel.placeholder(mode, prompt, serverPrompt, questionFits)
  // The lines above the question (host, fingerprint), shown in full under the card.
  readonly property string promptDetail: AskpassModel.promptDetail(mode, prompt, serverPrompt, questionFits)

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
    return AskpassModel.labelText(label, verified)
  }

  function open(payloadJson) {
    var p = ({})
    try { p = JSON.parse(payloadJson || "{}") || ({}) } catch (e) { p = ({}) }
    // A new request replaces any unanswered one; tell its askpass it was cancelled.
    if (opened && replyPath && !submitted) reply("CANCEL")
    var m = String(p.mode || "pin")
    mode = ["pin", "text", "touch"].indexOf(m) === -1 ? "pin" : m
    prompt = boundedLines(p.prompt, 1700)
    label = bounded(p.label, 120)
    verified = p.verified === true
    serverPrompt = p.serverPrompt === true
    clearPrompt = p.clear === true
    nextPrompt = String(p.next || "none")
    var n = Math.round(Number(p.keyCount))
    keyCount = isFinite(n) && n >= 0 && n < 100 ? n : 0
    var r = Math.round(Number(p.pinRetries))
    pinRetries = isFinite(r) && r >= 0 && r < 100 ? r : -1
    labelStyleOverride = ["reverse", "plain"].indexOf(String(p.labelStyle || "")) === -1 ? "" : String(p.labelStyle)
    preview = p.preview === true
    previewOpts = AskpassModel.previewOptions(preview ? p : {})
    replyPath = mode === "touch" || preview ? "" : String(p.reply || "")
    if (mode !== "touch" && !preview && !AskpassModel.replyPathOk(replyPath)) {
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

  function dismiss() {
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
    submitted = true
    reply("OK:" + answerInput.text)
    answerInput.text = ""
    var then = AskpassModel.afterSubmit(mode, nextPrompt)
    if (then.view === "close") {
      dismiss()
      return
    }
    // No close and reopen: the next summon updates the card in place.
    if (then.view === "touch") mode = "touch"
    else waiting = true
    Qt.callLater(refocus)
    handoffTimer.interval = then.ms
    handoffTimer.restart()
  }

  // A predicted prompt that never came (a wrong PIN, an unreadable flag): close.
  Timer {
    id: handoffTimer
    interval: 3000
    onTriggered: root.dismiss()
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

  TextMetrics {
    id: hintMetrics
    font.family: root.fontFamily
    font.pixelSize: Style.font.body
    text: root.touchHint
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

    BorderSurface {
      id: card
      width: root.cardWidth
      height: root.cardHeight
      radius: root.cornerRadius
      anchors.centerIn: parent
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
        anchors.verticalCenterOffset: root.showStatusText ? -root.hintHeight / 2 : 0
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

      Text {
        visible: root.showStatusText
        textFormat: Text.PlainText
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: root.contentMargin
        text: root.touchHint
        color: root.foreground
        opacity: 0.66
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
      }

      Text {
        visible: root.pinNoteShown
        textFormat: Text.PlainText
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: root.contentMargin
        text: root.pinInfo.text
        color: root.pinInfo.level === "muted" ? root.foreground : Color.polkit.textError
        opacity: root.pinInfo.level === "muted" ? 0.66 : 1
        font.bold: root.pinInfo.level === "critical"
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
      }

      Row {
        visible: !root.keyView
        anchors.fill: parent
        anchors.topMargin: card.contentTopInset
        anchors.rightMargin: card.contentRightInset
        anchors.bottomMargin: card.contentBottomInset + (root.pinNoteShown ? root.hintHeight : 0)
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
            readOnly: root.submitted || root.preview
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
      width: Math.min(labelTextItem.implicitWidth + Style.space(24), panel.width - Style.gapsOut * 2)
      height: Style.space(28)
      anchors.horizontalCenter: card.horizontalCenter
      anchors.bottom: root.rootLogin ? rootWarningBox.top : card.top
      anchors.bottomMargin: Style.space(root.rootLogin ? 6 : 10)
      radius: root.cornerRadius
      // Reversed, like the root warning: the dialog's accent as the fill, near-black text.
      color: root.labelReversed ? root.accent : root.background

      Text {
        id: labelTextItem
        textFormat: Text.PlainText
        anchors.fill: parent
        anchors.leftMargin: Style.space(12)
        anchors.rightMargin: Style.space(12)
        text: root.labelText()
        // Near-black, not the theme background: light themes would put light text on the fill.
        color: root.labelReversed ? "#141414" : root.accent
        font.bold: root.labelReversed
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideMiddle
      }
    }

    // The lines above the question (host, fingerprint, key file), on the card's background so the
    // windows behind never show through.
    Rectangle {
      id: promptDetailBox
      visible: root.promptDetail.length > 0 && !root.keyView
      // As wide as the longest line needs, from the card's width up to twice it (and the screen).
      width: Math.max(card.width, Math.min(Math.ceil(detailMetrics.advanceWidth) + Style.space(10) * 2,
                                           card.width * 2, panel.width - Style.gapsOut * 2))
      height: promptDetailText.implicitHeight + Style.space(10) * 2

      TextMetrics {
        id: detailMetrics
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
        text: AskpassModel.longestLine(root.promptDetail)
      }
      anchors.horizontalCenter: card.horizontalCenter
      anchors.top: card.bottom
      anchors.topMargin: Style.space(8)
      radius: root.cornerRadius
      color: root.background

      Text {
        id: promptDetailText
        textFormat: Text.PlainText
        anchors.fill: parent
        anchors.margins: Style.space(10)
        text: root.promptDetail
        color: root.foreground
        wrapMode: Text.WrapAtWordBoundaryOrAnywhere
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }
    }

    // The queue line: who waits behind this prompt.
    Rectangle {
      visible: root.queueText.length > 0
      width: Math.min(queueLine.implicitWidth + Style.space(12) * 2, panel.width - Style.gapsOut * 2)
      height: queueLine.implicitHeight + Style.space(6) * 2
      anchors.horizontalCenter: card.horizontalCenter
      anchors.top: promptDetailBox.visible ? promptDetailBox.bottom : card.bottom
      anchors.topMargin: Style.space(8)
      radius: root.cornerRadius
      color: root.background

      Text {
        id: queueLine
        textFormat: Text.PlainText
        anchors.fill: parent
        anchors.leftMargin: Style.space(12)
        anchors.rightMargin: Style.space(12)
        verticalAlignment: Text.AlignVCenter
        text: root.queueText
        color: root.foreground
        opacity: 0.8
        elide: Text.ElideRight
        font.family: root.fontFamily
        font.pixelSize: Style.font.bodySmall
      }
    }

    // Between the "Authorize SSH" pill and the card.
    Rectangle {
      id: rootWarningBox
      visible: root.rootLogin
      width: Math.min(rootWarning.implicitWidth + Style.space(24), panel.width - Style.gapsOut * 2)
      height: Style.space(28)
      anchors.horizontalCenter: card.horizontalCenter
      anchors.bottom: card.top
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
