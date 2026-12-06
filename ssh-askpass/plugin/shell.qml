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
import qs.Commons as Commons
import "AskpassModel.js" as AskpassModel
import "InstallPaths.js" as InstallPaths
import "AuthUi" as SharedAuth

Item {
  id: root

  // Injected by the Omarchy plugin host.
  property var shell: null
  property var manifest: null

  property string fontFamily: Commons.Style.font.menuFamily
  // Same surfaces as the polkit dialog, but its own accent, so a remote SSH login never looks
  // like a local root prompt: the polkit accent's opposite hue follows the theme. Grey themes
  // use blue. A colliding or low-contrast theme override selects another visible accent.
  // Override with [ssh-askpass] accent / border in shell.toml.
  property color preferredAccent: {
    var override = Commons.Color.pick("ssh-askpass.accent", "")
    if (override) return override
    var a = Commons.Color.polkit.accent
    if (a.hslSaturation < 0.2) return "#3fa7d6"
    return Qt.hsla((a.hslHue + 0.5) % 1, Math.min(a.hslSaturation, 0.85), Math.min(Math.max(a.hslLightness, 0.58), 0.72), 1)
  }
  property color background: Commons.Color.polkit.background
  property color foreground: Commons.Color.polkit.text
  readonly property color ordinaryAccent: selectAccent(preferredAccent, [Commons.Color.polkit.accent])
  property color accent: ordinaryAccent
  property var borderSpec: Commons.Border.surfaceSpec("ssh-askpass", "border", accent, Math.max(1, Commons.Style.space(2)), "border-alpha")
  property color scrim: Commons.Color.polkit.scrim
  readonly property int cornerRadius: Commons.Style.cornerRadius
  property int contentMargin: Commons.Style.spacing.panelPadding
  property int fieldHeight: Math.max(Commons.Style.space(42), Commons.Style.spacing.controlHeight)

  property bool opened: false
  property string mode: "pin"
  property string prompt: ""
  property string label: ""
  property string requestingMachine: ""
  property var requestingProcess: null
  property alias answerInput: authCard.input
  property alias keyCatcher: authCard.focusTarget
  readonly property var presentation: AskpassModel.presentation({mode: mode, waiting: waiting,
    label: label, kind: kind, verified: verified, prompt: prompt, serverPrompt: serverPrompt,
    clear: clearPrompt, keyCount: keyCount, bio: bio, pinRetries: pinRetries,
    uvRetries: uvRetries, requestingMachine: requestingMachine,
    queueText: queueText})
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
    var s = String(Commons.Color.shellValues["polkit.security-key-icon-blink"] || "").trim().toLowerCase()
    if (s === "always") return true
    if (s === "never" || s === "none" || s === "off") return false
    return keyCount > 1
  }
  readonly property bool labelReversed: (labelStyleOverride || Commons.Color.pick("ssh-askpass.label-style", "reverse")) !== "plain"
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
  readonly property string securityKeyGlyph: glyphFromSetting(Commons.Color.shellValues["polkit.security-key-icon"], "U+F43D")
  // Always shown (unlike polkit's optional hint): say what the touch is for.
  readonly property string touchHint: AskpassModel.keyHint(waiting, keyCount, bio)
  readonly property string sshAction: waiting ? "Waiting for SSH login" : touchMode ? touchHint :
    mode === "pin" ? "Enter PIN to log in" : "Answer to log in"
  // Keep the action control below the complete route and context. The control still uses the polkit-sized key square or a wide input field.
  readonly property int cardHeight: fieldHeight + contentMargin * 2
  readonly property int inputCardWidth: Math.min(Commons.Style.space(540), panel.width - Commons.Style.gapsOut * 2)
  readonly property int cardWidth: keyView ? cardHeight : inputCardWidth
  // Whether the question fits the field, measured with the field's font against its width (the
  // input card's width less its margins and the padlock column).
  readonly property bool questionFits: questionMetrics.advanceWidth <= inputCardWidth - contentMargin * 2 - Commons.Style.space(40)
  readonly property string placeholder: AskpassModel.placeholder(mode, prompt, serverPrompt, questionFits)
  // The lines above the question (host, fingerprint), shown in full under the card.
  readonly property string promptDetail: AskpassModel.promptDetail(mode, prompt, serverPrompt, questionFits)
  readonly property var messages: AskpassModel.cardMessages({keyView: keyView, hint: touchHint,
                                                              finger: fingerNoteShown ? fingerInfo : null,
                                                              pin: pinNoteShown ? pinInfo : null,
                                                              detail: promptDetail, action: sshAction, queue: queueText, requestingMachine: requestingMachine})
  readonly property var displayMessages: messages


  function glyphFromSetting(value, fallback) {
    var s = String(value || "").trim()
    var match = s.match(/^U\+([0-9A-Fa-f]{4,6})$/)
    if (match) {
      let cp = parseInt(match[1], 16)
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
    for (let index = 0; index < choices.length; index++) {
      let candidate = choices[index]
      let readability = contrast(candidate, background)
      let separation = 2
      for (let other = 0; other < exclusions.length; other++)
        separation = Math.min(separation, colorDistance(candidate, exclusions[other]))
      if (candidate.a >= 0.9 && readability >= 3 && separation >= 0.28) return candidate
      let score = Math.min(candidate.a / 0.9, readability / 3, separation / 0.28)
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
    // A new request replaces any unanswered one; tell its askpass it was cancelled.
    if (opened && replyPath && !submitted) reply("CANCEL")
    var m = String(p.mode || "pin")
    mode = ["pin", "text", "touch"].indexOf(m) === -1 ? "pin" : m
    prompt = boundedLines(p.prompt, 1700)
    label = bounded(p.label, 120)
    requestingMachine = bounded(p.requestingMachine, 120)
    requestingProcess = p.requestingProcess || null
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
    authCard.detailsExpanded = false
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
    if (then.ms > 0) {
      handoffTimer.interval = then.ms
      handoffTimer.restart()
    }
  }

  // A predicted prompt that never came (a wrong PIN, an unreadable flag): close.
  Timer {
    id: handoffTimer
    interval: 3000
    onTriggered: root.dismiss()
  }

  function refocus() {
    if (!opened) return
    authCard.focusInput()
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
    font.pixelSize: Commons.Style.font.body
    text: AskpassModel.question(root.prompt, root.serverPrompt)
  }

  // Quickshell creates this platform window at runtime; its base metadata is uncreatable.
  // qmllint disable uncreatable-type
  PanelWindow {
    // qmllint enable uncreatable-type
    id: panel
    visible: root.opened
    anchors { top: true; bottom: true; left: true; right: true }
    color: "transparent"
    WlrLayershell.namespace: "omarchy-ssh-askpass"
    WlrLayershell.layer: WlrLayer.Overlay
    WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive
    exclusionMode: ExclusionMode.Ignore
    Rectangle { anchors.fill: parent; color: root.scrim }
    Rectangle {
      visible: root.preview && root.previewOpts.backdrop
      anchors.horizontalCenter: authCard.parent.horizontalCenter
      y: Math.max(Commons.Style.space(16), (panel.height - authCard.anchorHeight) / 2)
      width: AskpassModel.PREVIEW_BACKDROP.width
      height: AskpassModel.PREVIEW_BACKDROP.height
      color: root.background
      border.color: root.previewOpts.border || root.accent
      border.width: root.previewOpts.borderWidth
    }
    MouseArea { anchors.fill: parent; onClicked: authCard.focusInput() }
    SharedAuth.AuthCard {
      id: authCard
      objectName: "authCard"
      anchors.horizontalCenter: authCard.parent.horizontalCenter
      y: Math.max(Commons.Style.space(16), (panel.height - authCard.anchorHeight) / 2)
      width: Math.min(authCard.implicitWidth, panel.width - Commons.Style.gapsOut * 2)
      height: Math.min(authCard.implicitHeight, panel.height - authCard.y - Commons.Style.space(16))
      requestKind: root.kind === "git" ? "Git" : "SSH"
      title: root.presentation.title
      subtitle: root.presentation.subtitle
      description: root.presentation.description
      iconOnly: root.presentation.iconOnly === true
      status: root.presentation.status
      warning: root.presentation.warning
      detailRows: root.presentation.details
      requestingProcess: root.requestingProcess
      processUnavailableText: "Requesting process: Unavailable"
      requestIdentity: root.replyPath
      promptLabel: root.presentation.promptLabel
      submitLabel: root.presentation.submitLabel
      submitOnEnter: true
      showInput: root.presentation.showInput
      showSubmit: root.presentation.showSubmit
      secret: !root.clearText
      inputReadOnly: root.submitted
      submitEnabled: !root.submitted
      preview: root.preview
      previewTag: root.previewOpts.tag
      accent: root.accent
      background: root.background
      foreground: root.foreground
      fontFamily: root.fontFamily
      icon: root.securityKeyGlyph
      blinkIcon: root.touchMode && root.blinkKey
      dimIcon: root.waiting
      onSubmitRequested: {
        if (root.presentation.hostQuestion) root.answerInput.text = "yes"
        root.submitResponse()
      }
      onCancelRequested: root.dismiss()
    }
  }
}
