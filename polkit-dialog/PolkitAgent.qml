import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Services.Polkit
import Quickshell.Wayland
import qs.Commons
import qs.Ui
import "PolkitModel.js" as PolkitModel
import "InstallPaths.js" as InstallPaths

Item {
  id: root

  property string fontFamily: Style.font.menuFamily
  // Bound to the central [polkit] section in shell.toml via Color.qml.
  property color accent: Color.polkit.accent
  property color background: Color.polkit.background
  property color foreground: Color.polkit.text
  property color border: Color.polkit.border
  property color borderError: Color.polkit.borderError
  property var borderSpec: Border.surfaceSpec("polkit", errorFlash ? "border-error" : "border", errorFlash ? borderError : border, Math.max(1, Style.space(2)), "border-alpha")
  property color scrim: Color.polkit.scrim
  // [polkit] label-style = "reverse" in shell.toml: the "Authorize running ..." label as a solid
  // accent box with dark or light bold text, whichever reads better on the accent (added
  // 2026-10-05, from ntw.ssh-askpass). Default "plain" is the stock look.
  readonly property bool labelReversed: (previewing && previewOpts.labelStyle ? previewOpts.labelStyle : Color.pick("polkit.label-style", "plain")) === "reverse"
  readonly property real accentLuminance: 0.2126 * linear(accent.r) + 0.7152 * linear(accent.g) + 0.0722 * linear(accent.b)
  readonly property color reversedLabelText: accentLuminance > 0.18 ? "#141414" : "#ffffff"
  readonly property int cornerRadius: Style.cornerRadius
  property int contentMargin: Style.spacing.panelPadding
  property int fieldHeight: Math.max(Style.space(42), Style.spacing.controlHeight)

  property bool closing: false
  property bool submitted: false
  property string currentMessage: ""
  property string currentPrompt: ""
  property string currentSupplementary: ""
  property bool responseRequired: false
  property bool responseVisible: false
  property bool failed: false
  property bool errorFlash: false
  // pam_fprintd appears in the polkit PAM stack (a sensor is enrolled).
  property bool fingerprintConfigured: false
  // Lid shut right now — the reader is physically unreachable, so we fall back
  // to the password even when a sensor is enrolled. Refreshed per request.
  property bool laptopClosed: false
  // pam_u2f appears in the polkit PAM stack (a FIDO2 security key is set up).
  property bool securityKeyConfigured: false
  // `cue` is on the pam_u2f line, so pam_u2f announces a found key.
  property bool securityKeyCueConfigured: false
  // Evidence this request involves a registered, plugged-in key: pam_u2f's
  // touch message or PIN prompt arrived. Reset per request, not per PAM
  // round: Quickshell keeps the last info message across rounds, so a repeat
  // of the same message after a wrong password raises no change signal.
  property bool securityKeyCueSeen: false
  // fido2-token -L has answered for this request (0 devices is a real answer).
  property bool securityKeyDevicesCounted: false
  // The response just submitted answered a security key PIN prompt. PAM then
  // waits on the touch without asking for input, so the key stays on screen
  // instead of "Checking...".
  property bool pinSubmitted: false
  property int shakeOffset: 0

  // Preview: the card drawn from a described state (`omarchy-shell ntw.polkit preview '<json>'`),
  // never while a real request is active; it takes no input and Escape only ends it.
  property bool previewing: false
  property var previewOpts: PolkitModel.previewOptions({})
  property var previewSaved: ({})
  // C2: each request has a companion (auth-turn polkit-session, one per cookie) that decides whether
  // its card is up. A new request's window is held back up to 1 s (holdingBack, spec v2.3) while
  // the companion confirms; it stays hidden while the companion says "waiting" (its helper claimed
  // and the root waiter seen running): no layer, scrim, focus or keyboard grab then.
  // Any PAM conversation event shows the card at once, whatever the companion says
  // (PolkitModel.cardVisible): PAM speaks only after the root waiter let pam_u2f run or skipped it.
  property string companionState: ""
  // The companion's waiting-notice token for this request (validated by the model; "" without one),
  // and the token whose toast this card already dismissed.
  property string companionToken: ""
  property string dismissedToken: ""
  property bool dismissAgain: false
  property bool shownTold: false
  // The companion's `bio` (spec v2.2): the plugged-in key has a fingerprint sensor, so the hint asks
  // for a finger. It never opens the key; false without a reading.
  property bool companionBio: false
  // The companion's `pinRetries` (spec v2.5): the key's tries, read at the turn; -1 unknown.
  property int companionPinRetries: -1
  property bool pamSeen: false
  property bool inputGuard: false
  property bool shownBeforeClose: false
  property var companions: ({})
  property string queueText: ""
  readonly property bool dialogVisible: PolkitModel.cardVisible({previewing: previewing, closing: closing,
    shownBeforeClose: shownBeforeClose, active: polkitAgent.isActive, pamSeen: pamSeen,
    companion: companionState, holding: holdingBack})
  // We show one method at a time. Fingerprint owns the dialog while PAM is
  // waiting on the reader (lid open, sensor enrolled); the moment PAM asks for
  // a password — including immediately when the lid is shut and the clamshell
  // gate skips pam_fprintd — we switch to the password field instead.
  readonly property bool fingerprintMode: fingerprintConfigured && !laptopClosed && dialogVisible && !responseRequired && !submitted && !errorFlash
  // Security key mode follows the same rule as fingerprint: while PAM waits
  // without asking for input, show the key. pam_u2f fails straight away when
  // no registered key is plugged in, and after its timeout when nobody touches
  // it; the next module's password prompt then brings the field back.
  //
  // The key only shows once a key is known to be in play: with `cue`, after
  // pam_u2f's message or PIN prompt (it sends neither when no registered key
  // is plugged in); without `cue`, once fido2-token counted a device. Until
  // then securityKeyPending shows an empty card, so a request with no key goes
  // straight to the password field without flashing the key.
  readonly property bool securityKeyEvidence: securityKeyCueConfigured ? securityKeyCueSeen : (securityKeyDevicesCounted && securityKeyDeviceCount > 0)
  readonly property bool securityKeyMode: securityKeyConfigured && securityKeyEvidence && dialogVisible && !responseRequired && !errorFlash && (!submitted || pinSubmitted)
  readonly property bool securityKeyPending: securityKeyConfigured && !securityKeyEvidence && !fingerprintMode && dialogVisible && !responseRequired && !errorFlash && !submitted
  readonly property bool waitingMode: fingerprintMode || securityKeyMode || securityKeyPending
  // While a key is unconfirmed the card stays transparent: the dimmed screen,
  // the "Authorize running" label and the keyboard grab are already there, and
  // the card appears once there is something to show (usually within 100 ms).
  // If PAM stays silent, the empty card appears after pendingRevealTimer so a
  // stuck request is still visible. Transparent rather than hidden, so the key
  // catcher keeps focus and Escape works throughout.
  property bool pendingRevealed: false
  // Cancelling a request does not stop pam_u2f waiting for a touch: polkit's helper keeps the key's
  // device lock until the key times out (~30 s) or is touched (polkit then refuses the late result),
  // and a new request's helper waits behind it in silence. security-key-status.py (read-only) lists
  // helpers holding a key's lock; one older than this request is such an orphan, and the card says
  // so at once instead of waiting silently.
  property real requestStartedMs: 0
  // Requests are cancelled while the session is locked: PAM starts as soon as a request arrives, so
  // a touch on a security key (or a finger on a reader) at the lock screen would approve a request
  // nobody can see (confirmed 2026-09-16: /usr/bin/true ran as root 7.5 s before unlock). Labels of
  // blocked requests are shown in one notification after unlock.
  property var blockedWhileLocked: []
  property bool securityKeyOrphanSeen: false
  // Name of another program holding the key (ssh, a fido2 tool): the card names it and suggests no
  // touch, since a touch would approve that program's request.
  property string securityKeyOtherHolder: ""
  // Another program using the key (lock holder, or a process with the device open such as Brave).
  property string securityKeyInUseBy: ""
  // A lockless opener: the kind that can wedge the applet, not merely delay the authentication.
  property string securityKeyRiskyOpener: ""
  readonly property bool cardShown: !securityKeyPending || pendingRevealed || securityKeyOrphanSeen || securityKeyOtherHolder !== "" || securityKeyRiskyOpener !== ""
  // The dimmed key while a plugged-in key is not confirmed yet: held by something else, or slow.
  readonly property bool securityKeyWaitingGlyph: securityKeyPending && securityKeyDeviceCount > 0 && (securityKeyOrphanSeen || securityKeyOtherHolder !== "" || securityKeyRiskyOpener !== "" || pendingRevealed)
  readonly property bool showSecurityKeyGlyph: securityKeyMode && (!fingerprintMode || PolkitModel.messageLooksSecurityKey(currentSupplementary))
  // Icon and hint come from [polkit] in shell.toml, like the dialog's colours:
  // security-key-icon = "U+F43D" (or the glyph), security-key-hint = "text" or none.
  // A machine-level ~/.config/omarchy/shell.toml overrides the theme's.
  readonly property string securityKeyGlyph: PolkitModel.glyphFromSetting(Color.shellValues["polkit.security-key-icon"], "U+F43D")
  // FIDO devices plugged in, refreshed per request, to word the default hint.
  property int securityKeyDeviceCount: 0
  readonly property string securityKeyHint: PolkitModel.securityKeyHint(Color.shellValues["polkit.security-key-hint"], securityKeyDeviceCount, companionBio)
  // One line under the key: the touch hint in key mode (if enabled), or a status while pending.
  readonly property string statusText: PolkitModel.securityKeyStatusText({
    keyMode: showSecurityKeyGlyph,
    hint: securityKeyHint,
    pending: securityKeyPending,
    orphaned: securityKeyOrphanSeen,
    riskyOpener: securityKeyRiskyOpener,
    otherHolder: securityKeyOtherHolder,
    revealed: pendingRevealed,
    deviceCount: securityKeyDeviceCount,
    cancelledLabel: cancelledLabel
  })
  readonly property bool showStatusText: waitingMode && statusText.length > 0
  // Under the password field: why PAM skipped a plugged-in key without asking for a touch.
  readonly property string passwordNote: PolkitModel.securityKeyPasswordNote({
    passwordPrompt: responseRequired && !pinRequested && securityKeyConfigured,
    riskyOpener: securityKeyRiskyOpener,
    cueSeen: securityKeyCueSeen,
    inUseBy: securityKeyInUseBy
  })
  readonly property bool showPasswordNote: !waitingMode && passwordNote.length > 0
  // security-key-icon-blink = always | multiple | never (default multiple).
  readonly property bool blinkSecurityKeyIcon: showSecurityKeyGlyph && PolkitModel.securityKeyBlink(Color.shellValues["polkit.security-key-icon-blink"], securityKeyDeviceCount)
  // pam_u2f asks for the key's PIN before the touch when PIN verification is on.
  readonly property bool pinRequested: responseRequired && PolkitModel.promptLooksSecurityKeyPin(currentPrompt)
  // Two card sizes only: a square that frames the key or fingerprint icon, and a wide input card
  // (room for a long passphrase; longer input scrolls). Everything else the card says goes in the
  // message box under it.
  readonly property var localContext: PolkitModel.localPresentation({message: currentMessage,
    mode: pinRequested ? "pin" : showSecurityKeyGlyph ? "key" : fingerprintMode ? "fingerprint" :
      waitingMode ? "waiting" : responseRequired ? "password" : "waiting"})
  readonly property string localAction: errorFlash || failed ? "Authentication failed" :
    submitted ? "Checking local authentication" : pinRequested ? "Enter PIN to authorize this local action" :
    showSecurityKeyGlyph ? "Touch the selected key to authorize this local action" :
    fingerprintMode ? "Scan your finger to authorize this local action" :
    responseRequired ? "Enter password to authorize this local action" : "Waiting for local authentication"
  readonly property int cardHeight: fieldHeight + contentMargin * 2
  readonly property int inputCardWidth: Math.min(Style.space(540), panel.width - Style.gapsOut * 2)
  readonly property int cardWidth: waitingMode ? cardHeight : inputCardWidth
  readonly property var messages: PolkitModel.cardMessages({status: statusText, showStatus: showStatusText,
                                                            note: passwordNote, showNote: showPasswordNote,
                                                            pin: pinRequested && !errorFlash ? PolkitModel.pinTriesNote(companionPinRetries, securityKeyDeviceCount) : null,
                                                            queue: queueText})

  function linear(c) {
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)
  }

  function authorizationLabel(message) {
    return PolkitModel.authorizationLabel(message)
  }

  function loadPamConfig(raw) {
    fingerprintConfigured = PolkitModel.fingerprintConfiguredFromPamConfig(raw)
    securityKeyConfigured = PolkitModel.securityKeyConfiguredFromPamConfig(raw)
    securityKeyCueConfigured = PolkitModel.securityKeyCueConfiguredFromPamConfig(raw)
  }

  function refreshLidState() {
    if (!laptopClosedProc.running) laptopClosedProc.running = true
  }

  function refreshSecurityKeyStatus() {
    if (securityKeyConfigured && dialogVisible && !securityKeyStatusProc.running) securityKeyStatusProc.running = true
  }

  function refreshSecurityKeyDevices() {
    if (securityKeyConfigured && !securityKeyDevicesProc.running) securityKeyDevicesProc.running = true
  }

  function resetSnapshot() {
    companionState = ""
    companionToken = ""
    dismissedToken = ""
    dismissAgain = false
    shownTold = false
    companionBio = false
    companionPinRetries = -1
    pamSeen = false
    currentMessage = ""
    currentPrompt = ""
    currentSupplementary = ""
    responseRequired = false
    responseVisible = false
    failed = false
    errorFlash = false
    submitted = false
    pinSubmitted = false
    // Key evidence belongs to one request; clear it so the next dialog's first
    // frame cannot show the key from the request before.
    securityKeyCueSeen = false
    securityKeyDevicesCounted = false
    keyFallbackReported = false
    securityKeyDeviceCount = 0
    pendingRevealed = false
    securityKeyOrphanSeen = false
    securityKeyOtherHolder = ""
    securityKeyInUseBy = ""
    securityKeyRiskyOpener = ""
    queueText = ""
    passwordInput.text = ""
  }

  property bool keyFallbackReported: false

  function reportKeyFallback() {
    if (previewing || keyFallbackReported || !securityKeyConfigured || securityKeyCueSeen ||
        !responseRequired || PolkitModel.promptLooksSecurityKeyPin(currentPrompt) ||
        PolkitModel.promptLooksFingerprint(currentPrompt) || securityKeyDeviceCount !== 1) return
    var companion = currentCompanion()
    if (companion) { companion.send("key-fallback"); keyFallbackReported = true }
  }

  function syncFromFlow() {
    var flow = polkitAgent.flow
    if (!flow) return

    currentMessage = String(flow.message || "Authentication is needed...")
    currentPrompt = String(flow.inputPrompt || "")
    currentSupplementary = String(flow.supplementaryMessage || "")
    responseRequired = !!flow.isResponseRequired
    responseVisible = !!flow.responseVisible
    failed = !!flow.failed

    // Spec v2.5: PAM moved on after a PIN answer: the companion re-reads the tries (wrong-PIN notice).
    if (PolkitModel.pinAnswerFailed({pinSubmitted: pinSubmitted, responseRequired: responseRequired,
                                     prompt: currentPrompt, failed: failed, message: currentSupplementary})) {
      pinSubmitted = false
      var pc = currentCompanion()
      if (pc) pc.send("pin-failed")
    }

    if (responseRequired) {
      submitted = false
      pinSubmitted = false
      // A password prompt before pam_u2f reached a plugged-in key: find out who has the key, so the
      // field can say why (a browser request makes pam_u2f fail within ~0.1 s).
      if (securityKeyConfigured && !securityKeyCueSeen && !PolkitModel.promptLooksSecurityKeyPin(currentPrompt))
        refreshSecurityKeyStatus()
    }

    // pam_u2f sends its touch message or PIN prompt only for a registered key
    // that is plugged in.
    if (securityKeyConfigured && ((currentSupplementary && !PolkitModel.promptLooksFingerprint(currentSupplementary)) || PolkitModel.promptLooksSecurityKeyPin(currentPrompt))) {
      if (!securityKeyCueSeen) {
        var keyCompanion = currentCompanion()
        if (keyCompanion) keyCompanion.send("key-cue")
      }
      securityKeyCueSeen = true
      // pam_u2f has reached the key, so whatever held it before is gone.
      securityKeyOrphanSeen = false
      securityKeyOtherHolder = ""
    securityKeyInUseBy = ""
    }
    reportKeyFallback()
  }

  function preview(payloadJson) {
    if (polkitAgent.isActive) return "busy"
    var p = ({})
    try { p = JSON.parse(payloadJson || "{}") || ({}) } catch (e) { return "bad json" }
    var st = PolkitModel.previewState(p)
    if (!previewing) {
      previewSaved = {fingerprint: fingerprintConfigured, securityKey: securityKeyConfigured,
                      cue: securityKeyCueConfigured, cancelledLabel: cancelledLabel}
    }
    closeTimer.stop()
    closing = false
    resetSnapshot()
    previewOpts = PolkitModel.previewOptions(p)
    fingerprintConfigured = st.fingerprint
    laptopClosed = false
    securityKeyConfigured = st.securityKey
    securityKeyCueConfigured = true
    currentMessage = st.message
    currentPrompt = st.prompt
    responseRequired = st.responseRequired
    securityKeyCueSeen = st.cueSeen
    securityKeyDeviceCount = st.deviceCount
    companionBio = st.bio
    securityKeyDevicesCounted = true
    pendingRevealed = st.mode === "waiting"
    securityKeyOtherHolder = st.otherHolder
    securityKeyInUseBy = st.inUseBy
    securityKeyOrphanSeen = st.orphanLabel !== ""
    cancelledLabel = st.orphanLabel
    errorFlash = st.failed
    queueText = st.queue
    previewing = true
    Qt.callLater(refocus)
    return "ok"
  }

  function endPreview() {
    if (!previewing) return "ok"
    previewing = false
    resetSnapshot()
    fingerprintConfigured = previewSaved.fingerprint === true
    securityKeyConfigured = previewSaved.securityKey === true
    securityKeyCueConfigured = previewSaved.cue === true
    cancelledLabel = String(previewSaved.cancelledLabel || "")
    previewOpts = PolkitModel.previewOptions({})
    return "ok"
  }

  IpcHandler {
    target: "ntw.polkit"
    function preview(payload: string): string { return root.preview(payload) }
    function endPreview(): string { return root.endPreview() }
  }

  // The flow beginFlow last ran for: the header must name the request a touch approves, whatever
  // order Quickshell signals a queued request in (handoffs/2026-10-06-polkit-dialog-flow-change-guard.md).
  property var begunFlow: null

  function beginFlow() {
    if (!PolkitModel.shouldBegin(begunFlow, polkitAgent.flow)) return
    begunFlow = polkitAgent.flow
    if (previewing) endPreview()  // a real request always wins
    closeTimer.stop()
    closing = false
    submitted = false
    pinSubmitted = false
    // A queued request can start while the previous one was flashing "Wrong",
    // and the previous request's device count must not drive the hint or pulse.
    errorTimer.stop()
    errorFlash = false
    keyFallbackReported = false
    securityKeyDeviceCount = 0
    securityKeyDevicesCounted = false
    securityKeyCueSeen = false
    pendingRevealed = false
    securityKeyOrphanSeen = false
    securityKeyOtherHolder = ""
    securityKeyInUseBy = ""
    // Without this, a queued request (or any arriving within closeTimer's 300 ms) inherits the
    // previous request's attribution and names a process that may have exited. With the key
    // unplugged in between, securityKeyStatusTimer is gated on deviceCount > 0 and never runs,
    // so nothing corrects it until PAM's password prompt.
    securityKeyRiskyOpener = ""
    passwordInput.text = ""
    refreshLidState()
    requestStartedMs = Date.now()
    pamSeen = false
    cardAppeared = false
    holdingBack = true
    holdBackTimer.restart()
    armInputGuard()
    var companion = startCompanion(polkitAgent.flow)
    companionState = companion ? companion.said : "none"
    companionToken = ""
    dismissedToken = ""
    dismissAgain = false
    shownTold = false
    refreshSecurityKeyDevices()
    syncFromFlow()
    // Quickshell starts PAM before QML hears of the request: it may have spoken already.
    if (PolkitModel.pamSpoke(polkitAgent.flow)) pamEvent()
    if (dialogVisible) {    // up at once (PAM spoke, no companion): no change signal
      cardAppeared = true
      tellCompanionShown()
      dismissWaitingNotice()
    }
    Qt.callLater(refocus)
  }

  // One companion per request cookie, tied to that flow object and never ended by flowChanged: it
  // ends when its own flow completes (stdin EOF). The cookie and label go on stdin, never argv.
  function startCompanion(flow) {
    if (!flow || InstallPaths.authTurn === "") return null
    var cookie = String(flow.cookie || "")
    if (cookie === "") return null
    if (companions[cookie]) return companions[cookie]
    var c = companionComponent.createObject(root, {flowObj: flow, cookie: cookie,
      startLine: PolkitModel.companionStartLine(cookie, flow.message, flow.actionId)})
    if (!c) return null
    var map = companions
    map[cookie] = c
    companions = map
    return c
  }

  function currentCompanion() {
    var flow = polkitAgent.flow
    return flow ? companions[String(flow.cookie || "")] || null : null
  }

  function companionSaid(cookie, line) {
    var msg = PolkitModel.companionMessage(line)
    var c = companions[cookie]
    if (!msg || !c) return
    c.said = msg.state
    var flow = polkitAgent.flow
    if (!flow || String(flow.cookie || "") !== cookie) return
    companionBio = msg.bio
    companionPinRetries = msg.pinRetries
    if (msg.state === "cancelled") cancelFromCompanion(msg.reason)
    else companionState = PolkitModel.companionStateAfter(companionState, msg.state, cardAppeared)
    if (msg.token !== "") {
      companionToken = msg.token
      if (dialogVisible) dismissWaitingNotice()   // the card was up before the companion's token
    }
  }

  // The card is up for the active request: its "waiting" toast has no more to say. The companion
  // dismisses it later too and gets `none`, which counts as done.
  function dismissWaitingNotice() {
    if (!PolkitModel.dismissNoticeOnShow({token: companionToken, active: polkitAgent.isActive,
        previewing: previewing, closing: closing, dismissed: dismissedToken})) return
    if (dismissWaitingNoticeProc.running) {   // one at a time: retried when it exits
      dismissAgain = true
      return
    }
    dismissedToken = companionToken
    dismissWaitingNoticeProc.running = true
  }

  // The card is up: the companion posts no waiting toast from now on (once per request).
  function tellCompanionShown() {
    if (shownTold || previewing || closing || !polkitAgent.isActive) return
    var c = currentCompanion()
    if (!c) return
    shownTold = true
    c.send("shown")
  }

  function companionExited(cookie) {
    var c = companions[cookie]
    if (!c) return
    var map = companions
    delete map[cookie]
    companions = map
    c.destroy()
    // A companion that died while its card was hidden: show the card (today's behaviour).
    var flow = polkitAgent.flow
    if (flow && String(flow.cookie || "") === cookie
        && (companionState === "" || companionState === "starting" || companionState === "waiting"))
      companionState = "none"
  }

  // A PAM conversation event (a prompt, an info or error message, a failure): the card shows at
  // once, and the companion hears of it so its state becomes "turn".
  function pamEvent() {
    if (pamSeen || !polkitAgent.isActive) return
    pamSeen = true
    var c = currentCompanion()
    if (c) c.send("pam")
  }

  // The companion cancels (its limit, an outside program taking the key mid-request, a click on
  // the waiting notification): cancel the flow; it writes `cancelled` once the flow has ended.
  function cancelFromCompanion(reason) {
    if (closing) return
    console.log("omarchy polkit: request cancelled by its companion: " + reason)
    passwordInput.text = ""
    submitted = false
    startClosing()
    companionState = "cancelled"
    var flow = polkitAgent.flow
    if (flow) flow.cancelAuthenticationRequest()
  }

  // Closing keeps a shown card up for the fade; a hidden one never flashes.
  function startClosing() {
    shownBeforeClose = dialogVisible
    closing = true
    closeTimer.restart()
  }

  // Spec v2.3: true for the first 1 s of a request, while its companion confirms "waiting"; the
  // window is held back meanwhile (PolkitModel.cardVisible), never past it. True between requests:
  // only holdBackTimer, started when a request becomes active or begins, clears it.
  property bool holdingBack: true
  // This request's card has been up: it stays until the request is answered or cancelled (a later
  // "waiting" from the companion never hides it again). Reset in beginFlow and when a request ends.
  property bool cardAppeared: false

  Timer {
    id: holdBackTimer
    interval: PolkitModel.holdBackMs()
    repeat: false
    onTriggered: root.holdingBack = false
  }

  // Each time a request's card appears (its first show, after the hold-back or at once, and a show
  // after a hidden wait) it ignores keys for a moment, then clears its field: typing meant for
  // another window never lands in it, and an Escape meant elsewhere never cancels the request.
  function armInputGuard() {
    inputGuard = true
    inputGuardTimer.restart()
  }

  onDialogVisibleChanged: {
    if (!dialogVisible || previewing || closing || !polkitAgent.isActive) return
    cardAppeared = true
    tellCompanionShown()
    dismissWaitingNotice()
    armInputGuard()
    Qt.callLater(refocus)
  }

  Timer {
    id: inputGuardTimer
    interval: PolkitModel.inputGuardMs()
    repeat: false
    onTriggered: {
      root.inputGuard = false
      passwordInput.text = ""
    }
  }

  Component {
    id: companionComponent

    Item {
      id: companion
      property var flowObj: null
      property string cookie: ""
      property string startLine: ""
      property string said: ""   // the last state it said (an Item's own `state` is taken)
      property bool ended: false
      property bool startWritten: false
      property var pending: []

      // The start line goes first, then any word sent before it (a PAM event or a cancel can come
      // before the process has started): Process.write is dropped until the process exists.
      function writeStart() {
        if (startWritten || !proc.running) return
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
        id: proc
        command: [InstallPaths.authTurn, "polkit-session"]
        stdinEnabled: true
        stdout: SplitParser {
          onRead: function(data) { root.companionSaid(companion.cookie, data) }
        }
        onStarted: companion.writeStart()
        onExited: root.companionExited(companion.cookie)
        // A process that fails to start never exits: clean it up here.
        onRunningChanged: if (!running && !companion.startWritten) root.companionExited(companion.cookie)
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
        proc.running = true
        writeStart()   // the process object exists at once unless the shell is still reloading
      }
    }
  }

  // Switching between the waiting icon and the field hides the item that had
  // focus (e.g. "Wrong" clears back to the key icon while PAM waits again), so
  // move focus explicitly or Escape stops reaching keyCatcher.
  onWaitingModeChanged: Qt.callLater(refocus)

  function refocus() {
    if (!dialogVisible) return
    // In fingerprint mode there is no field to type into — park focus on the
    // key catcher so Escape still cancels; otherwise focus the password field.
    if (waitingMode) keyCatcher.forceActiveFocus()
    else passwordInput.forceActiveFocus()
  }

  function submitResponse() {
    if (previewing || inputGuard) return
    var flow = polkitAgent.flow
    if (!flow || !flow.isResponseRequired) return
    pinSubmitted = pinRequested
    submitted = true
    errorFlash = false
    flow.submit(passwordInput.text)
    passwordInput.text = ""
    keyCatcher.forceActiveFocus()
  }

  // Optional notice when a cancelled request leaves pam_u2f waiting on a key (setting
  // security-key-orphan-notify = on). Checked shortly after the cancel, only for cancels that were
  // not already reported as blocked while locked.
  function checkOrphanAfterCancel() {
    if (!securityKeyConfigured || !PolkitModel.securityKeyOrphanNotify(Color.shellValues["polkit.security-key-orphan-notify"])) return
    if (!(securityKeyCueSeen || securityKeyDeviceCount > 0)) return
    orphanCheckTimer.restart()
  }

  function blockWhileLocked() {
    if (previewing || closing || !polkitAgent.isActive) return
    var label = authorizationLabel(currentMessage)
    console.log("omarchy polkit: request cancelled while the session is locked: " + label)
    blockedWhileLocked = blockedWhileLocked.concat([label])
    cancelRequest(true)
  }

  // What the user last cancelled, so a following request's card can say whose leftover wait holds
  // the key. Kept two minutes (pam_u2f can wait ~30 s per registered key).
  property string cancelledLabel: ""
  Timer {
    id: cancelledLabelTimer
    interval: 120000
    onTriggered: root.cancelledLabel = ""
  }

  // The card now explains a held key itself, so take the notification down when one shows.
  onSecurityKeyOrphanSeenChanged: {
    if (!securityKeyOrphanSeen || !orphanNoticeActive) return
    orphanNoticeActive = false
    dismissOrphanNoticeProc.running = true
    console.log("omarchy polkit: card explains the held key, dismissing notice")
  }

  function cancelRequest(lockedCancel) {
    if (previewing) {
      endPreview()
      return
    }
    if (!lockedCancel) {
      cancelledLabel = authorizationLabel(currentMessage)
      cancelledLabelTimer.restart()
      checkOrphanAfterCancel()
    }
    var flow = polkitAgent.flow
    passwordInput.text = ""
    submitted = false
    startClosing()
    // The flow can complete inside cancelAuthenticationRequest (stdin closes then): say cancel first.
    var c = currentCompanion()
    if (c) c.send("cancel")
    if (flow) flow.cancelAuthenticationRequest()
  }

  function triggerFailureFeedback() {
    // Set errorFlash first: with submitted cleared first, securityKeyPending is
    // briefly true and the card is marked hidden in between.
    errorFlash = true
    submitted = false
    pinSubmitted = false
    passwordInput.text = ""
    errorTimer.restart()
    shakeAnimation.restart()
    Qt.callLater(refocus)
  }

  Timer {
    id: closeTimer
    interval: 300
    repeat: false
    onTriggered: {
      closing = false
      resetSnapshot()
    }
  }

  // With a FIDO device plugged in, pam_u2f needs ~0.6 s before its touch
  // message (helper start, device listing, ~170 ms silent check per credential
  // per key; measured 2026-09-16), so wait longer before showing the empty card.
  Timer {
    id: pendingRevealTimer
    interval: root.securityKeyDevicesCounted && root.securityKeyDeviceCount > 0 ? 1500 : 400
    repeat: false
    running: root.securityKeyPending && !root.pendingRevealed
    onTriggered: root.pendingRevealed = true
  }
  onSecurityKeyDevicesCountedChanged: if (pendingRevealTimer.running) pendingRevealTimer.restart()

  Timer {
    id: errorTimer
    interval: 1200
    repeat: false
    onTriggered: root.errorFlash = false
  }

  SequentialAnimation {
    id: shakeAnimation
    NumberAnimation { target: root; property: "shakeOffset"; to: -8; duration: 35; easing.type: Easing.OutQuad }
    NumberAnimation { target: root; property: "shakeOffset"; to: 8; duration: 50; easing.type: Easing.InOutQuad }
    NumberAnimation { target: root; property: "shakeOffset"; to: 0; duration: 55; easing.type: Easing.OutQuad }
  }
  FileView {
    path: "/etc/pam.d/polkit-1"
    watchChanges: true
    printErrors: false
    onLoaded: root.loadPamConfig(text())
    onLoadFailed: {
      root.fingerprintConfigured = false
      root.securityKeyConfigured = false
      root.securityKeyCueConfigured = false
    }
    onFileChanged: reload()
  }

  // Lock state while a request is active (hidden while it waits, too): at once when it begins, then
  // every 500 ms, so a request arriving while locked is cancelled before pam_u2f reaches a key
  // (~300 ms), one left open when the screen locks is cancelled within half a second, and a turn
  // granted while locked never starts pam_u2f under the lock.
  Process {
    id: sessionLockProc
    command: ["omarchy-hyprland-session-locked"]
    onExited: function(exitCode) {
      var state = PolkitModel.sessionLockState(exitCode)
      if (state === "locked") root.blockWhileLocked()
      else if (state === "unknown") console.warn("omarchy polkit: session lock state unknown, request allowed")
    }
  }

  Timer {
    id: sessionLockTimer
    interval: 500
    repeat: true
    triggeredOnStart: true
    running: polkitAgent.isActive && !root.closing && !root.previewing
    onTriggered: if (!sessionLockProc.running) sessionLockProc.running = true
  }

  // After unlock, tell the user what was blocked.
  Process {
    id: unlockCheckProc
    command: ["omarchy-hyprland-session-locked"]
    onExited: function(exitCode) {
      if (PolkitModel.sessionLockState(exitCode) === "locked") return
      if (root.blockedWhileLocked.length === 0 || blockedKeyCheckProc.running) return
      root.blockedLabels = root.blockedWhileLocked
      root.blockedWhileLocked = []
      blockedKeyCheckProc.running = true
    }
  }

  Timer {
    interval: 1000
    repeat: true
    running: root.blockedWhileLocked.length > 0
    onTriggered: if (!unlockCheckProc.running) unlockCheckProc.running = true
  }

  // At unlock: one notice for what was blocked (it stays), and, if the cancelled request is still
  // waiting on a key, the separate "Security key still waiting" notice that goes away on release.
  property var blockedLabels: []

  Process {
    id: blockedKeyCheckProc
    command: ["/usr/bin/python3", decodeURIComponent(String(Qt.resolvedUrl("security-key-status.py")).replace(/^file:\/\//, ""))]
    stdout: StdioCollector { id: blockedKeyCheckOut; waitForEnd: true }
    onExited: {
      blockedNoticeProc.command = PolkitModel.notifyCommand("normal", "Privileged request blocked", PolkitModel.blockedWhileLockedText(root.blockedLabels))
      blockedNoticeProc.running = true
      if (PolkitModel.securityKeyOrphanAfterCancel(PolkitModel.securityKeyStatusFromJson(blockedKeyCheckOut.text)) && !orphanNoticeProc.running)
        orphanNoticeProc.running = true
    }
  }

  Process {
    id: blockedNoticeProc
  }

  Timer {
    id: orphanCheckTimer
    interval: 600
    repeat: false
    onTriggered: if (!orphanCheckProc.running) orphanCheckProc.running = true
  }

  Process {
    id: orphanCheckProc
    command: ["/usr/bin/python3", decodeURIComponent(String(Qt.resolvedUrl("security-key-status.py")).replace(/^file:\/\//, ""))]
    stdout: StdioCollector { id: orphanCheckOut; waitForEnd: true }
    onExited: {
      if (!PolkitModel.securityKeyOrphanAfterCancel(PolkitModel.securityKeyStatusFromJson(orphanCheckOut.text))) return
      // A dialog on screen says the same thing on its card; notify only when nothing explains the
      // blinking key.
      if (root.dialogVisible && !root.closing) {
        console.log("omarchy polkit: cancelled request left a security key waiting; the open dialog explains it")
        return
      }
      console.log("omarchy polkit: cancelled request left a security key waiting")
      orphanNoticeProc.running = true
    }
  }

  // The notice is taken off the screen once the key is released (a press or the key's timeout).
  // Omarchy's notification service keeps a toast on screen when the sender calls the freedesktop
  // CloseNotification (it only drops its reference), so the notice is dismissed through the
  // service's own IPC, by its summary.
  readonly property string orphanNoticeSummary: "Security key still waiting"
  property bool orphanNoticeActive: false
  property real orphanNoticeAt: 0
  function watchOrphanNotice() {
    orphanNoticeAt = Date.now()
    orphanNoticeActive = true
  }

  Process {
    id: orphanNoticeProc
    command: PolkitModel.notifyCommand("low", root.orphanNoticeSummary, "Clear the key with a press if you need it right away. Nothing will be approved; it stops on its own within about 30 s per key.", ["-t", "30000"])
    onExited: root.watchOrphanNotice()
  }

  Timer {
    interval: 500
    repeat: true
    running: root.orphanNoticeActive
    onTriggered: {
      // pam_u2f moves on to the next registered key after each ~29 s timeout, so with several keys
      // plugged in the wait can pass a minute; stop watching after two.
      if (Date.now() - root.orphanNoticeAt > 120000) {
        root.orphanNoticeActive = false
        return
      }
      if (!orphanWatchProc.running) orphanWatchProc.running = true
    }
  }

  Process {
    id: orphanWatchProc
    command: ["/usr/bin/python3", decodeURIComponent(String(Qt.resolvedUrl("security-key-status.py")).replace(/^file:\/\//, ""))]
    stdout: StdioCollector { id: orphanWatchOut; waitForEnd: true }
    onExited: {
      if (!root.orphanNoticeActive) return
      if (PolkitModel.securityKeyOrphanAfterCancel(PolkitModel.securityKeyStatusFromJson(orphanWatchOut.text))) return
      root.orphanNoticeActive = false
      dismissOrphanNoticeProc.running = true
      console.log("omarchy polkit: security key released, dismissing notice")
    }
  }

  Process {
    id: dismissOrphanNoticeProc
    command: ["omarchy-shell", "notifications", "dismiss", root.orphanNoticeSummary]
  }

  Process {
    id: dismissWaitingNoticeProc
    // Only a token the model validated (auth- + 4 hex digits) is ever set: dismissWaitingNotice.
    command: ["omarchy-shell", "notifications", "dismiss", root.dismissedToken]
    onExited: {
      if (!root.dismissAgain) return
      root.dismissAgain = false
      root.dismissWaitingNotice()
    }
  }

  Process {
    id: laptopClosedProc
    command: ["bash", "-c", "omarchy-hw-laptop-closed && echo closed || echo open"]
    stdout: StdioCollector { id: laptopClosedOut; waitForEnd: true }
    onExited: root.laptopClosed = String(laptopClosedOut.text || "").trim() === "closed"
  }

  Process {
    id: securityKeyDevicesProc
    // NOT fido2-token -L. That opens the key, and this runs concurrently with pam_u2f on every
    // request (beginFlow fires from onAuthenticationRequestStarted, after PAM has begun). Five
    // seconds of that overlap wedges the FIDO applet for ~30 s -- reproduced 2026-09-20. The
    // sysfs report-descriptor scan counts the same devices and opens nothing.
    command: ["/usr/bin/python3", decodeURIComponent(String(Qt.resolvedUrl("security-key-status.py")).replace(/^file:\/\//, "")), "--count"]
    stdout: StdioCollector { id: securityKeyDevicesOut; waitForEnd: true }
    onExited: (exitCode, exitStatus) => {
      if (root.previewing) return
      var text = String(securityKeyDevicesOut.text || "").trim()
      if (exitCode !== 0 || !/^[0-9]+$/.test(text)) {
        // Counted=false keeps pendingRevealTimer on its longer interval and leaves the count
        // unknown rather than asserting zero keys.
        console.warn("omarchy polkit: security key count failed (exit " + exitCode + ")")
        return
      }
      root.securityKeyDeviceCount = PolkitModel.fidoDeviceCount(text)
      root.securityKeyDevicesCounted = true
      root.reportKeyFallback()
    }
  }

  Process {
    id: securityKeyStatusProc
    command: ["/usr/bin/python3", decodeURIComponent(String(Qt.resolvedUrl("security-key-status.py")).replace(/^file:\/\//, ""))]
    stdout: StdioCollector { id: securityKeyStatusOut; waitForEnd: true }
    onExited: {
      if (root.previewing || !root.dialogVisible || root.securityKeyCueSeen) return
      var status = PolkitModel.securityKeyStatusFromJson(securityKeyStatusOut.text)
      root.securityKeyInUseBy = PolkitModel.securityKeyInUseBy(status)
      root.securityKeyRiskyOpener = PolkitModel.securityKeyRiskyOpener(status)
      if (!root.securityKeyPending) return
      root.securityKeyOrphanSeen = PolkitModel.securityKeyOrphaned(status, Date.now() - root.requestStartedMs, 300)
      root.securityKeyOtherHolder = PolkitModel.securityKeyOtherHolder(status)
    }
  }

  // Check once a key is counted, then every second while pam_u2f has not reached it.
  Timer {
    id: securityKeyStatusTimer
    interval: 1000
    repeat: true
    triggeredOnStart: true
    running: root.securityKeyPending && root.securityKeyDevicesCounted && root.securityKeyDeviceCount > 0 && !root.previewing
    onTriggered: root.refreshSecurityKeyStatus()
  }

  // The queue line: who waits behind this request, from the installed auth-turn (none from the repo).
  Process {
    id: queueProc
    command: [InstallPaths.authTurn, "list", "--json"]
    stdout: StdioCollector { id: queueOut; waitForEnd: true }
    onExited: root.queueText = root.dialogVisible && !root.previewing ? PolkitModel.nextLine(PolkitModel.queueEntries(queueOut.text)) : ""
  }

  Timer {
    interval: 1000
    repeat: true
    triggeredOnStart: true
    running: root.dialogVisible && !root.previewing && !root.closing && InstallPaths.authTurn !== ""
    onTriggered: if (!queueProc.running) queueProc.running = true
  }

  // A shell or plugin reload keeps an in-flight request, but authenticationRequestStarted does not
  // fire again: begin it (and start its companion) here.
  Component.onCompleted: if (polkitAgent.isActive && polkitAgent.flow) beginFlow()

  // Spec v2.4/v2.6: the [polkit] settings in the user's own ~/.config/omarchy/shell.toml (never a
  // theme's: Color.userShellValues), applied by a root helper. Checked shortly after the plugin
  // loads, when a setting changes and when a request ends: one probe (`auth-turn pam-settings`, as
  // the user), then the next step (PolkitModel.nextAuthStep), then a new probe, until nothing is
  // left. Never while a polkit request is active; each value once; results are notifications.
  readonly property string authOrderSetting: PolkitModel.authOrderSetting(Color.userShellValues["polkit.auth-order"])
  readonly property string authPinSetting: PolkitModel.pinSetting(Color.userShellValues["polkit.security-key-pin"])
  property var authApplied: ({})
  property bool authRefusalPending: false
  property var authAttempted: ({})
  property var authStep: ({})
  property bool authStepStarted: false
  onAuthOrderSettingChanged: checkAuthSettings()
  onAuthPinSettingChanged: {
    authApplied = PolkitModel.forgetPin(authApplied)
    authAttempted = PolkitModel.forgetPin(authAttempted)
    checkAuthSettings()
  }

  function authSettings() {
    return {order: authOrderSetting, pin: authPinSetting}
  }

  function checkAuthSettings() {
    if (InstallPaths.authTurn === "" || polkitAgent.isActive) return
    if (authProbe.running || authStepProc.running) return
    authProbe.running = true
  }

  function postAuthNotice(n) {
    Quickshell.execDetached(PolkitModel.notifyCommand(n.urgency, n.summary, n.body))
  }

  function runAuthStep(step) {
    if (!step.kind) return
    var done = Object.assign({}, authAttempted)
    done[step.key] = step.value
    authAttempted = done
    authStep = step
    if (step.kind === "notify") {
      postAuthNotice(step.notice)
      Qt.callLater(checkAuthSettings)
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
    onTriggered: root.checkAuthSettings()
  }

  // A PIN refusal waits for the key's reading to change (a PIN set, then an ssh login reads it).
  Timer {
    interval: 60000
    running: root.authRefusalPending
    repeat: true
    onTriggered: root.checkAuthSettings()
  }

  Process {
    id: authProbe
    command: [InstallPaths.authTurn, "pam-settings"]
    stdout: StdioCollector { id: authProbeOut; waitForEnd: true }
    onExited: {
      var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text),
                   active: polkitAgent.isActive, attempted: root.authAttempted, applied: root.authApplied}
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
        var ok = Object.assign({}, root.authApplied)
        ok[root.authStep.key] = root.authStep.value
        root.authApplied = ok
      }
      root.postAuthNotice(PolkitModel.authStepNotice(root.authStep, exitCode))
      Qt.callLater(root.checkAuthSettings)
    }
    // A program that cannot be started emits no exited: say so, and go on with the next step.
    onRunningChanged: if (!running && !root.authStepStarted) {
      root.postAuthNotice(PolkitModel.authStepNotice(root.authStep, -1))
      Qt.callLater(root.checkAuthSettings)
    }
  }

  PolkitAgent {
    id: polkitAgent
    path: "/org/omarchy/PolkitAgent"

    onAuthenticationRequestStarted: root.beginFlow()
    onFlowChanged: root.beginFlow()
    // Quickshell may signal this before flowChanged (final review 2 M-1): the hold-back starts here
    // too, and a request's end clears its cardAppeared and sets the next one's hold-back, so
    // dialogVisible never shows a new request from the previous one's state before beginFlow runs.
    onIsActiveChanged: {
      if (isActive) {
        root.holdingBack = true
        holdBackTimer.restart()
        root.syncFromFlow()
      } else {
        root.cardAppeared = false
        root.holdingBack = true
        root.begunFlow = null
        if (!root.closing) root.resetSnapshot()
        root.checkAuthSettings()
      }
    }
    onIsRegisteredChanged: {
      if (isRegistered) console.log("omarchy polkit agent registered")
      else console.warn("omarchy polkit agent is not registered; another agent may be running")
    }
  }

  Connections {
    target: polkitAgent.flow

    function onIsResponseRequiredChanged() {
      root.pamEvent()
      root.syncFromFlow()
      if (!polkitAgent.flow || !polkitAgent.flow.isResponseRequired) passwordInput.text = ""
      Qt.callLater(root.refocus)
    }

    function onInputPromptChanged() { root.pamEvent(); root.syncFromFlow() }
    function onResponseVisibleChanged() { root.pamEvent(); root.syncFromFlow() }
    function onSupplementaryMessageChanged() { root.pamEvent(); root.syncFromFlow() }
    function onSupplementaryIsErrorChanged() { root.pamEvent() }
    function onFailedChanged() { root.pamEvent(); root.syncFromFlow() }

    function onAuthenticationFailed() {
      root.pamEvent()
      // A wrong password: PAM starts again on the same request, with a new helper to claim.
      var c = root.currentCompanion()
      if (c) c.send("restart")
      root.syncFromFlow()
      root.triggerFailureFeedback()
    }

    function onAuthenticationSucceeded() {
      root.startClosing()
    }

    // polkit cancelled the request (its client gave up, e.g. systemctl after 25 s): an end, not a
    // limit; the companion's toast goes when its stdin closes.
    function onAuthenticationRequestCancelled() {
      root.checkOrphanAfterCancel()
      root.startClosing()
    }
  }

  PanelWindow {
    id: panel
    visible: root.dialogVisible
    anchors { top: true; bottom: true; left: true; right: true }
    color: "transparent"
    WlrLayershell.namespace: "omarchy-polkit"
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
      visible: root.previewing && root.previewOpts.backdrop
      width: PolkitModel.PREVIEW_BACKDROP.width
      height: PolkitModel.PREVIEW_BACKDROP.height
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
        height: Math.max(promptScroll.height, root.cardHeight + contextCard.height + Style.space(8) + contextHeading.height + Style.space(10) + Style.space(32))
        BorderSurface {
          id: card
          width: root.cardWidth
          height: root.cardHeight
          opacity: root.cardShown ? 1 : 0
          radius: root.cornerRadius
          anchors.centerIn: parent
          anchors.horizontalCenterOffset: root.shakeOffset
          anchors.verticalCenterOffset: (contextCard.height + Style.space(8) + contextHeading.height + Style.space(10)) / 2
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
              if (root.inputGuard) {
                event.accepted = true
                return
              }
              if (event.key === Qt.Key_Escape) {
                root.cancelRequest()
                event.accepted = true
              } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                if (root.responseRequired) root.submitResponse()
                event.accepted = true
              }
            }
          }

          // Fingerprint mode shows just the sensor icon, centered and alone \u2014 no
          // padlock, no field, no prompt text.
          OpticalGlyph {
            id: waitingGlyph
            anchors.centerIn: parent
            width: Math.round(root.fieldHeight * 0.7)
            height: width
            // Bright in key mode; dimmed while a plugged-in key is busy or slow to be reached.
            visible: root.fingerprintMode || root.securityKeyMode || root.securityKeyWaitingGlyph
            // The configured security key glyph, or nf-md-fingerprint.
            text: (root.showSecurityKeyGlyph || root.securityKeyWaitingGlyph) ? root.securityKeyGlyph : "\udb80\ude37"

            // Pulse the icon to echo the key's own blinking, so with several keys
            // plugged in the eye goes to the one that is flashing.
            SequentialAnimation {
              running: root.blinkSecurityKeyIcon
              loops: Animation.Infinite
              onRunningChanged: if (!running) waitingGlyph.opacity = 1
              NumberAnimation { target: waitingGlyph; property: "opacity"; to: 0.25; duration: 450; easing.type: Easing.InOutSine }
              NumberAnimation { target: waitingGlyph; property: "opacity"; to: 1; duration: 450; easing.type: Easing.InOutSine }
            }
            fontFamily: root.fontFamily
            fontSize: Math.round(root.fieldHeight * 0.7)
            color: root.errorFlash ? Color.polkit.textError : (root.securityKeyWaitingGlyph ? Util.alpha(root.accent, 0.4) : root.accent)
          }

          Row {
            id: cardRow
            visible: !root.waitingMode
            anchors.fill: parent
            anchors.topMargin: card.contentTopInset
            anchors.rightMargin: card.contentRightInset
            anchors.bottomMargin: card.contentBottomInset
            anchors.leftMargin: card.contentLeftInset
            spacing: Style.space(14)

            Text {
              // A key for the security key PIN, the padlock for the account password.
              text: root.pinRequested ? root.securityKeyGlyph : "\uf023"
              color: root.errorFlash ? Color.polkit.textError : root.accent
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
                id: passwordInput
                anchors.fill: parent
                verticalAlignment: TextInput.AlignVCenter
                activeFocusOnPress: true
                clip: true
                selectionColor: Util.alpha(root.accent, 0.45)
                selectedTextColor: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.iconLarge
                echoMode: root.responseVisible ? TextInput.Normal : TextInput.Password
                passwordCharacter: "\u2022"
                color: root.errorFlash ? Color.polkit.textError : root.foreground
                cursorVisible: activeFocus && !root.submitted && !root.errorFlash
                readOnly: root.submitted || root.errorFlash || root.inputGuard
                enabled: root.dialogVisible
                onAccepted: root.submitResponse()
                Keys.onPressed: function(event) {
                  if (root.inputGuard) {
                    event.accepted = true
                    return
                  }
                  if (event.key === Qt.Key_Escape) {
                    root.cancelRequest()
                    event.accepted = true
                  }
                }
              }

              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                text: root.errorFlash ? "Wrong" : (root.submitted ? "Checking..." : (root.pinRequested ? "Security key PIN" : "Enter password"))
                color: root.errorFlash ? Color.polkit.textError : root.foreground
                opacity: root.errorFlash ? 1 : 0.36
                font.family: root.fontFamily
                font.pixelSize: Style.font.iconLarge
                elide: Text.ElideRight
                visible: passwordInput.text.length === 0
              }

              Rectangle {
                width: Math.max(1, Style.space(2))
                height: Style.space(24)
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                color: root.errorFlash ? Color.polkit.textError : root.foreground
                visible: passwordInput.visible && passwordInput.activeFocus && passwordInput.text.length === 0 && !root.submitted && !root.errorFlash
              }

              MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.LeftButton
                enabled: passwordInput.visible
                onClicked: passwordInput.forceActiveFocus()
              }
            }
          }
        }

        Rectangle {
          id: contextCard
          width: root.inputCardWidth
          height: Math.min(contextColumn.implicitHeight + Style.space(20),
                           Math.max(Style.space(120), panel.height - root.cardHeight - Style.space(96)))
          anchors.horizontalCenter: card.horizontalCenter
          anchors.bottom: card.top
          anchors.bottomMargin: Style.space(8)
          color: root.background
          radius: root.cornerRadius
          border.color: root.accent
          border.width: Math.max(1, Style.space(1))
          Flickable {
            anchors.fill: parent
            anchors.margins: Style.space(10)
            contentWidth: width
            contentHeight: contextColumn.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            Column {
              id: contextColumn
              width: parent.width
              spacing: Style.space(7)
              Repeater {
                model: [root.localContext.machine, root.localContext.account, root.localContext.actionLabel]
                delegate: Text {
                  required property string modelData
                  width: contextColumn.width
                  textFormat: Text.PlainText
                  text: modelData
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.bodySmall
                  wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
              }
              Rectangle {
                width: parent.width
                height: Math.min(Style.space(160), actionText.implicitHeight) + Style.space(16)
                color: root.background
                radius: root.cornerRadius
                border.color: root.accent
                border.width: Math.max(1, Style.space(1))
                Flickable {
                  anchors.fill: parent
                  anchors.margins: Style.space(8)
                  contentWidth: width
                  contentHeight: actionText.implicitHeight
                  clip: true
                  boundsBehavior: Flickable.StopAtBounds
                  Text {
                    id: actionText
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.localContext.action
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                  }
                }
              }
              Repeater {
                model: [{text: root.localContext.method, level: "context"}, {text: root.localAction, level: "context"}].concat(root.messages)
                delegate: Text {
                  required property var modelData
                  width: contextColumn.width
                  textFormat: Text.PlainText
                  text: modelData.text
                  color: modelData.level === "error" || modelData.level === "warn" ? Color.polkit.textError : root.foreground
                  opacity: modelData.level === "muted" ? 0.66 : 1
                  font.bold: modelData.level === "error"
                  font.family: root.fontFamily
                  font.pixelSize: modelData.level === "context" ? Style.font.bodySmall : Style.font.body
                  wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
              }
            }
          }
        }

        Rectangle {
          id: contextHeading
          width: root.inputCardWidth
          height: Math.max(Style.space(28), justificationText.implicitHeight + Style.space(8))
          anchors.horizontalCenter: card.horizontalCenter
          anchors.bottom: contextCard.top
          anchors.bottomMargin: Style.space(10)
          radius: root.cornerRadius
          color: root.labelReversed ? root.accent : root.background
          Text {
            id: justificationText
            textFormat: Text.PlainText
            width: parent.width - Style.space(24)
            anchors.centerIn: parent
            text: root.localContext.heading
            color: root.labelReversed ? root.reversedLabelText : root.foreground
            font.bold: true
            font.family: root.fontFamily
            font.pixelSize: Style.font.bodySmall
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
          }
        }

        // A preview is marked on screen, so it can never pass for a real request.
        Rectangle {
          visible: root.previewing && root.previewOpts.tag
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
