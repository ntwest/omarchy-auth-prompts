// omarchy-hyprland-session-locked exit status: 0 locked, 1 unlocked, anything else unknown. Unknown
// lets the request through, so a broken check cannot make every request fail.
function sessionLockState(exitCode) {
  if (exitCode === 0) return "locked"
  if (exitCode === 1) return "unlocked"
  return "unknown"
}

// A locked host may hold a request hidden so remote-approval's `approve-pam` can race the seats, only
// when the first active polkit-1 line is exactly the strict shape of lib/pam_edit.py is_approve_pam_line
// for the `success=done` line: `auth [success=done default=ignore] pam_exec.so [quiet] [quiet_log]
// /usr/local/lib/remote-approval/approve-pam`, no argument after the program, no other option, a
// trailing comment allowed. `quiet` is not required: without it pam_exec's failure message on a seat
// that fails reaches the card as a PAM event, which cancels the hold, as intended. The `--was-refused`
// line is the second line, never the first. See docs/plans/2026-12-02-*.md.
var APPROVE_PAM = "/usr/local/lib/remote-approval/approve-pam"
var APPROVE_PAM_CONTROL = "[success=done default=ignore]"

function approvePamFirstFromPamConfig(raw) {
  var first = String(raw || "").split("\n").map(function(l) { return l.trim() })
    .filter(function(l) { return l !== "" && l.charAt(0) !== "#" })[0] || ""
  var m = first.split("#")[0].trim().match(/^auth\s+(\[[^\]]*\])\s+pam_exec\.so(?:\s+(.*))?$/)
  if (!m || m[1].replace(/\s+/g, " ") !== APPROVE_PAM_CONTROL) return false
  var rest = (m[2] || "").split(/\s+/).filter(function(t) { return t !== "" })
  var i = 0
  while (i < rest.length && (rest[i] === "quiet" || rest[i] === "quiet_log")) i++
  return i === rest.length - 1 && rest[i] === APPROVE_PAM
}

// The hold: 25 s approve-pam challenge + 5 s. The card's copy of settings.py TIMINGS["locked_hold"]
// (a test keeps them equal); under polkit_limit (60 s), so the waiter's alarm cannot fire in a hold.
var LOCKED_HOLD_MS = 30000
// A hold is provisional until the companion says `waiting` (helper claimed, so the waiter holds
// pam_u2f back). Before that a fast approve-pam step-aside would let the waiter's `none` verdict at
// claim_wait (2 s) run pam_u2f under the lock: cancel a hold not `waiting` this long after the card
// began the request (PAM started earlier). A test keeps 0.5 s of margin under settings claim_wait.
var PROVISIONAL_HOLD_MS = 1000

function lockedHoldMs() { return LOCKED_HOLD_MS }

function provisionalHoldMs() { return PROVISIONAL_HOLD_MS }

// The decision for one lock poll: "none" (carry on; a running hold ends), "hold" (stay hidden for a
// seat) or "cancel" (today's blockWhileLocked). Inputs: lock ("locked"|"unlocked"|"unknown"),
// approvePam, cue (pam_u2f has `cue`: a PAM event precedes any key prompt, the hold's tripwire),
// companion (its last state: ""|"starting"|"waiting"|"turn"|"cancelled"|"done", or "none" for no live
// companion, which counts as `turn`), pamSeen, cardAppeared (today's cancel), confirmed (the hold has
// seen `waiting`), requestAgeMs, heldMs (0 before the hold), holdMs, provisionalMs. A confirmed hold
// needs `waiting` at every poll: death, exit, `turn` or anything else cancels at once.
function lockedAction(o) {
  if (o.lock !== "locked") return "none"
  if (!o.approvePam || !o.cue || o.pamSeen || o.cardAppeared) return "cancel"
  if (o.heldMs >= o.holdMs) return "cancel"
  if (o.companion === "waiting") return "hold"
  if (o.companion === "" || o.companion === "starting") {
    return !o.confirmed && o.requestAgeMs < o.provisionalMs ? "hold" : "cancel"
  }
  return "cancel"
}

// The hold across polls: held, when it began, `waiting` seen, and `assumed` (taken without a reading
// because the first one timed out and the companion started held; the first reading settles it).
function noLockHold() { return {held: false, startMs: 0, confirmed: false, assumed: false} }

function assumedLockHold(nowMs) { return {held: true, startMs: nowMs, confirmed: false, assumed: true} }

// One lock reading for the active request: the next hold, the companion's words and whether to
// cancel. Pure; `o` is lockedAction's inputs without heldMs/confirmed, plus nowMs and flowCompleted.
//  - a completed flow is left alone (no cancel, no label: an approval may have just landed);
//  - `unknown` in a real hold counts as `locked`; in an assumed hold as unlocked (as it always did);
//  - `locked` goes out once when a hold begins, `unlocked` once when it ends;
//  - a cancel leaves the hold as it is: the card resets it when the request is torn down.
function lockTransition(prev, o) {
  if (o.flowCompleted || o.lock === "") return {hold: prev, words: [], cancel: false}   // "": no reading yet
  var lock = prev.held && !prev.assumed && o.lock === "unknown" ? "locked" : o.lock
  var action = lockedAction({lock: lock, approvePam: o.approvePam, cue: o.cue, companion: o.companion,
    pamSeen: o.pamSeen, cardAppeared: o.cardAppeared, confirmed: prev.confirmed,
    requestAgeMs: o.requestAgeMs, heldMs: prev.held ? o.nowMs - prev.startMs : 0,
    holdMs: o.holdMs, provisionalMs: o.provisionalMs})
  if (action === "cancel") return {hold: prev, words: [], cancel: true}
  if (action === "none") return {hold: prev.held ? noLockHold() : prev, words: prev.held ? ["unlocked"] : [], cancel: false}
  var confirmed = prev.confirmed || o.companion === "waiting"
  return {hold: {held: true, startMs: prev.held ? prev.startMs : o.nowMs, confirmed: confirmed, assumed: false},
    words: prev.held ? [] : ["locked"], cancel: false}
}

// Notification after unlock for requests cancelled while the screen was locked (a touch on a
// security key or fingerprint reader at the lock screen would otherwise approve them unseen).
function blockedWhileLockedText(labels) {
  var list = labels || []
  if (list.length === 0) return ""
  var last = flattenText(list[list.length - 1]).replace(/\.$/, "")
  var more = list.length > 1 ? " (and " + (list.length - 1) + " more)" : ""
  // Our own newline is the only line break; notifyCommand escapes the text for the body's rich text.
  return "Run it again if it was yours.\n" + last + more
}

// Every line separator and control character becomes a space (U+2028/2029, NEL and the other
// Unicode separators included); runs of spaces collapse; trimmed.
function flattenText(text) {
  return String(text === undefined || text === null ? "" : text)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\s]/g, " ").replace(/ +/g, " ").replace(/^ | $/g, "")
}

// Omarchy draws a notification body as rich text (StyledText): & < > " ' are escaped, "\n" stays.
function escapeStyled(text) {
  return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;")
}



// pkexec's prompt, with its command line between a backtick and a quote. The
// line can hold quotes of its own, so it runs to the last one before " as".
var pkexecPrompt = /^Authentication is (?:needed|required) to run [`']([\s\S]+)[`'] as (?:the super user|user )/i

function promptProgram(message) {
  var match = String(message || "").match(pkexecPrompt)
  return match ? match[1] : ""
}

function promptLine(line) {
  var text = String(line || "")
  return text.length > 80 ? text.slice(0, 38) + " ... " + text.slice(-37) : text
}

function matchesProgram(shown, want) {
  if (!shown || !want) return false
  if (want.charAt(0) === "/") return shown === want || shown === promptLine(want)
  var clean = want.replace(/^\.\//, "")
  var bare = "/" + clean
  if (shown.slice(-bare.length) === bare && shown.slice(0, shown.length - bare.length).indexOf(" ") === -1) return true
  if (shown.length !== 80 || shown.indexOf(" ... ") !== 38) return false
  var head = shown.slice(0, 38)
  var tail = shown.slice(-37)
  if (bare.length < 37 || tail !== bare.slice(-37)) return false
  var wantExe = "/" + clean.split(" ")[0]
  if (head.indexOf(" ") !== -1) return head.split(" ")[0].slice(-wantExe.length) === wantExe
  var lastSlash = head.lastIndexOf("/")
  return lastSlash !== -1 && wantExe.indexOf(head.slice(lastSlash)) === 0
}

function expectedLabel(message, expected, nowMs) {
  if (!expected || !expected.label || nowMs > expected.until) return ""
  return matchesProgram(promptProgram(message), String(expected.program || "")) ? String(expected.label) : ""
}

function parseRequester(text) {
  var parts = String(text || "").trim().split("\t")
  if (parts.length < 2) return null
  var mark = parts[0]
  var name = parts[1].trim()
  if (!/^[a-z0-9-]+$/.test(mark) || name === "") return null
  return { mark: mark, name: name, light: parts[2] === "1" }
}

function singleLine(text) {
  return String(text || "").replace(/\s+/g, " ").trim()
}

function authorizationLabel(message, agentName) {
  var text = String(message || "")
  var match = text.match(pkexecPrompt)
  if (match) {
    var name = singleLine(agentName)
    if (name !== "") return "Authorize " + name + " to run '" + match[1] + "'"
    return "Authorize running '" + match[1] + "'"
  }
  var clean = singleLine(text)
  match = clean.match(/^Authentication is required to format (.+)$/i)
  if (match) return "Authorize formatting of " + match[1]
  return text
}

// Heading when the requesting process is unknown. The operation comes from the action text.
var ACTION_LEAD = /^(?:Authentication is (?:needed|required) to|Privileges are required to|System policy prevents)\s+/i

function shortenTitle(phrase) {
  var limit = 120
  if (phrase.length <= limit) return phrase
  var cut = phrase.slice(0, limit)
  var space = cut.lastIndexOf(" ")
  if (space >= 40) cut = cut.slice(0, space)
  return cut.replace(/[.,;:\s]+$/, "") + "…"
}

function displayTitle(message, agentName) {
  var text = flattenText(message)
  if (!text || text === "Authorize local action") return "Authorize"
  var labeled = authorizationLabel(text, agentName)
  if (labeled !== text) return shortenTitle(labeled)
  var authenticate = text.match(/^To (.+), you need to authenticate\.?$/i)
  var phrase = authenticate ? authenticate[1] : text.replace(/\.+$/, "").replace(ACTION_LEAD, "")
      .replace(/^(?:Authentication is (?:needed|required) to|Privileges are required to|System policy prevents)$/i, "")
  phrase = phrase.replace(/\.+$/, "").trim()
  if (!phrase) return "Authorize"
  if (phrase.charAt(0) !== phrase.charAt(0).toUpperCase())
    phrase = phrase.charAt(0).toUpperCase() + phrase.slice(1)
  return shortenTitle(phrase)
}

// Preview (contact sheets, design checks): the card drawn from a described state, never from a
// real request, and it takes no input. The PREVIEW tag can be left off only on the plain
// backdrop, which exists for screenshots. The backdrop is a theme-coloured window of
// PREVIEW_BACKDROP size with the theme's window border (passed in: Hyprland owns it).
var PREVIEW_BACKDROP = {width: 760, height: 520}

function previewOptions(p) {
  p = p || {}
  var backdrop = p.backdrop === true
  var border = /^#[0-9a-fA-F]{6}([0-9a-fA-F]{2})?$/.test(String(p.border || "")) ? String(p.border) : ""
  var w = Math.round(Number(p.borderWidth))
  var style = String(p.labelStyle || "")
  return {
    tag: !(backdrop && p.tag === false),
    backdrop: backdrop,
    border: border,
    borderWidth: p.borderWidth !== undefined && isFinite(w) && w >= 0 && w <= 8 ? w : 2,
    labelStyle: ["reverse", "plain"].indexOf(style) === -1 ? "" : style
  }
}

var PREVIEW_MODES = ["password", "pin", "key", "waiting", "fingerprint"]

function previewText(value, maximum) {
  return String(value === undefined || value === null ? "" : value).replace(/[\r\n]+/g, " ").substring(0, maximum)
}

function previewState(p) {
  p = p || {}
  var mode = PREVIEW_MODES.indexOf(String(p.mode)) === -1 ? "password" : String(p.mode)
  var n = Math.round(Number(p.deviceCount))
  var asks = mode === "password" || mode === "pin"
  return {
    mode: mode,
    message: previewText(p.message, 300) || "Authentication is needed to run `/usr/bin/true' as the super user",
    prompt: mode === "pin" ? "Please enter the PIN: " : (mode === "password" ? "Password: " : ""),
    responseRequired: asks,
    failed: asks && p.failed === true,
    securityKey: mode !== "fingerprint" && p.securityKey !== false,
    fingerprint: mode === "fingerprint",
    cueSeen: mode === "key" || mode === "pin",
    deviceCount: isFinite(n) && n >= 0 && n < 10 ? n : 1,
    bio: mode === "key" && p.bio === true,
    otherHolder: mode === "waiting" ? previewText(p.otherHolder, 60) : "",
    inUseBy: mode === "password" ? previewText(p.inUseBy, 60) : "",
    orphanLabel: mode === "waiting" ? previewText(p.orphanLabel, 120) : "",
    queue: Array.isArray(p.queue) ? previewText(nextLine(p.queue), 200) : ""
  }
}

// Whether a flow still needs beginFlow: once per flow object. Quickshell can signal a queued
// request's start while `flow` still names the previous request, with flowChanged a moment later.
function shouldBegin(begun, flow) {
  return flow !== null && flow !== undefined && flow !== begun
}

// What the card says besides its field or icon, shown in one box under the card (the card itself
// keeps two fixed sizes: the icon square and the input field). Each: {text, level}.
function cardMessages(o) {
  o = o || {}
  var out = []
  if (o.showStatus && String(o.status || "").length > 0) out.push({text: String(o.status), level: "muted"})
  if (o.showNote && String(o.note || "").length > 0) out.push({text: String(o.note), level: "muted"})
  if (o.pin && o.pin.level !== "none" && o.pin.text)
    out.push({text: String(o.pin.text), level: o.pin.level === "critical" ? "error" : o.pin.level})
  if (String(o.queue || "").length > 0) out.push({text: String(o.queue), level: "muted"})
  return out
}

// ---- C2: the companion (auth-turn polkit-session), one per request cookie ---------------------
// The card stays without a window (no layer, scrim, focus or keyboard grab) while the companion
// says "waiting". Any PAM conversation event shows it at once, whatever the companion says: PAM
// speaks only after the root waiter has let pam_u2f run (or skipped it), so the key can never ask
// for a touch behind a hidden card.
var INPUT_GUARD_MS = 400          // every time a request's card appears: keys ignored, then field cleared
var HOLD_BACK_MS = 1000           // spec v2.3 (1 s since 2026-10-10): a new request's window waits this long for "waiting"
var LOCK_PROBE_MS = 800           // a companion waits this long for the card's first lock reading, then starts as unlocked
var COMPANION_STATES = ["starting", "waiting", "turn", "cancelled", "done"]

// The first stdin line: the cookie and the label (never argv, which every user can read).
// `locked` is the card's first lock reading for the request (anything but true, unknown included,
// counts as unlocked): the companion starts held, so it cannot promote before a word could reach it.
function companionStartLine(cookie, message, actionId, locked) {
  return JSON.stringify({cookie: String(cookie || ""), label: authorizationLabel(message),
                         actionId: String(actionId || ""), locked: locked === true}) + "\n"
}

// One stdout line -> {state, place, blockedBy, waitedMs, reason, bio}, or null for anything else.
function companionMessage(line) {
  var m
  try { m = JSON.parse(String(line || "")) } catch (e) { return null }
  if (!m || COMPANION_STATES.indexOf(m.state) === -1) return null
  var parsed = {token: validNoticeToken(m.token) ? m.token : "", state: m.state, place: Number(m.place) || 0, blockedBy: String(m.blockedBy || ""),
          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || ""), bio: m.bio === true,
          pinRetries: Number.isInteger(m.pinRetries) && m.pinRetries >= 0 && m.pinRetries < 100 ? m.pinRetries : -1}
  if (Object.prototype.hasOwnProperty.call(m, "requestingProcess")) parsed.requestingProcess = m.requestingProcess
  parsed.host = shownText(m.host, 64)
  return parsed
}

// Characters that draw as nothing or as blank space, so two different texts could look the same:
// format characters (bidirectional and zero-width marks among them), the combining grapheme joiner,
// Hangul and Braille blanks, variation selectors and tags. [first, last] code points.
var INVISIBLE = [[0x00ad, 0x00ad], [0x034f, 0x034f], [0x0600, 0x0605], [0x061c, 0x061c], [0x06dd, 0x06dd],
  [0x070f, 0x070f], [0x0890, 0x0891], [0x08e2, 0x08e2], [0x115f, 0x1160], [0x17b4, 0x17b5],
  [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x2800, 0x2800],
  [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff9, 0xfffb],
  [0x110bd, 0x110bd], [0x110cd, 0x110cd], [0x13430, 0x1343f], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a],
  [0xe0000, 0xe007f], [0xe0100, 0xe01ef]]

function invisible(code) {
  for (var i = 0; i < INVISIBLE.length; i++)
    if (code >= INVISIBLE[i][0] && code <= INVISIBLE[i][1]) return true
  return false
}

// Text from outside polkit's own fields (a host name) or a command, made safe to draw: one line,
// every invisible character shown as \u{X} so two texts never look alike, and at most `max`
// characters, with a count of the rest (as the remote card does).
function shownText(value, max) {
  var chars = Array.from(flattenText(typeof value === "string" ? value : "")).map(function (c) {
    var code = c.codePointAt(0)
    return invisible(code) ? "\\u{" + code.toString(16) + "}" : c
  })
  var limit = max || 512
  return chars.length > limit ? chars.slice(0, limit).join("") + "\u2026 " + (chars.length - limit) + " more characters" : chars.join("")
}

// How long the card waits for a touch, counted from when it asks for one, like the remote card's
// wait (remote-approval's card_secs is 27 s). An unanswered touch prompt is then cancelled.
var KEY_TOUCH_S = 30

// Whole seconds left before `deadline` at `now` (both wall clock seconds); 0 with none.
function secondsLeft(deadline, now) {
  return deadline > 0 ? Math.max(0, Math.ceil(deadline - now)) : 0
}

// Only a touch prompt expires; typing a password or a PIN never does.
function expiresNow(mode, deadline, now) {
  return mode === "key" && deadline > 0 && now >= deadline
}

// The command and the user from polkit's own pkexec message ("Authentication is needed to run
// `X' as the super user" or "... as user Y"): polkitd writes it, so no requester can change it.
function runCommand(message) {
  var m = flattenText(message).match(/^Authentication is (?:needed|required) to run [`']([^`']+)[`'] as (the super user|user (.+?))\.?$/i)
  return m ? {command: m[1], runAs: m[3] || "root"} : {command: "", runAs: ""}
}

// The companion's waiting-notice token: exactly notices.new_token's form (`auth-` + 4 lowercase
// hex digits), because it becomes an argv element of `omarchy-shell notifications dismiss`.
function validNoticeToken(t) {
  return typeof t === "string" && /^auth-[0-9a-f]{4}$/.test(t)
}

// Whether the card, now visible for the active request, takes down its waiting toast: it has a
// valid token, a real request is active (not closing, not a preview), and this token was not
// dismissed already.
function dismissNoticeOnShow(o) {
  if (o.previewing || o.closing || !o.active) return false
  return validNoticeToken(o.token) && o.dismissed !== o.token
}

// The companion state to keep when it says `said`. A card that has appeared stays until the
// request ends, so a later "waiting" is not taken (dialogVisible then needs no "appeared" latch,
// which was a binding loop: the latch was set from dialogVisible's own change signal). Safe
// without the latch: an appeared card was shown by pamSeen (sticky), or by a state other than
// "waiting"/"cancelled" or by the hold-back ending (holding never turns true again in a request).
function companionStateAfter(current, said, appeared) {
  if (appeared && said === "waiting") return current === "waiting" ? "turn" : current
  return said
}

// Whether the card (its window) is up. companion: "" (started, nothing said yet), "none" (no
// companion: not installed, failed), or the last state it said. `holding`: the request began less
// than HOLD_BACK_MS ago (spec v2.3). A card that has appeared stays up until the request is
// answered or cancelled (closing): the card ignores a later "waiting" (companionStateAfter). A PAM event or "turn" shows the
// card at once; "waiting" (said only with the helper claimed and the root waiter running) and a
// cancel keep a card that never appeared hidden; while the companion has not confirmed ("" or
// "starting") the window is held back, then shown.
function cardVisible(o) {
  if (o.previewing) return true
  if (o.closing) return !!o.shownBeforeClose
  if (o.driveActive) return true
  if (!o.active) return false
  if (o.lockHeld) return false   // held hidden on a locked screen for a seat's approval (lockedAction)
  if (o.pamSeen) return true
  if (o.companion === "waiting" || o.companion === "cancelled") return false
  if (o.companion === "" || o.companion === "starting") return !o.holding
  return true
}

// How long a new request's window is held back while its companion confirms (spec v2.3).
function lockProbeMs() { return LOCK_PROBE_MS }

function holdBackMs() {
  return HOLD_BACK_MS
}

// PAM has spoken on this flow: a prompt, an info or error message, a failure. The card wires every
// flow change signal to this check (and runs it when a flow begins, since Quickshell starts PAM
// before QML hears of the request).
function pamSpoke(flow) {
  if (!flow) return false
  return !!flow.isResponseRequired || String(flow.inputPrompt || "") !== "" ||
         String(flow.supplementaryMessage || "") !== "" || !!flow.failed
}

// Keys to ignore each time a request's card appears (its first show, the brief show before it
// hides, a show after a hidden wait): a card that takes the keyboard while the user types
// elsewhere must not take an Escape (it would cancel the request) or a password's first letters.
function inputGuardMs() {
  return INPUT_GUARD_MS
}

// Who waits behind this request: "Next: <label> (<requester>) · +N more" (twin of
// AskpassModel.nextLine), from `auth-turn list --json`.
function queueEntries(text) {
  try {
    var data = JSON.parse(String(text || ""))
    return data && Array.isArray(data.entries) ? data.entries : []
  } catch (e) {
    return []
  }
}

function nextLine(entries) {
  var waiting = (entries || []).filter(function(e) { return e && e.state === "waiting" })
  if (waiting.length === 0) return ""
  var first = waiting[0]
  var text = "Next: " + String(first.label || "") + (first.requester ? " (" + String(first.requester) + ")" : "")
  if (waiting.length > 1) text += " · +" + (waiting.length - 1) + " more"
  return text
}

if (typeof module !== "undefined") {
  module.exports = {
    pamSpoke: pamSpoke,
    INPUT_GUARD_MS: INPUT_GUARD_MS,
    HOLD_BACK_MS: HOLD_BACK_MS,
    holdBackMs: holdBackMs,
    lockProbeMs: lockProbeMs,
    companionStartLine: companionStartLine,
    companionMessage: companionMessage,
    cardVisible: cardVisible,
    validNoticeToken: validNoticeToken,
    dismissNoticeOnShow: dismissNoticeOnShow,
    companionStateAfter: companionStateAfter,
    inputGuardMs: inputGuardMs,
    queueEntries: queueEntries,
    nextLine: nextLine,
    sessionLockState: sessionLockState,
    approvePamFirstFromPamConfig: approvePamFirstFromPamConfig,
    lockedAction: lockedAction,
    lockTransition: lockTransition,
    noLockHold: noLockHold,
    assumedLockHold: assumedLockHold,
    provisionalHoldMs: provisionalHoldMs,
    PROVISIONAL_HOLD_MS: PROVISIONAL_HOLD_MS,
    lockedHoldMs: lockedHoldMs,
    LOCKED_HOLD_MS: LOCKED_HOLD_MS,
    blockedWhileLockedText: blockedWhileLockedText,
    authorizationLabel: authorizationLabel,
    displayTitle: displayTitle,
    cardMessages: cardMessages,
    shouldBegin: shouldBegin,
    previewOptions: previewOptions,
    previewState: previewState,
    PREVIEW_BACKDROP: PREVIEW_BACKDROP
  }
}

// ---- spec v2.4/v2.6: [polkit] settings applied by a root helper ---------------------------------
// The settings come from the user's own shell.toml only (Color.userShellValues), never from a theme.
// The plugin runs a helper only when `auth-turn pam-settings` (as the user, with the helper's own
// rules) says it would succeed with its polkit action installed, one step at a time, each setting on
// its own, once per value; never while a polkit request is active.
var APPLY_HELPER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply"
var PKEXEC = "/usr/bin/pkexec"
// The notifier the Python side runs (authprompts/base/settings.py TOOLS["notify"]), by absolute path, and the app
// name Omarchy shows in Do Not Disturb (authprompts/base/events.py APP_NAME): critical drift and refusal notices
// must not be hidden there. Every notice of the plugin goes through notifyCommand.
var NOTIFY = "/usr/share/omarchy/bin/omarchy-notification-send"
var NOTIFY_APP = "omarchy-action"
var AUTH_ORDERS = ["key-first", "finger-first"]

// The setting: "key-first", "finger-first", or "" (unset or anything else: leave the file alone).
function authOrderSetting(value) {
  var s = String(value || "").replace(/^\s+|\s+$/g, "").toLowerCase()
  return AUTH_ORDERS.indexOf(s) === -1 ? "" : s
}

// `auth-turn pam-settings` output -> {order, orderReady, pin, pinOnReady, pinOffReady, keyPin, keyPlug}
// ("" / false / "unknown" for anything unexpected).
function authProbe(text) {
  var d = {}
  try { d = JSON.parse(String(text || "")) || {} } catch (e) { d = {} }
  return {order: AUTH_ORDERS.indexOf(d.order) === -1 ? "" : d.order, orderReady: d.orderReady === true,
          pin: ["required", "off"].indexOf(d.pin) === -1 ? "" : d.pin, pinOnReady: d.pinOnReady === true,
          pinOffReady: d.pinOffReady === true,
          keyPin: ["set", "unset"].indexOf(d.keyPin) === -1 ? "unknown" : d.keyPin,
          keyPlug: typeof d.keyPlug === "string" ? d.keyPlug.substring(0, 200) : ""}
}

// The next thing to do, or {kind: ""}: {kind: "run", key, value, command} or {kind: "notify", key,
// value, notice}. `attempted` holds the value each key was last acted on, `applied` what this shell
// applied successfully; the runner records both, so nothing repeats (no retry loop) and each
// setting is decided on its own (the order first, then the PIN: neither waits for the other).
function nextAuthStep(o) {
  o = o || {}
  var p = o.probe || authProbe("")
  var done = o.attempted || {}
  if (o.active) return {kind: ""}
  var order = authOrderSetting((o.settings || {}).order)
  if (order !== "" && p.order !== "" && order !== p.order && p.orderReady && done.order !== order)
    return {kind: "run", key: "order", value: order, command: [PKEXEC, APPLY_HELPER, "--order", order]}
  return nextPinStep(o)
}

// The notifier's argv for one notice (the summary is plain text: flattened; the body is escaped,
// only its own "\n" breaks a line); `options` (such as ["-t", "30000"]) go before the text.
function notifyCommand(urgency, summary, body, options) {
  return [NOTIFY, "--app-name", NOTIFY_APP, "-u", String(urgency)].concat(options || [], [flattenText(summary), escapeStyled(body)])
}

// The result notification of one helper run (exit -1: it could not be started).
function authStepNotice(step, exitCode) {
  var command = (step.command || []).slice(1).join(" ")
  if (exitCode === 0 && step.key === "order")
    return {urgency: "normal", summary: (step.value === "key-first" ? "Security key" : "Fingerprint") + " first for polkit",
            body: "The order in /etc/pam.d/polkit-1 now follows [polkit] auth-order."}
  if (exitCode === 0 && step.key === "pin")
    return {urgency: "normal", summary: "Security key PIN on for polkit",
            body: "The pam_u2f line in /etc/pam.d/polkit-1 now asks for the PIN ([polkit] security-key-pin)."}
  return {urgency: "critical", summary: "Could not change the polkit sign-in settings",
          body: command + (exitCode < 0 ? " could not be started" : " exited " + exitCode) +
                ". It is not tried again until the setting changes; install.py install --system --check says why."}
}

if (typeof module !== "undefined") {
  Object.assign(module.exports, {
    APPLY_HELPER: APPLY_HELPER,
    PKEXEC: PKEXEC,
    NOTIFY: NOTIFY,
    notifyCommand: notifyCommand,
    authOrderSetting: authOrderSetting,
    authProbe: authProbe,
    nextAuthStep: nextAuthStep,
    authStepNotice: authStepNotice
  })
}

// ---- spec v2.5/v2.6: the polkit PIN ([polkit] security-key-pin in the user's shell.toml) --------
// The tries line under the PIN field: the SSH card's wording (AskpassModel.pinNote, a twin the model
// test compares), only with exactly one key plugged in.
function pinTriesNote(retries, keyCount) {
  var n = Number(retries)
  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
  if (n <= 1) return {text: "Last PIN attempt — another mistake blocks the key", level: "critical"}
  if (n <= 3) return {text: "Only " + n + " PIN tries left", level: "warn"}
  return {text: n + " PIN tries left", level: "muted"}
}


var PIN_SETTINGS = ["required", "off"]
var PIN_OFF_HELPER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off"

// The setting: "required", "off", or "" (unset or anything else: leave the file alone).
function pinSetting(value) {
  var s = String(value || "").replace(/^\s+|\s+$/g, "").toLowerCase()
  return PIN_SETTINGS.indexOf(s) === -1 ? "" : s
}

// The PIN's next step (nextAuthStep's second half; the order is decided on its own before it).
// - "required" wanted, the file off:
//   - turned off since this shell turned it on: a drift notice, never a silent re-apply;
//   - the plugged-in key has no PIN (its latest reading, this plug): a refusal notice, once per plug
//     and reading, and the plugin keeps checking, so a PIN set later is applied;
//   - otherwise, when the passwordless helper would succeed: run it, once per value.
// - "off" wanted, the file requiring it: that weakens authentication, so the plugin never runs it:
//   a notice says how an administrator turns it off (auth-prompts-pin-off), once.
function nextPinStep(o) {
  var p = o.probe || authProbe("")
  var done = o.attempted || {}
  var applied = o.applied || {}
  var want = pinSetting((o.settings || {}).pin)
  if (want === "" || p.pin === "" || want === p.pin) return {kind: ""}
  if (want === "off") {
    if (done.pinOff === "notified") return {kind: ""}
    return {kind: "notify", key: "pinOff", value: "notified", notice: {urgency: "normal",
      summary: "Turning the polkit PIN off needs an administrator",
      body: p.pinOffReady ? "[polkit] security-key-pin is off, but polkit still asks for the security key PIN. Run: pkexec-queued " + PIN_OFF_HELPER
                          : "[polkit] security-key-pin is off, but polkit still asks for the security key PIN, and the helper is not installed: install.py install --system"}}
  }
  if (applied.pin === "required") {
    if (done.pinDrift === "notified") return {kind: ""}
    return {kind: "notify", key: "pinDrift", value: "notified", notice: {urgency: "critical",
      summary: "The polkit PIN was turned off outside your settings",
      body: "/etc/pam.d/polkit-1 no longer asks for the security key PIN although [polkit] security-key-pin is required. It is not turned back on silently: find out who changed it, then restart the shell to apply the setting again."}}
  }
  if (p.keyPin === "unset") {
    var refusal = p.keyPlug + "|unset"
    if (done.pinRefused === refusal) return {kind: ""}
    return {kind: "notify", key: "pinRefused", value: refusal, notice: {urgency: "critical",
      summary: "Polkit PIN not turned on: your security key has no PIN",
      body: "Set a PIN on the key (ykman fido access change-pin), then use the key once (an ssh login). The setting is applied as soon as its reading shows a PIN."}}
  }
  if (p.pinOnReady && done.pin !== "required")
    return {kind: "run", key: "pin", value: "required", command: [PKEXEC, APPLY_HELPER, "--pin", "required"]}
  return {kind: ""}
}

// The PIN setting changed: what was applied or attempted for the old value no longer counts (no false
// drift alarm after off -> required). Returns a copy without the PIN's keys.
function forgetPin(map) {
  var out = Object.assign({}, map || {})
  delete out.pin
  delete out.pinDrift
  return out
}

// A refusal is waiting for the key's reading to change: the plugin keeps checking.
function pinRefusalPending(o) {
  var p = (o || {}).probe || authProbe("")
  return pinSetting(((o || {}).settings || {}).pin) === "required" && p.pin === "off" && p.keyPin === "unset"
}

if (typeof module !== "undefined") {
  Object.assign(module.exports, {
    PIN_OFF_HELPER: PIN_OFF_HELPER,
    pinTriesNote: pinTriesNote,
    pinSetting: pinSetting,
    nextPinStep: nextPinStep,
    pinRefusalPending: pinRefusalPending,
    forgetPin: forgetPin
  })
}

// The interface supplies a human action message and authentication mode, not an invocation.
function localPresentation(options) {
  var o = options || {}
  var method = "Method: local authentication"
  if (o.mode === "password") method = "Method: account password"
  else if (o.mode === "pin" || o.mode === "key") method = "Key: selected by local authentication"
  else if (o.mode === "fingerprint") method = "Method: fingerprint"
  return {heading: "Authorize local action", machine: "Machine: This machine",
    account: "Account: Local administrator", actionLabel: "Requested action",
    action: String(o.message || ""), method: method}
}

if (typeof module !== "undefined") module.exports.localPresentation = localPresentation

// The time left, as the remote card shows it, only on a touch prompt: the one the card cancels.
function countdownText(o) {
  var counting = o.mode === "key"
  return counting && o.secondsLeft > 0 ? " \u00b7 " + o.secondsLeft + " s" : ""
}

// What the remote card shows about a request, from polkit's message and this host: the remote
// card's "as <user>" line with the host (polkit's own message when neither is known), the command,
// and their rows.
function requestFacts(o, action, fallback) {
  var run = runCommand(action)
  var command = shownText(run.command, 512), runAs = shownText(run.runAs, 64), host = shownText(o.host, 64)
  var rows = []
  if (host) rows.push({text:"Host: " + host})
  if (runAs) rows.push({text:"User: " + runAs})
  if (command) rows.push({text:"Command: " + command})
  var where = host ? (runAs ? " on " : "on ") + host : ""
  return {command:command, rows:rows, subtitle:(runAs ? "as " + runAs : "") + where || fallback}
}

function drivePresentation(o) {
  var driveStatus = o.submitted ? "Unlocking drive…" : (o.failed ? "Incorrect passphrase. Try again." : "")
  var driveDetails = []
  if (o.driveDevice) driveDetails.push({text: "Device: " + shownText(o.driveDevice, 256)})
  return {
    title: shortenTitle("Unlock " + singleLine(o.driveLabel)),
    subtitle: "",
    command: "",
    status: driveStatus,
    iconOnly: false,
    warning: "",
    details: driveDetails,
    promptLabel: "Drive passphrase",
    showInput: true,
    showSubmit: true,
    submitLabel: "Unlock"
  }
}

function collectPresentationMessages(messages, details) {
  var warnings = []
  var status = ""
  for (var i = 0; i < messages.length; i++) {
    var item = messages[i]
    if (item.level === "warn" || item.level === "error") warnings.push(item.text)
    else if (String(item.text || "").indexOf("PIN tries left") === -1 && !status) status = item.text
    else details.push({text: item.text})
  }
  return {warnings: warnings, status: status}
}

function presentationStatus(o, status) {
  if (o.mode === "key") return o.bio ? "Scan your finger on the key" : (status || "Touch your security key")
  if (o.mode === "fingerprint") return "Scan your finger"
  if (o.mode === "waiting") return status || "Waiting for authentication"
  if (o.submitted) return "Checking authentication…"
  if (o.failed) return "Authentication failed. Try again."
  return status
}

function presentation(options) {
  var o = options || {}
  if (o.driveLabel) return drivePresentation(o)
  var context = o.context || {}
  // polkit's message names the requester's program path: drawn escaped, like the command.
  var rawAction = String(context.action || "Authorize local action")
  var originalAction = shownText(rawAction, 512)
  var exp = singleLine(o.expectedLabel)
  var title = exp !== "" ? shortenTitle(exp) : displayTitle(originalAction, o.agentName)
  var details = [{text: "Requested action: " + originalAction}]
  var collected = collectPresentationMessages(o.messages || [], details)
  var countdown = countdownText(o)
  var status = presentationStatus(o, collected.status) + countdown
  var facts = requestFacts(o, rawAction, originalAction)
  details = details.concat(facts.rows)
  details.push({text: "Authentication: " + (context.method || "Local authentication")})
  if (o.actionId) details.push({text: "Polkit action: " + o.actionId})
  var passiveMode = ["key", "fingerprint", "waiting"].indexOf(o.mode) !== -1
  return {
    title: title,
    subtitle: facts.subtitle,
    command: facts.command,
    status: status,
    iconOnly: !countdown && !o.submitted && !o.failed && ["key", "fingerprint"].indexOf(o.mode) !== -1,
    warning: collected.warnings.join("\n"),
    details: details,
    promptLabel: o.mode === "pin" ? "Local authorization security-key PIN" : "Account password",
    showInput: !passiveMode,
    showSubmit: !passiveMode,
    submitLabel: "Authorize"
  }
}
if (typeof module !== "undefined" && module.exports) module.exports.presentation = presentation
if (typeof module !== "undefined") Object.assign(module.exports, {shownText: shownText, secondsLeft: secondsLeft, expiresNow: expiresNow,
                                                         runCommand: runCommand, KEY_TOUCH_S: KEY_TOUCH_S,
                                                         promptProgram: promptProgram, expectedLabel: expectedLabel,
                                                         parseRequester: parseRequester, singleLine: singleLine})
