function promptLooksFingerprint(text) {
  var s = String(text || "").toLowerCase()
  return s.indexOf("finger") !== -1 || s.indexOf("fprint") !== -1 || s.indexOf("swipe") !== -1
}

function fingerprintConfiguredFromPamConfig(raw) {
  // Fingerprint is available whenever pam_fprintd appears anywhere in the auth
  // stack — it need not be the first module. A clamshell gate (pam_exec) may
  // legitimately precede it to skip fingerprint while the lid is closed.
  var lines = String(raw || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, "")
    if (!line || line.charAt(0) === "#") continue
    if (!line.match(/^auth\s+/)) continue
    if (line.indexOf("pam_fprintd.so") !== -1) return true
  }
  return false
}

// Security key (FIDO2) support. pam_u2f in the auth stack means PAM may wait
// on a key touch without asking for input, exactly like pam_fprintd waits on
// the reader, so the dialog shows a key instead of a password field until PAM
// asks for something.
function securityKeyConfiguredFromPamConfig(raw) {
  var lines = String(raw || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, "")
    if (!line || line.charAt(0) === "#") continue
    if (!line.match(/^-?auth\s+/)) continue
    if (line.indexOf("pam_u2f.so") !== -1) return true
  }
  return false
}

// `cue` on the pam_u2f auth line: pam_u2f then sends its touch message
// ("Please touch the FIDO authenticator.", or cue_prompt) only after it has
// found a plugged-in key holding a registered credential, right before the
// key starts blinking. That message is the dialog's proof a key is in play.
function securityKeyCueConfiguredFromPamConfig(raw) {
  var lines = String(raw || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].replace(/^\s+|\s+$/g, "")
    if (!line || line.charAt(0) === "#") continue
    if (!line.match(/^-?auth\s+/)) continue
    if (line.indexOf("pam_u2f.so") === -1) continue
    var tokens = line.split(/\s+/)
    for (var j = 0; j < tokens.length; j++) {
      if (tokens[j] === "cue") return true
    }
  }
  return false
}

// pam_u2f asks "Please enter the PIN: " before the touch when PIN verification
// is on. A PIN goes to the key, which blocks itself after 8 wrong tries, so the
// field must never look like the account password field.
function promptLooksSecurityKeyPin(text) {
  return /\bPIN\b/.test(String(text || ""))
}

// pam_u2f's cue ("Please touch the FIDO authenticator.") or systemd's wording
// for tokens. Used only to pick the key glyph when fingerprint is also set up.
function messageLooksSecurityKey(text) {
  var s = String(text || "").toLowerCase()
  return s.indexOf("fido") !== -1 || s.indexOf("security key") !== -1 || s.indexOf("security token") !== -1
}

// [polkit] security-key-icon in shell.toml: a code point such as "U+F43D" (the parser keeps it a
// plain string) or one pasted character. Anything else (a word, "U+ZZZZ", an out-of-range or
// surrogate code point) falls back, so a typo cannot draw text across the card.
function glyphFromSetting(value, fallback) {
  var s = String(value || "").replace(/^\s+|\s+$/g, "")
  var useFallback = function() { return fallback === undefined ? "" : glyphFromSetting(fallback) }
  if (!s) return useFallback()
  var match = s.match(/^U\+([0-9A-Fa-f]{4,6})$/)
  if (match) {
    var codePoint = parseInt(match[1], 16)
    if (codePoint <= 0x10FFFF && !(codePoint >= 0xD800 && codePoint <= 0xDFFF)) return String.fromCodePoint(codePoint)
    return useFallback()
  }
  return Array.from(s).length === 1 ? s : useFallback()
}

// `fido2-token -L` prints one "<path>: vendor=..., product=... (<name>)" line
// per FIDO device.
// security-key-status.py --count prints a bare integer. The older `fido2-token -L` format is still
// accepted so a rolled-back dialog keeps working: that call was dropped on 2026-09-20 because it
// opens the key, and doing so alongside pam_u2f's assertion wedges the FIDO applet.
function fidoDeviceCount(listOutput) {
  var text = String(listOutput || "").trim()
  if (/^[0-9]+$/.test(text)) return parseInt(text, 10)
  var lines = text.split("\n")
  var count = 0
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].indexOf(": vendor=") !== -1) count++
  }
  return count
}

// [polkit] security-key-hint in shell.toml: custom text, or `none` for the
// icon alone. PAM never says which device it is waiting on, and pam_u2f asks
// plugged-in keys one at a time, so with several keys only the blinking one
// is the right one to touch. `bio` (from the companion: the one plugged-in
// key's latest reading says it has a fingerprint sensor with fingers enrolled)
// asks for a finger instead, as the SSH card does.
function securityKeyHint(setting, deviceCount, bio) {
  var s = String(setting || "").replace(/^\s+|\s+$/g, "")
  if (s.toLowerCase() === "none") return ""
  if (s) return s
  if (bio === true && deviceCount === 1) return "Scan your finger on the key"
  return deviceCount > 1 ? "Touch the blinking key" : "Touch your security key"
}

// [polkit] security-key-icon-blink in shell.toml: `always`, `multiple` (pulse
// only when 2+ FIDO devices are plugged in, to point at the blinking key), or
// `never`.
function securityKeyBlink(setting, deviceCount) {
  var s = String(setting || "").replace(/^\s+|\s+$/g, "").toLowerCase()
  if (s === "always") return true
  if (s === "never" || s === "none" || s === "off") return false
  return deviceCount > 1
}

// security-key-status.py output: polkit helpers holding or waiting for a key's device lock.
function securityKeyStatusFromJson(text) {
  try {
    var status = JSON.parse(String(text || ""))
    return {
      holders: Array.isArray(status.holders) ? status.holders : [],
      waiters: Array.isArray(status.waiters) ? status.waiters : [],
      openers: Array.isArray(status.openers) ? status.openers : []
    }
  } catch (e) {
    return { holders: [], waiters: [], openers: [] }
  }
}

var POLKIT_HELPER_COMM = "polkit-agent-he"  // polkit-agent-helper-1, as the kernel truncates it

// A polkit helper holding the lock that is older than the current request belongs to a cancelled
// one: pam_u2f keeps waiting for a touch after polkit cancels, and a touch then only ends that wait
// (polkit refuses the late result). requestAgeMs is how long ago this request began; toleranceMs
// covers the 10 ms tick of process start times and the delay before this request's helper starts.
function securityKeyOrphaned(status, requestAgeMs, toleranceMs) {
  var holders = (status && status.holders) || []
  for (var i = 0; i < holders.length; i++) {
    var age = holders[i].ageMs
    if (holders[i].comm === POLKIT_HELPER_COMM && typeof age === "number" && age > requestAgeMs + toleranceMs) return true
  }
  return false
}

// A program other than polkit holding the key (ssh, systemd-cryptenroll, a fido2 tool) is waiting
// for its own touch; touching would approve that, so the dialog names it and suggests nothing.
function securityKeyOtherHolder(status) {
  var holders = (status && status.holders) || []
  for (var i = 0; i < holders.length; i++) {
    if (holders[i].comm && holders[i].comm !== POLKIT_HELPER_COMM) return String(holders[i].comm)
  }
  return ""
}

// A process with the device open and NO flock: ykman, a browser, fido2-token -L. This is the
// dangerous class -- it interleaves CTAPHID conversations with a caller that believes its lock
// protects it, and five seconds of that wedges the key's FIDO applet for about 30 s. A lock
// holder, by contrast, only makes the authentication slow. See yubikey/plans/device-contention.md.
function securityKeyRiskyOpener(status) {
  var list = (status && status.openers) || []
  for (var i = 0; i < list.length; i++) {
    var entry = list[i]
    if (!entry || entry.locked !== false) continue
    if (!entry.comm || entry.comm === POLKIT_HELPER_COMM) continue
    return String(entry.comm)
  }
  return ""
}

// Names the consequence, not the program. The user may have started it on purpose, and "unsafe
// process" reads as an accusation the dialog is not in a position to make.
function securityKeyRiskyText(comm) {
  if (!comm) return ""
  return comm + " is using your key \u2014 this can leave it unresponsive for about 30 s"
}

// Who else is using the key: a lock holder that is not polkit (ssh, fido2 tools), otherwise a
// same-user process with the device open (Brave keeps it open while its security-key window shows).
function securityKeyInUseBy(status) {
  var holder = securityKeyOtherHolder(status)
  if (holder) return holder
  var list = (status && status.openers) || []
  for (var i = 0; i < list.length; i++) {
    var comm = list[i].comm
    if (comm && comm !== POLKIT_HELPER_COMM) return String(comm)
  }
  return ""
}

// The line under the password field when PAM moved on from a plugged-in key without asking for a
// touch, and another program has the key: explains the drop, never suggests a touch.
function securityKeyPasswordNote(state) {
  if (!state.passwordPrompt || state.cueSeen) return ""
  if (state.riskyOpener) return securityKeyRiskyText(state.riskyOpener)
  if (!state.inUseBy) return ""
  return "Security key in use by " + state.inUseBy
}

// The line under the key: the touch hint while pam_u2f waits, otherwise a status while the key is
// not yet confirmed. Status lines show even when the hint is turned off.
function securityKeyStatusText(state) {
  if (state.keyMode) return state.hint || ""
  if (!state.pending) return ""
  // Checked first: never suggest a touch while another program could receive it.
  if (state.riskyOpener) {
    return securityKeyRiskyText(state.riskyOpener)
      + (state.orphaned ? " \u2014 touch it to clear" : "")
  }
  if (state.otherHolder) return "Key in use by " + state.otherHolder + " \u2014 waiting"
  if (state.orphaned) return securityKeyOrphanText(state.cancelledLabel)
  if (!state.revealed) return ""
  return state.deviceCount > 0 ? "Waiting for security key" : "Waiting for authentication"
}

// The card's two lines while a cancelled request's pam_u2f still holds the key: what the "Security
// key still waiting" notification says, plus which request. The touch goes to the cancelled
// request, which polkit refuses ("No session for cookie"), so it never runs.
function securityKeyOrphanText(cancelledLabel) {
  var label = String(cancelledLabel || "")
  var match = label.match(/^Authorize running '(.*)'$/)
  var what = match ? match[1] : label
  var first = what ? "Key held by the cancelled request '" + shortenMiddle(what, 48) + "'"
                   : "Key held by a cancelled request"
  return first + "\nTouch to release it (it will not run), or wait ~30 s"
}

// Keep the start and the end, which carry the program and the script or argument that matter.
function shortenMiddle(text, max) {
  var s = String(text || "")
  if (s.length <= max) return s
  var keepEnd = Math.ceil((max - 1) * 0.6)
  var keepStart = max - 1 - keepEnd
  return s.slice(0, keepStart) + "\u2026" + s.slice(s.length - keepEnd)
}

function lineCount(text) {
  return String(text || "").split("\n").length
}

function longestLine(text) {
  return String(text || "").split("\n").reduce(function(a, b) { return b.length > a.length ? b : a }, "")
}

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

// [polkit] security-key-orphan-notify in shell.toml: on | off (default off). After a request is
// cancelled, pam_u2f keeps waiting on the key until touched or timed out (~30 s); with this on the
// user gets a notification explaining the blinking key.
function securityKeyOrphanNotify(setting) {
  var s = String(setting || "").replace(/^\s+|\s+$/g, "").toLowerCase()
  return s === "on" || s === "true" || s === "yes"
}

// A polkit helper holding a key after the request ended is an orphaned wait.
function securityKeyOrphanAfterCancel(status) {
  var holders = (status && status.holders) || []
  for (var i = 0; i < holders.length; i++) {
    if (holders[i].comm === POLKIT_HELPER_COMM) return true
  }
  return false
}

function authorizationLabel(message) {
  var text = String(message || "")
  var match = text.match(/^Authentication is (?:needed|required) to run [`']([^`']+)[`'] as /i)
  return match ? "Authorize running '" + match[1] + "'" : text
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

function displayTitle(message) {
  var text = flattenText(message)
  if (!text || text === "Authorize local action") return "Authorize"
  var labeled = authorizationLabel(text)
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
    promptLooksFingerprint: promptLooksFingerprint,
    fingerprintConfiguredFromPamConfig: fingerprintConfiguredFromPamConfig,
    securityKeyConfiguredFromPamConfig: securityKeyConfiguredFromPamConfig,
    securityKeyCueConfiguredFromPamConfig: securityKeyCueConfiguredFromPamConfig,
    promptLooksSecurityKeyPin: promptLooksSecurityKeyPin,
    messageLooksSecurityKey: messageLooksSecurityKey,
    glyphFromSetting: glyphFromSetting,
    fidoDeviceCount: fidoDeviceCount,
    securityKeyHint: securityKeyHint,
    securityKeyBlink: securityKeyBlink,
    securityKeyStatusFromJson: securityKeyStatusFromJson,
    securityKeyOrphaned: securityKeyOrphaned,
    securityKeyOtherHolder: securityKeyOtherHolder,
    securityKeyInUseBy: securityKeyInUseBy,
    securityKeyPasswordNote: securityKeyPasswordNote,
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
    securityKeyOrphanNotify: securityKeyOrphanNotify,
    securityKeyOrphanAfterCancel: securityKeyOrphanAfterCancel,
    securityKeyRiskyOpener: securityKeyRiskyOpener,
    securityKeyRiskyText: securityKeyRiskyText,
    securityKeyStatusText: securityKeyStatusText,
    securityKeyOrphanText: securityKeyOrphanText,
    shortenMiddle: shortenMiddle,
    lineCount: lineCount,
    longestLine: longestLine,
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

// PAM moved on after a PIN answer: a failure, a prompt that is not a PIN (pam_u2f gave up and
// pam_unix asks for the password), or the fingerprint reader's message (key first with a reader:
// pam_fprintd runs next and only says "Place your finger..."). pam_u2f's own touch request after
// a right PIN is none of these. The companion then re-reads the tries ("pin-failed").
function pinAnswerFailed(o) {
  o = o || {}
  if (!o.pinSubmitted) return false
  if (o.failed) return true
  if (o.responseRequired && !promptLooksSecurityKeyPin(o.prompt)) return true
  return String(o.message || "") !== "" && promptLooksFingerprint(o.message)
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
    pinAnswerFailed: pinAnswerFailed,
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
  var counting = o.mode === "key" && !o.submitted && !o.failed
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

function presentation(options) {
  var o = options || {}
  var context = o.context || {}
  var messages = o.messages || []
  var warnings = [], details = [], status = ""
  // polkit's message names the requester's program path: drawn escaped, like the command.
  var rawAction = String(context.action || "Authorize local action")
  var originalAction = shownText(rawAction, 512)
  var title = displayTitle(originalAction)
  details.push({text:"Requested action: " + originalAction})
  for (var i = 0; i < messages.length; i++) {
    var item = messages[i]
    if (item.level === "warn" || item.level === "error") warnings.push(item.text)
    else if (String(item.text || "").indexOf("PIN tries left") === -1) {
      if (!status) status = item.text
      else details.push({text:item.text})
    } else details.push({text:item.text})
  }
  if (o.mode === "key") status = o.bio ? "Scan your finger on the key" : (status || "Touch your security key")
  else if (o.mode === "fingerprint") status = "Scan your finger"
  else if (o.mode === "waiting") status = status || "Waiting for authentication"
  else if (o.submitted) status = "Checking authentication…"
  else if (o.failed) status = "Authentication failed. Try again."
  status += countdownText(o)
  var facts = requestFacts(o, rawAction, originalAction)
  details = details.concat(facts.rows)
  details.push({text:"Authentication: " + (context.method || "Local authentication")})
  if (o.actionId) details.push({text:"Polkit action: " + o.actionId})
  return {title:title, subtitle:facts.subtitle, command:facts.command, status:status, iconOnly:!o.submitted && !o.failed && ["key","fingerprint"].indexOf(o.mode) !== -1, warning:warnings.join("\n"), details:details,
    promptLabel:o.mode === "pin" ? "Local authorization security-key PIN" : "Account password",
    showInput:["key","fingerprint","waiting"].indexOf(o.mode) === -1,
    showSubmit:["key","fingerprint","waiting"].indexOf(o.mode) === -1,
    submitLabel:"Authorize"}
}
if (typeof module !== "undefined" && module.exports) module.exports.presentation = presentation
if (typeof module !== "undefined") Object.assign(module.exports, {shownText: shownText, secondsLeft: secondsLeft, expiresNow: expiresNow,
                                                         runCommand: runCommand, KEY_TOUCH_S: KEY_TOUCH_S})
