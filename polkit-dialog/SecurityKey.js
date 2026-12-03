// The security key's side of the polkit card: what the PAM file says about the key, the key's
// status and who holds it, and the hints, glyphs and texts drawn from them. Pure functions with
// no call into PolkitModel.js; tested by test-model.js.

function promptLooksFingerprint(text) {
  var s = String(text || "").toLowerCase()
  return s.indexOf("finger") !== -1 || s.indexOf("fprint") !== -1 || s.indexOf("swipe") !== -1
}

// The PAM file's auth lines, trimmed, without comments; `dash` also takes "-auth" lines.
function authLines(raw, dash) {
  var pattern = dash ? /^-?auth\s+/ : /^auth\s+/
  return String(raw || "").split("\n").map(function (l) { return l.replace(/^\s+|\s+$/g, "") })
    .filter(function (l) { return l && l.charAt(0) !== "#" && pattern.test(l) })
}

function fingerprintConfiguredFromPamConfig(raw) {
  // Fingerprint is available whenever pam_fprintd appears anywhere in the auth
  // stack — it need not be the first module. A clamshell gate (pam_exec) may
  // legitimately precede it to skip fingerprint while the lid is closed.
  return authLines(raw, false).some(function (l) { return l.indexOf("pam_fprintd.so") !== -1 })
}

// Security key (FIDO2) support. pam_u2f in the auth stack means PAM may wait
// on a key touch without asking for input, exactly like pam_fprintd waits on
// the reader, so the dialog shows a key instead of a password field until PAM
// asks for something.
function securityKeyConfiguredFromPamConfig(raw) {
  return authLines(raw, true).some(function (l) { return l.indexOf("pam_u2f.so") !== -1 })
}

// `cue` on the pam_u2f auth line: pam_u2f then sends its touch message
// ("Please touch the FIDO authenticator.", or cue_prompt) only after it has
// found a plugged-in key holding a registered credential, right before the
// key starts blinking. That message is the dialog's proof a key is in play.
function securityKeyCueConfiguredFromPamConfig(raw) {
  return authLines(raw, true).some(function (l) {
    return l.indexOf("pam_u2f.so") !== -1 && l.split(/\s+/).indexOf("cue") !== -1
  })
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

if (typeof module !== "undefined") {
  module.exports = {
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
    POLKIT_HELPER_COMM: POLKIT_HELPER_COMM,
    securityKeyOrphaned: securityKeyOrphaned,
    securityKeyOtherHolder: securityKeyOtherHolder,
    securityKeyRiskyOpener: securityKeyRiskyOpener,
    securityKeyRiskyText: securityKeyRiskyText,
    securityKeyInUseBy: securityKeyInUseBy,
    securityKeyPasswordNote: securityKeyPasswordNote,
    securityKeyStatusText: securityKeyStatusText,
    securityKeyOrphanText: securityKeyOrphanText,
    shortenMiddle: shortenMiddle,
    lineCount: lineCount,
    longestLine: longestLine,
    securityKeyOrphanNotify: securityKeyOrphanNotify,
    securityKeyOrphanAfterCancel: securityKeyOrphanAfterCancel,
    pinAnswerFailed: pinAnswerFailed
  }
}
