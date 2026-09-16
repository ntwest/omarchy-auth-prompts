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

// [polkit] security-key-icon in shell.toml: a code point such as "U+F43D"
// (the parser keeps it a plain string) or the glyph itself pasted in.
function glyphFromSetting(value, fallback) {
  var s = String(value || "").replace(/^\s+|\s+$/g, "")
  if (!s) return fallback === undefined ? "" : glyphFromSetting(fallback)
  var match = s.match(/^U\+([0-9A-Fa-f]{4,6})$/)
  if (!match) return s
  var codePoint = parseInt(match[1], 16)
  return codePoint <= 0x10FFFF ? String.fromCodePoint(codePoint) : ""
}

// `fido2-token -L` prints one "<path>: vendor=..., product=... (<name>)" line
// per FIDO device.
function fidoDeviceCount(listOutput) {
  var lines = String(listOutput || "").split("\n")
  var count = 0
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].indexOf(": vendor=") !== -1) count++
  }
  return count
}

// [polkit] security-key-hint in shell.toml: custom text, or `none` for the
// icon alone. PAM never says which device it is waiting on, and pam_u2f asks
// plugged-in keys one at a time, so with several keys only the blinking one
// is the right one to touch.
function securityKeyHint(setting, deviceCount) {
  var s = String(setting || "").replace(/^\s+|\s+$/g, "")
  if (s.toLowerCase() === "none") return ""
  if (s) return s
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

function authorizationLabel(message) {
  var text = String(message || "")
  var match = text.match(/^Authentication is (?:needed|required) to run [`']([^`']+)[`'] as /i)
  return match ? "Authorize running '" + match[1] + "'" : text
}

if (typeof module !== "undefined") {
  module.exports = {
    promptLooksFingerprint: promptLooksFingerprint,
    fingerprintConfiguredFromPamConfig: fingerprintConfiguredFromPamConfig,
    securityKeyConfiguredFromPamConfig: securityKeyConfiguredFromPamConfig,
    promptLooksSecurityKeyPin: promptLooksSecurityKeyPin,
    messageLooksSecurityKey: messageLooksSecurityKey,
    glyphFromSetting: glyphFromSetting,
    fidoDeviceCount: fidoDeviceCount,
    securityKeyHint: securityKeyHint,
    securityKeyBlink: securityKeyBlink,
    authorizationLabel: authorizationLabel
  }
}
