// Text rules for the SSH askpass card. Pure functions, shared by shell.qml and test-model.js.

// The PIN tries line: shown only for a PIN prompt with exactly one key plugged in.
function pinNote(retries, keyCount) {
  var n = Number(retries)
  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
  if (n <= 1) return {text: "Last PIN attempt — another mistake blocks the key", level: "critical"}
  if (n <= 3) return {text: "Only " + n + " PIN tries left", level: "warn"}
  return {text: n + " PIN tries left", level: "muted"}
}

// The tries line of a key with a fingerprint sensor (spec v2.2), on the touch view: fingerprint tries
// (when they run out the key asks for its PIN instead). Only with exactly one key plugged in.
function fingerNote(retries, keyCount) {
  var n = Number(retries)
  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
  if (n === 1) return {text: "1 fingerprint try left", level: "warn"}
  return {text: n + " fingerprint tries left", level: n === 0 ? "warn" : "muted"}
}

// `auth-turn list --json` output -> its entries (an empty list for anything unexpected).
function queueEntries(text) {
  try {
    var data = JSON.parse(String(text || ""))
    return data && Array.isArray(data.entries) ? data.entries : []
  } catch (e) {
    return []
  }
}

// Who is waiting behind the live prompt: "Next: <label> (<requester>) · +N more".
function nextLine(entries) {
  var waiting = (entries || []).filter(function(e) { return e && e.state === "waiting" })
  if (waiting.length === 0) return ""
  var first = waiting[0]
  var text = "Next: " + String(first.label || "") + (first.requester ? " (" + String(first.requester) + ")" : "")
  if (waiting.length > 1) text += " · +" + (waiting.length - 1) + " more"
  return text
}

function labelText(label, verified, kind) {
  if (kind === "git") return "Authorize git: " + (label || "unknown site")
  return "Authorize SSH: " + (verified && label ? label : "unverified host")
}

// The red "unverified SSH prompt" box: an ssh prompt with no matching turn entry. git's own HTTPS
// prompt (its transport is the askpass's parent) is not an SSH prompt.
function warnUnverified(verified, kind) {
  return !verified && kind !== "git"
}

// A prompt's lines: the last is the question (shown in the field), the ones above it the detail
// (a host-key question's host and fingerprint), shown as text under the card.
function promptLines(prompt) {
  return String(prompt || "").split("\n").map(function(l) { return l.trim() }).filter(function(l) { return l.length > 0 })
}

// The field shows the question when it fits: `fits` is measured by the card against the real field
// width and font; without it, FIELD_CHARS is the estimate. A question that does not fit gets a
// short label in the field and appears, in full, under the card. ssh's own passphrase prompt
// always shows as "SSH passphrase" with the key file under the card.
var FIELD_CHARS = 34
var PASSPHRASE = /^Enter passphrase for key '(.+)':$/

function question(prompt, serverPrompt) {
  var lines = promptLines(prompt)
  return (serverPrompt ? "Server asks: " : "") + (lines.length ? lines[lines.length - 1] : "")
}

function questionFits(q, fits) {
  return fits === undefined ? q.length <= FIELD_CHARS : fits === true
}

function placeholder(mode, prompt, serverPrompt, fits) {
  if (mode === "confirm") return "Enter to approve · Escape to cancel"
  if (mode === "pin") return "Security key PIN"
  var q = question(prompt, serverPrompt)
  if (!serverPrompt && PASSPHRASE.test(q)) return "SSH passphrase"
  if (q.length === 0) return "Answer"
  if (questionFits(q, fits)) return q
  if (serverPrompt) return "Server asks: answer below"
  if (q.indexOf("(yes/no") !== -1) return "yes / no / fingerprint"
  if (/^Username for /.test(q)) return "Username"
  if (/^Password for /.test(q)) return "Password"
  return "Answer"
}

function promptDetail(mode, prompt, serverPrompt, fits) {
  if (mode === "pin") return ""
  var lines = promptLines(prompt).slice(0, -1)
  var q = question(prompt, serverPrompt)
  var key = serverPrompt ? null : q.match(PASSPHRASE)
  if (key) lines.push("Key file: '" + key[1] + "'")
  else if (q.length > 0 && !questionFits(q, fits)) lines.push(q)
  return lines.join("\n")
}

// Whether the answer is shown in clear: a host-key question, or a prompt the askpass marked clear.
// Never for a server's prompt.
function showClear(mode, serverPrompt, prompt, clear) {
  if (mode !== "text" || serverPrompt) return false
  return clear === true || String(prompt || "").indexOf("(yes/no") !== -1
}

// After an answer, from the askpass's prediction ("next", read from the key file): a PIN then a
// touch switches the card to the key; a security key's passphrase holds it ("wait") for the PIN
// or touch; a PIN whose touch flag is unknown waits briefly for ssh's own touch notice, which
// comes at once when a touch is needed. The next summon updates the card in place; with none
// within `ms` (a wrong PIN, no touch needed) it closes.
function afterSubmit(mode, next) {
  if (mode === "pin" && next === "touch") return {view: "touch", ms: 3000}
  if (mode === "pin" && next === "maybe") return {view: "wait", ms: 1500}
  if (mode !== "pin" && next === "wait") return {view: "wait", ms: 3000}
  return {view: "close", ms: 0}
}

// The line under the key: the touch request (a finger on a key with a fingerprint sensor, `bio`,
// with one key plugged in), or, while the card holds for ssh's next prompt, the polkit card's
// waiting text (the key dimmed and still, no field).
function keyHint(waiting, keyCount, bio) {
  if (waiting) return "Waiting for security key"
  if (bio === true && keyCount === 1) return "Scan your finger on the key"
  return keyCount > 1 ? "Touch the blinking key to log in" : "Touch your security key to log in"
}

// The longest line of a multi-line text (the detail box sizes itself to it).
function longestLine(text) {
  return String(text || "").split("\n").reduce(function(a, b) { return b.length > a.length ? b : a }, "")
}

// Preview (contact sheets, design checks): the card drawn from a summon with "preview": true. It
// writes no reply and takes no input. The PREVIEW tag can be left off only on the plain backdrop,
// which exists for screenshots: a theme-coloured window of PREVIEW_BACKDROP size with the
// theme's window border (passed in: Hyprland owns it). Same rules as the polkit card's preview.
var PREVIEW_BACKDROP = {width: 760, height: 520}

function previewOptions(p) {
  p = p || {}
  var backdrop = p.backdrop === true
  var border = /^#[0-9a-fA-F]{6}([0-9a-fA-F]{2})?$/.test(String(p.border || "")) ? String(p.border) : ""
  var w = Math.round(Number(p.borderWidth))
  return {
    tag: !(backdrop && p.tag === false),
    backdrop: backdrop,
    border: border,
    borderWidth: p.borderWidth !== undefined && isFinite(w) && w >= 0 && w <= 8 ? w : 2
  }
}

// A preview's queue line, from entries given in the payload instead of the live queue.
function previewQueue(entries) {
  return Array.isArray(entries) ? nextLine(entries) : ""
}

// Primary context precedes state and next action. The icon square and input keep their sizes.
// Descriptions have their own bounded viewport; diagnostics never enter these rows.
function cardMessages(o) {
  o = o || {}
  var out = []
  if (o.requestingMachine) out.push({text: "Requesting machine: " + String(o.requestingMachine), level: "text"})
  if (o.detail) out.push({text: String(o.detail), level: "text"})
  if (o.keyView && o.hint) out.push({text: String(o.hint), level: "muted"})
  if (o.keyView && o.finger && o.finger.level !== "none" && o.finger.text)
    out.push({text: String(o.finger.text), level: o.finger.level})
  if (!o.keyView && o.pin && o.pin.level !== "none" && o.pin.text)
    out.push({text: String(o.pin.text), level: o.pin.level === "critical" ? "error" : o.pin.level})
  if (o.action) out.push({text: String(o.action), level: "text"})
  if (o.queue) out.push({text: String(o.queue), level: "muted"})
  return out
}

// Only the askpass's own FIFOs: /run/user/<uid>/omarchy-auth-prompts/ssh-askpass/r.<12 hex>.
function replyPathOk(path) {
  return /^\/run\/user\/\d+\/omarchy-auth-prompts\/ssh-askpass\/r\.[0-9a-f]{12}$/.test(String(path || ""))
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    pinNote: pinNote,
    fingerNote: fingerNote,
    queueEntries: queueEntries,
    nextLine: nextLine,
    labelText: labelText,
    warnUnverified: warnUnverified,
    placeholder: placeholder,
    question: question,
    promptDetail: promptDetail,
    afterSubmit: afterSubmit,
    cardMessages: cardMessages,
    keyHint: keyHint,
    longestLine: longestLine,
    previewOptions: previewOptions,
    previewQueue: previewQueue,
    PREVIEW_BACKDROP: PREVIEW_BACKDROP,
    showClear: showClear,
    replyPathOk: replyPathOk
  }
}

// Compact, presentation-only adapter. Request validation and replies remain in shell.qml.
function presentation(options) {
  var o = options || {}
  var mode = o.waiting ? "wait" : String(o.mode || "pin")
  var git = o.kind === "git"
  var hostQuestion = !git && !o.serverPrompt && mode === "text" && String(o.prompt || "").indexOf("(yes/no") !== -1
  var title = git ? (o.label || "Git") : hostQuestion ? "Trust host?" : (o.verified && o.label ? o.label : "SSH")
  var warnings = []
  if (warnUnverified(o.verified === true, o.kind)) warnings.push("UNVERIFIED SSH PROMPT — the requesting SSH process could not be identified.")
  else if (!git && /^root@/.test(String(o.label || ""))) warnings.push("Root SSH login — this grants administrator access.")
  var pin = pinNote(o.pinRetries, o.keyCount)
  if (mode === "pin" && (pin.level === "warn" || pin.level === "critical")) warnings.push(pin.text)
  var details = []
  if (o.requestingMachine) details.push({text:"Requesting machine: " + o.requestingMachine})
  if (o.prompt) details.push({text:"Original prompt: " + o.prompt})
  if (pin.text) details.push({text:pin.text})
  if (o.queueText) details.push({text:o.queueText})
  var description = ""
  var subtitle = ""
  var status = mode === "touch" ? keyHint(false, o.keyCount, o.bio) : mode === "wait" ? "Waiting for SSH login" : ""
  if (mode === "touch" && o.bio) {
    var finger = fingerNote(o.uvRetries, o.keyCount)
    if (finger.level === "warn") warnings.push(finger.text)
  }
  var promptLabel = mode === "pin" ? "SSH login security-key PIN" : git ? (o.clear ? "Username" : "Password or access token") : o.serverPrompt ? "Server response" : placeholder(mode, o.prompt, false)
  if (mode === "text") {
    if (hostQuestion) description = String(o.prompt || "")
    else if (o.serverPrompt) description = "Server asks: " + String(o.prompt || "")
    else if (!git) description = promptDetail(mode, o.prompt, false)
  }
  return {title:title, subtitle:subtitle, description:description, status:status, iconOnly:mode === "touch",
    warning:warnings.join("\n"), details:details, promptLabel:promptLabel,
    showInput:["touch","wait","confirm"].indexOf(mode) === -1 && !hostQuestion,
    showSubmit:["touch","wait"].indexOf(mode) === -1,
    submitLabel:hostQuestion ? "Trust host" : mode === "confirm" ? "Approve SSH" : git ? "Sign in" : "Continue",
    hostQuestion:hostQuestion}
}
if (typeof module !== "undefined" && module.exports) module.exports.presentation = presentation
