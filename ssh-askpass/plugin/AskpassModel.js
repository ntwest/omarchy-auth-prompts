// Text rules for the SSH askpass card. Pure functions, shared by shell.qml and test-model.js.

// The PIN tries line: shown only for a PIN prompt with exactly one key plugged in.
function pinNote(retries, keyCount) {
  var n = Number(retries)
  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
  if (n <= 1) return {text: "Last try: wrong PIN erases key's logins", level: "critical"}
  if (n <= 3) return {text: "Only " + n + " PIN tries left", level: "warn"}
  return {text: n + " PIN tries left", level: "muted"}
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
  var text = "Next: " + String(first.label || "") + " (" + String(first.requester || "") + ")"
  if (waiting.length > 1) text += " · +" + (waiting.length - 1) + " more"
  return text
}

function labelText(label, verified) {
  return "Authorize SSH: " + (verified && label ? label : "unverified host")
}

// A prompt's lines: the last is the question (shown in the field), the ones above it the detail
// (a host-key question's host and fingerprint), shown as text under the card.
function promptLines(prompt) {
  return String(prompt || "").split("\n").map(function(l) { return l.trim() }).filter(function(l) { return l.length > 0 })
}

function placeholder(mode, prompt, serverPrompt) {
  if (mode === "pin") return "Security key PIN"
  var lines = promptLines(prompt)
  return (serverPrompt ? "Server asks: " : "") + (lines.length ? lines[lines.length - 1] : "Answer")
}

function promptDetail(mode, prompt) {
  if (mode === "pin") return ""
  return promptLines(prompt).slice(0, -1).join("\n")
}

// Whether the answer is shown in clear: a host-key question, or a prompt the askpass marked clear.
// Never for a server's prompt.
function showClear(mode, serverPrompt, prompt, clear) {
  if (mode !== "text" || serverPrompt) return false
  return clear === true || String(prompt || "").indexOf("(yes/no") !== -1
}

// After an answer, when the askpass predicted another prompt ("next", from the key file): a PIN is
// followed by the touch, so the card switches to the key; a security key's passphrase by its PIN or
// touch, so the card holds ("wait"). The next summon updates it in place; with none within
// HANDOFF_MS (a wrong PIN, an unreadable flag) it closes. Without a prediction it closes at once.
// HANDOFF_MS outlasts the askpass's 1 s touch delay plus the helper's start.
var HANDOFF_MS = 3000

function afterSubmit(mode, next) {
  if (next !== true) return "close"
  return mode === "pin" ? "touch" : "wait"
}

// Only the askpass's own FIFOs: /run/user/<uid>/omarchy-auth-prompts/ssh-askpass/r.<12 hex>.
function replyPathOk(path) {
  return /^\/run\/user\/\d+\/omarchy-auth-prompts\/ssh-askpass\/r\.[0-9a-f]{12}$/.test(String(path || ""))
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    pinNote: pinNote,
    queueEntries: queueEntries,
    nextLine: nextLine,
    labelText: labelText,
    placeholder: placeholder,
    promptDetail: promptDetail,
    afterSubmit: afterSubmit,
    HANDOFF_MS: HANDOFF_MS,
    showClear: showClear,
    replyPathOk: replyPathOk
  }
}
