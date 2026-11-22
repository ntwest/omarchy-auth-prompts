// Presentation of a controller-verified, invocation-bound remote root request.
// `verified` is a controller precondition, not authentication of arbitrary JSON.
// The controller owns challenge verification, expiry and request-specific cleanup.

var CAPABILITY = Object.freeze({
  version: 3,
  completeContext: true,
  requestCleanup: true,
  combinedApproval: true,
  boundInvocation: true,
  boundReplySocket: true,
  signedEnvelope: true,
  ready: true
})
var PHASES = ["approval", "pin", "touch", "queue", "wait", "retry", "cancelled", "failed", "expired", "unknown"]
var FIELDS = ["capability", "verified", "phase", "requestId", "requester", "target",
  "seat", "requesterUser", "executionUser", "keyLabel", "keyFingerprint",
  "expiresInSeconds", "expiresLabel", "argv", "preview"]
// A v4 card adds the allowed key labels and carries an empty keyLabel.
var FIELDS_V4 = FIELDS.concat(["keyLabels"])
var KEY_LABEL = /^[0-9A-Za-z_-]{1,16}$/
var MAX_KEY_LABELS = 8
var MAX_ARGUMENTS = 64
var MAX_ARGUMENT_BYTES = 4096
var MAX_AGGREGATE_BYTES = 16384
var MAX_RENDERED_BYTES = 16384

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function exactKeys(value, expected) {
  var found = Object.keys(value).sort()
  return found.length === expected.length && expected.slice().sort().every(function(key, index) {
    return found[index] === key
  })
}

function plainLabel(value, maximum) {
  return typeof value === "string" && value.length > 0 && value.length <= maximum &&
    /^[\x20-\x7e]+$/.test(value) &&
    !/\bunknown\b/i.test(value) &&
    value.trim() === value
}

function argumentPrefix(index, length) {
  return index + " [" + length + (length === 1 ? " byte" : " bytes") + "]: "
}

function validUtf8(bytes) {
  for (var i = 0; i < bytes.length;) {
    var first = bytes[i]
    if (first <= 0x7f) {
      i++
      continue
    }
    var length
    var secondMinimum = 0x80
    var secondMaximum = 0xbf
    if (first >= 0xc2 && first <= 0xdf) length = 2
    else if (first >= 0xe0 && first <= 0xef) {
      length = 3
      if (first === 0xe0) secondMinimum = 0xa0
      if (first === 0xed) secondMaximum = 0x9f
    } else if (first >= 0xf0 && first <= 0xf4) {
      length = 4
      if (first === 0xf0) secondMinimum = 0x90
      if (first === 0xf4) secondMaximum = 0x8f
    } else return false
    if (i + length > bytes.length || bytes[i + 1] < secondMinimum ||
        bytes[i + 1] > secondMaximum) return false
    for (var continuation = 2; continuation < length; continuation++) {
      if (bytes[i + continuation] < 0x80 || bytes[i + continuation] > 0xbf) return false
    }
    i += length
  }
  return true
}

function isV4(payload) {
  return record(payload) && Object.prototype.hasOwnProperty.call(payload, "keyLabels")
}

function validKeyLabels(labels) {
  return Array.isArray(labels) && labels.length >= 1 && labels.length <= MAX_KEY_LABELS &&
    labels.every(function(label) { return typeof label === "string" && KEY_LABEL.test(label) }) &&
    new Set(labels).size === labels.length
}

function validKeyChoice(payload) {
  if (isV4(payload)) return payload.keyLabel === "" && validKeyLabels(payload.keyLabels)
  return typeof payload.keyLabel === "string" && /^(0406|0407|0408)$/.test(payload.keyLabel)
}

function validate(payload) {
  if (!record(payload) || !exactKeys(payload, isV4(payload) ? FIELDS_V4 : FIELDS)) return false
  if (!record(payload.capability) || !exactKeys(payload.capability, Object.keys(CAPABILITY)) ||
      Object.keys(CAPABILITY).some(function(key) { return payload.capability[key] !== CAPABILITY[key] })) return false
  if (payload.verified !== true || typeof payload.preview !== "boolean" ||
      PHASES.indexOf(payload.phase) === -1 ||
      !/^[0-9a-f]{32}$/.test(payload.requestId) ||
      !plainLabel(payload.requester, 80) || !plainLabel(payload.target, 80) ||
      !plainLabel(payload.seat, 80) || payload.requesterUser !== "ntw" ||
      payload.executionUser !== "root" || !validKeyChoice(payload) ||
      !/^SHA256:[A-Za-z0-9+/]{43}$/.test(payload.keyFingerprint) ||
      !Number.isInteger(payload.expiresInSeconds) ||
      payload.expiresInSeconds < 0 || payload.expiresInSeconds > 600 ||
      !plainLabel(payload.expiresLabel, 80)) return false
  if (payload.expiresInSeconds === 0 &&
      ["approval", "pin", "retry"].indexOf(payload.phase) !== -1) return false
  if (!Array.isArray(payload.argv) || payload.argv.length < 1 ||
      payload.argv.length > MAX_ARGUMENTS) return false
  if (!Array.isArray(payload.argv[0]) || payload.argv[0].length === 0) return false
  var total = 0
  var displayed = 0
  for (var i = 0; i < payload.argv.length; i++) {
    var argument = payload.argv[i]
    if (!Array.isArray(argument) || argument.length > MAX_ARGUMENT_BYTES) return false
    displayed += argumentPrefix(i, argument.length).length + (i > 0 ? 1 : 0)
    for (var j = 0; j < argument.length; j++) {
      var byte = argument[j]
      if (!Number.isInteger(byte) || byte < 1 || byte > 255) return false
      displayed += byte === 0x5c ? 2 : byte >= 0x20 && byte <= 0x7e ? 1 : 4
    }
    if (!validUtf8(argument)) return false
    total += argument.length
    if (total > MAX_AGGREGATE_BYTES || displayed > MAX_RENDERED_BYTES) return false
  }
  return total + payload.argv.length - 1 <= MAX_RENDERED_BYTES
}

function escapeArgument(argument) {
  return argument.map(function(byte) {
    if (byte === 0x5c) return "\\\\"
    if (byte >= 0x20 && byte <= 0x7e) return String.fromCharCode(byte)
    return "\\x" + byte.toString(16).padStart(2, "0")
  }).join("")
}

function summary(payload) {
  function short(value) { return value.length <= 24 ? value : value.slice(0, 23) + "…" }
  return short(payload.requester) + " → " + short(payload.target) + " · Seat " +
    short(payload.seat) + (isV4(payload) ? "" : " · Key " + payload.keyLabel)
}

function phaseAction(phase, v4) {
  switch (phase) {
  case "touch": return v4 ? "Touch your security key to approve this root command" :
    "Touch the selected key to approve this root command"
  case "queue": return "Waiting for the authentication queue"
  case "wait": return "Waiting for the target result"
  case "cancelled": return "Request cancelled"
  case "failed": return "Approval failed"
  case "retry": return "Enter the PIN again to approve this root command"
  default: return "Enter PIN and approve this root command"
  }
}

function rows(payload) {
  if (!validate(payload)) return null
  var argumentsText = payload.argv.map(function(argument, index) {
    return argumentPrefix(index, argument.length) + escapeArgument(argument)
  })
  return {
    phase: payload.phase,
    heading: "Approve root command on " + payload.target,
    route: "Runs on " + payload.target + " · User: ntw → root",
    requester: "Requested through " + payload.requester,
    seat: "Approve on " + payload.seat + (isV4(payload) ? "" : " · Key " + payload.keyLabel),
    selectedKey: payload.keyLabel,
    keyFingerprint: payload.keyFingerprint,
    expiry: "Approval expires: " + payload.expiresLabel + " (" +
      payload.expiresInSeconds + "s remaining)",
    requestId: payload.requestId,
    arguments: argumentsText,
    command: argumentsText.join("\n"),
    summary: summary(payload),
    action: phaseAction(payload.phase, isV4(payload)),
    diagnostics: [
      {text: "Request: " + payload.requestId, level: "metadata"},
      {text: (isV4(payload) ? "Key set: " : "Key fingerprint: ") + payload.keyFingerprint, level: "metadata"}
    ],
    preview: payload.preview
  }
}

function afterSubmit(payload) {
  if (!validate(payload) || payload.preview ||
      (payload.phase !== "approval" && payload.phase !== "pin" && payload.phase !== "retry"))
    return {view: "none", ms: 0}
  return {view: "touch", ms: 0}
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {CAPABILITY: CAPABILITY, validate: validate, rows: rows,
    afterSubmit: afterSubmit}
}

function presentation(payload) {
  var value = rows(payload)
  if (!value) return null
  var phase = value.phase === "failed" && payload.expiresInSeconds === 0 ? "expired" : value.phase
  var command = payload.argv.map(function(argument) {
    var text = decodeURIComponent(argument.map(function(byte) { return "%" + byte.toString(16).padStart(2, "0") }).join(""))
    // Bash ANSI-C quoting preserves control bytes and literal quotes.
    return /^[A-Za-z0-9_./:@%+=,-]+$/.test(text) ? text : "$'" + JSON.stringify(text).slice(1, -1).replace(/'/g, "\\'") + "'"
  }).join(" ")
  var v4 = isV4(payload)
  var status = phase === "touch" ? (v4 ? "Touch your security key" : "Touch key " + payload.keyLabel) : phase === "queue" ? "Waiting for another authentication request" : phase === "wait" ? "Waiting for the command result" : phase === "retry" ? "Incorrect PIN. Try again." : phase === "expired" ? "Approval expired. This request can no longer be approved." : phase === "unknown" ? "Outcome unknown. Check this request's status before trying again." : phase === "cancelled" ? "Request cancelled" : phase === "failed" ? "Approval failed" : ""
  var details = [{text:"Requested from: " + payload.requester}, {text:"Approve on: " + payload.seat},
    {text:"Account: " + payload.requesterUser + " → " + payload.executionUser},
    {text:value.expiry}].concat(v4 ? [{text:"Allowed keys: " + payload.keyLabels.join(", ")}] : []).concat([{text:"Exact arguments (escaped bytes):\n" + value.command}]).concat(value.diagnostics)
  return {title:"root@" + payload.target, command:command,
    promptLabel:v4 ? "Seat approval security-key PIN" : "Seat approval PIN for key " + payload.keyLabel, phase:phase, status:status, warning:"", details:details,
    showInput:["approval","pin","retry"].indexOf(phase) !== -1,
    showSubmit:["approval","pin","retry"].indexOf(phase) !== -1,
    submitLabel:"Approve", cancelLabel:["cancelled","failed","expired","unknown"].indexOf(phase) !== -1 ? "Close" : "Cancel"}
}
if (typeof module !== "undefined" && module.exports) module.exports.presentation = presentation
