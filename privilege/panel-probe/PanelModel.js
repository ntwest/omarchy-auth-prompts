// Presentation-only formatter for a fixed, embedded offscreen preview.
var PHASES = ["approval", "pin", "touch", "queue", "wait", "retry", "cancelled", "failed"]
var FIELDS = ["phase", "requestId", "requester", "target", "seat", "requesterUser",
  "executionUser", "keyLabel", "keyFingerprint", "expiresLabel", "argv", "preview"]

function exactKeys(value, expected) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false
  var found = Object.keys(value).sort()
  return found.length === expected.length && expected.slice().sort().every(function(key, index) {
    return found[index] === key
  })
}

function label(value, maximum) {
  return typeof value === "string" && value.length > 0 && value.length <= maximum &&
    /^[\x20-\x7e]+$/.test(value) && value.trim() === value && !/\bunknown\b/i.test(value)
}

function escapeArgument(argument) {
  return argument.map(function(byte) {
    if (byte === 0x5c) return "\\\\"
    if (byte >= 0x20 && byte <= 0x7e) return String.fromCharCode(byte)
    return "\\x" + byte.toString(16).padStart(2, "0")
  }).join("")
}

function rows(payload, interactive) {
  if (interactive !== undefined && typeof interactive !== "boolean") return null
  var acceptsInput = interactive === true
  if (!exactKeys(payload, FIELDS) || PHASES.indexOf(payload.phase) === -1 ||
      payload.preview !== !acceptsInput || !/^[0-9a-f]{32}$/.test(payload.requestId) ||
      !label(payload.requester, 80) || !label(payload.target, 80) ||
      !label(payload.seat, 80) || payload.requesterUser !== "ntw" ||
      payload.executionUser !== "root" || !/^(0406|0407)$/.test(payload.keyLabel) ||
      !/^SHA256:[A-Za-z0-9+/]{43}$/.test(payload.keyFingerprint) ||
      !label(payload.expiresLabel, 80) || !Array.isArray(payload.argv) ||
      payload.argv.length < 1 || payload.argv.length > 64) return null
  var aggregate = 0
  var displayed = 0
  var argumentsText = []
  for (var i = 0; i < payload.argv.length; i++) {
    var argument = payload.argv[i]
    if (!Array.isArray(argument) || argument.length > 4096 ||
        (i === 0 && argument.length === 0)) return null
    for (var j = 0; j < argument.length; j++) {
      if (!Number.isInteger(argument[j]) || argument[j] < 1 || argument[j] > 255) return null
    }
    aggregate += argument.length
    if (aggregate > 16384) return null
    var line = i + " [" + argument.length + (argument.length === 1 ? " byte" : " bytes") +
      "]: " + escapeArgument(argument)
    displayed += line.length + (i > 0 ? 1 : 0)
    if (displayed > 16384) return null
    argumentsText.push(line)
  }
  return {
    phase: payload.phase,
    heading: "Approve root command on " + payload.target,
    route: "Runs on " + payload.target + " · User: ntw → root",
    requester: "Requested through " + payload.requester,
    seat: "Approve on " + payload.seat + " · Key " + payload.keyLabel,
    selectedKey: payload.keyLabel,
    keyFingerprint: payload.keyFingerprint,
    expiry: "Approval expires: " + payload.expiresLabel,
    requestId: payload.requestId,
    command: argumentsText.join("\n")
  }
}
