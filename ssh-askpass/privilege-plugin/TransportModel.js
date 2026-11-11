// Lifecycle rules for the separate root-approval panel. The controller authenticates the broker
// challenge before it constructs card data and owns the bound socket and final deadline check.
var CARD_FIELDS = ["action", "admission", "card", "deadlineEpochMs", "replyDeadlineEpochMs", "reply", "replyServerUid", "replyServerPid", "replyServerStart", "requestId", "requestKey"]
var CLOSE_FIELDS = ["action", "requestId", "requestKey"]
var MAX_LIFETIME_MS = 600000
var MAX_VERIFIER_FRAME_BYTES = 262144
var MAX_CLOSE_FRAME_BYTES = 256

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function exactKeys(value, wanted) {
  var found = Object.keys(value).sort()
  return found.length === wanted.length && wanted.slice().sort().every(function(key, index) {
    return found[index] === key
  })
}

function replySocketOk(path) {
  return typeof path === "string" &&
    /^@omarchy-privilege-[A-Za-z0-9_-]+$/.test(path) && path.length <= 107
}

function validEnvelope(envelope, now, validateCard, verifyAdmission) {
  if (!record(envelope) || !exactKeys(envelope, CARD_FIELDS) ||
      envelope.action !== "open" ||
      !/^[0-9a-f]{32}$/.test(envelope.requestId) ||
      !/^[0-9a-f]{32}$/.test(envelope.requestKey) ||
      !Number.isSafeInteger(now) || !Number.isSafeInteger(envelope.deadlineEpochMs) ||
      !Number.isSafeInteger(envelope.replyDeadlineEpochMs) ||
      envelope.replyDeadlineEpochMs !== envelope.deadlineEpochMs ||
      envelope.replyServerUid !== 0 ||
      !Number.isSafeInteger(envelope.replyServerPid) || envelope.replyServerPid <= 0 ||
      !Number.isSafeInteger(envelope.replyServerStart) || envelope.replyServerStart <= 0 ||
      envelope.replyDeadlineEpochMs <= now ||
      envelope.replyDeadlineEpochMs > now + MAX_LIFETIME_MS ||
      !record(envelope.card) || !validateCard(envelope.card) ||
      !record(envelope.admission) || typeof verifyAdmission !== "function" ||
      verifyAdmission(envelope) !== true ||
      envelope.card.requestId !== envelope.requestId) return false
  return envelope.card.preview === true ? envelope.reply === "" :
    replySocketOk(envelope.reply)
}

// IPC payloads are passed to the fixed verifier as raw bytes. JSON flags from the caller are
// never inspected by the card model. This gate remains off until the installed helper is ready.
function prepareVerification(raw, current, pending, enabled) {
  return enabled === true && !current && !pending && typeof raw === "string" &&
    raw.length > 0 && raw.length <= MAX_VERIFIER_FRAME_BYTES &&
    /^[\x20-\x7e]+$/.test(raw)
}

// Root teardown carries only the bound request tokens. It has no card data and never shares
// the verifier-only open path, so a compact close cannot open or replace an approval.
function closeFromRaw(raw, current) {
  if (!current || typeof raw !== "string" || raw.length === 0 ||
      raw.length > MAX_CLOSE_FRAME_BYTES || !/^[\x20-\x7e]+$/.test(raw))
    return {state: current, effect: "none"}
  var envelope
  try {
    envelope = JSON.parse(raw)
  } catch (e) {
    return {state: current, effect: "none"}
  }
  if (!record(envelope) || JSON.stringify(envelope) !== raw ||
      !exactKeys(envelope, CLOSE_FIELDS) || envelope.action !== "close" ||
      !/^[0-9a-f]{32}$/.test(envelope.requestId) ||
      !/^[0-9a-f]{32}$/.test(envelope.requestKey) ||
      envelope.requestId !== current.requestId || envelope.requestKey !== current.requestKey)
    return {state: current, effect: "none"}
  return {state: null, effect: "close"}
}

// Only the fixed verifier process may supply this normalized result to QML. It must be one
// canonical ASCII JSON envelope, with no extra bytes, and can only open a fresh request.
function fromVerifiedProcess(output, exitCode, exitStatus, current, now, validateCard, enabled) {
  if (enabled !== true || current || exitCode !== 0 || exitStatus !== 0 ||
      typeof output !== "string" || output.length === 0 ||
      output.length > MAX_VERIFIER_FRAME_BYTES || !/^[\x20-\x7e]+$/.test(output))
    return {state: current, effect: "none"}
  var envelope
  try {
    envelope = JSON.parse(output)
  } catch (e) {
    return {state: current, effect: "none"}
  }
  if (!record(envelope) || envelope.action !== "open" || JSON.stringify(envelope) !== output)
    return {state: current, effect: "none"}
  return transition(current, envelope, now, validateCard, function() { return true })
}

function transition(current, envelope, now, validateCard, verifyAdmission) {
  if (!record(envelope)) return {state: current, effect: "none"}
  if (envelope.action === "close") {
    if (current && exactKeys(envelope, CLOSE_FIELDS) &&
        envelope.requestId === current.requestId &&
        envelope.requestKey === current.requestKey)
      return {state: null, effect: "close"}
    return {state: current, effect: "none"}
  }
  if (!validEnvelope(envelope, now, validateCard, verifyAdmission)) return {state: current, effect: "none"}
  // The controller queues requests. A second summon cannot replace a visible approval.
  if (current)
    return {state: current, effect: "none"}
  return {state: {
    requestId: envelope.requestId, requestKey: envelope.requestKey,
    deadlineEpochMs: envelope.deadlineEpochMs,
    replyDeadlineEpochMs: envelope.replyDeadlineEpochMs, reply: envelope.reply,
    replyServerUid: envelope.replyServerUid,
    replyServerPid: envelope.replyServerPid, replyServerStart: envelope.replyServerStart,
    card: envelope.card,
    submitted: false
  }, effect: "open"}
}

function submit(current, pin, now) {
  if (!current) return {state: null, effect: "none"}
  if (now >= current.replyDeadlineEpochMs) return {state: current, effect: "expired"}
  if (current.submitted || current.card.preview ||
      ["approval", "pin", "retry"].indexOf(current.card.phase) === -1 ||
      typeof pin !== "string" || pin.length === 0 || /[\r\n\x00]/.test(pin))
    return {state: current, effect: "none"}
  var next = Object.assign({}, current, {submitted: true})
  var message = "A" + current.requestId + current.requestKey + pin
  return {state: next, effect: "approve", message: message}
}

function cancelMessage(current) {
  if (!current || current.card.preview) return ""
  return "C" + current.requestId + current.requestKey
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {replySocketOk: replySocketOk, validEnvelope: validEnvelope,
    transition: transition, submit: submit, cancelMessage: cancelMessage,
    prepareVerification: prepareVerification, closeFromRaw: closeFromRaw,
    fromVerifiedProcess: fromVerifiedProcess}
}
