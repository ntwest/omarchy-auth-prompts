// Lifecycle rules for the separate root-approval panel. The controller authenticates the broker
// challenge before it constructs card data and owns the FIFO and final deadline check.
var CARD_FIELDS = ["action", "card", "deadlineEpochMs", "reply", "requestId", "requestKey"]
var CLOSE_FIELDS = ["action", "requestId", "requestKey"]
var MAX_LIFETIME_MS = 600000
var BOUND_FIELDS = ["capability", "verified", "requestId", "requester", "target", "seat",
  "requesterUser", "executionUser", "keyLabel", "keyFingerprint", "expiresLabel", "argv", "preview"]

function record(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function exactKeys(value, wanted) {
  var found = Object.keys(value).sort()
  return found.length === wanted.length && wanted.slice().sort().every(function(key, index) {
    return found[index] === key
  })
}

function replyPathOk(path, key) {
  return typeof path === "string" &&
    /^\/run\/user\/[1-9][0-9]*\/omarchy-privilege\/seat\/r\.[0-9a-f]{32}$/.test(path) &&
    path.endsWith("/r." + key)
}

function validEnvelope(envelope, now, validateCard) {
  if (!record(envelope) || !exactKeys(envelope, CARD_FIELDS) ||
      (envelope.action !== "open" && envelope.action !== "update") ||
      !/^[0-9a-f]{32}$/.test(envelope.requestId) ||
      !/^[0-9a-f]{32}$/.test(envelope.requestKey) ||
      !Number.isSafeInteger(now) || !Number.isSafeInteger(envelope.deadlineEpochMs) ||
      envelope.deadlineEpochMs <= now || envelope.deadlineEpochMs > now + MAX_LIFETIME_MS ||
      !record(envelope.card) || !validateCard(envelope.card) ||
      envelope.card.requestId !== envelope.requestId) return false
  return envelope.card.preview === true ? envelope.reply === "" :
    replyPathOk(envelope.reply, envelope.requestKey)
}

function sameBoundContext(left, right) {
  return BOUND_FIELDS.every(function(field) {
    return JSON.stringify(left[field]) === JSON.stringify(right[field])
  })
}

function transition(current, envelope, now, validateCard) {
  if (!record(envelope)) return {state: current, effect: "none"}
  if (envelope.action === "close") {
    if (current && exactKeys(envelope, CLOSE_FIELDS) &&
        envelope.requestId === current.requestId &&
        envelope.requestKey === current.requestKey)
      return {state: null, effect: "close"}
    return {state: current, effect: "none"}
  }
  if (!validEnvelope(envelope, now, validateCard)) return {state: current, effect: "none"}
  if (envelope.action === "update" && (!current ||
      current.requestId !== envelope.requestId || current.requestKey !== envelope.requestKey ||
      current.reply !== envelope.reply || current.deadlineEpochMs !== envelope.deadlineEpochMs ||
      !sameBoundContext(current.card, envelope.card)))
    return {state: current, effect: "none"}
  // The controller queues requests. A second summon cannot replace a visible approval.
  if (envelope.action === "open" && current)
    return {state: current, effect: "none"}
  return {state: {
    requestId: envelope.requestId, requestKey: envelope.requestKey,
    deadlineEpochMs: envelope.deadlineEpochMs, reply: envelope.reply,
    card: envelope.card,
    submitted: envelope.action === "update" && envelope.card.phase !== "retry" ? current.submitted : false
  }, effect: envelope.action}
}

function submit(current, pin, now) {
  if (!current) return {state: null, effect: "none"}
  if (now >= current.deadlineEpochMs) return {state: current, effect: "expired"}
  if (current.submitted || current.card.preview ||
      ["approval", "pin", "retry"].indexOf(current.card.phase) === -1 ||
      typeof pin !== "string" || pin.length === 0 || /[\r\n\x00]/.test(pin))
    return {state: current, effect: "none"}
  var next = Object.assign({}, current, {submitted: true})
  var message = JSON.stringify({requestId: current.requestId, requestKey: current.requestKey,
    action: "approve", pin: pin}) + "\n"
  return {state: next, effect: "approve", message: message}
}

function cancelMessage(current) {
  if (!current || current.card.preview) return ""
  return JSON.stringify({requestId: current.requestId, requestKey: current.requestKey,
    action: "cancel"}) + "\n"
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {replyPathOk: replyPathOk, validEnvelope: validEnvelope,
    transition: transition, submit: submit, cancelMessage: cancelMessage}
}
