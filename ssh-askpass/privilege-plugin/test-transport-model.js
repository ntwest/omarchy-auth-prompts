const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const model = require("./TransportModel.js")
const card = require("../plugin/PrivilegeModel.js")

const requestId = "0123456789abcdef0123456789abcdef"
const requestKey = "fedcba9876543210fedcba9876543210"
const now = 1_000_000
const replyServerPid = 1234
const replyServerStart = 5678
const reply = "@omarchy-privilege-root-" + replyServerPid + "-" + requestKey
const verifyAdmission = value => value.admission.testOnly === "approved" &&
  value.admission.reply === value.reply &&
  value.admission.replyServerPid === value.replyServerPid &&
  value.admission.replyServerStart === value.replyServerStart &&
  value.admission.requestKey === value.requestKey
const change = (state, event, time) => model.transition(state, event, time, card.validate, verifyAdmission)

function context(phase = "approval") {
  return {
    capability: card.CAPABILITY, verified: true, phase, requestId,
    requester: "omarchy-main", target: "omarchy-basement", seat: "omarchy-legion-laptop",
    requesterUser: "ntw", executionUser: "root", keyLabel: "0406",
    keyFingerprint: "SHA256:" + "A".repeat(43), expiresInSeconds: 90,
    expiresLabel: "2026-10-23 13:45 EDT", argv: [[47, 117, 115, 114, 47, 98, 105, 110, 47, 105, 100]],
    preview: false
  }
}

function envelope(action = "open", phase = "approval") {
  return {action, admission: {testOnly: "approved", reply, replyServerPid, replyServerStart,
    requestKey}, card: context(phase), deadlineEpochMs: now + 90_000,
    replyDeadlineEpochMs: now + 90_000,
    requestId, requestKey, reply, replyServerUid: 0, replyServerPid, replyServerStart}
}

let result = change(null, envelope(), now)
assert.equal(result.effect, "open")
assert.equal(result.state.card.requestId, requestId)
assert.equal(result.state.reply, reply)
assert.equal(result.state.replyServerUid, 0)
assert.equal(result.state.replyDeadlineEpochMs, now + 90_000)
assert.equal(model.transition(null, envelope(), now, card.validate).effect, "none")
assert.equal(change(null, {...envelope(), admission: {testOnly: "forged"}}, now).effect, "none")

const input = model.submit(result.state, "123456", now + 1)
assert.equal(input.effect, "approve")
assert.equal(input.message, "A" + requestId + requestKey + "123456")
assert.equal(input.state.submitted, true)
assert.equal(model.submit(input.state, "another", now + 2).effect, "none")

result = change(input.state, envelope("update", "touch"), now + 2)
assert.equal(result.effect, "none")
assert.equal(result.state.card.phase, "approval")
assert.equal(result.state.submitted, true)

const wrongClose = {action: "close", requestId, requestKey: "0".repeat(32)}
assert.equal(change(result.state, wrongClose, now + 3).effect, "none")
assert.equal(change(result.state, {action: "close", requestId, requestKey}, now + 3).effect, "close")

const closeState = change(null, envelope(), now).state
const rawClose = JSON.stringify({action: "close", requestId, requestKey})
assert.equal(model.closeFromRaw(rawClose, closeState).effect, "close")
for (const raw of [
  rawClose + "\n",
  JSON.stringify({action: "close", requestId, requestKey, extra: true}),
  JSON.stringify({action: "open", requestId, requestKey}),
  JSON.stringify({action: "close", requestId, requestKey: "0".repeat(32)}),
  "{bad json}",
]) {
  assert.equal(model.closeFromRaw(raw, closeState).effect, "none")
}

const shell = fs.readFileSync(path.join(__dirname, "shell.qml"), "utf8")
const closeDispatch = shell.indexOf("if (closeFromRaw(payloadJson)) return")
const verifyGate = shell.indexOf("TransportModel.prepareVerification(payloadJson")
assert.ok(closeDispatch >= 0 && closeDispatch < verifyGate)
const rootClose = shell.slice(shell.indexOf("function closeFromRaw(payloadJson)"),
  shell.indexOf("function acceptVerified"))
assert.match(rootClose, /expiryTimeout\.stop\(\)/)
assert.match(rootClose, /activeState = null/)
assert.match(rootClose, /displayCard = \(\{\}\)/)
assert.match(rootClose, /hidePanel\(\)/)
assert.doesNotMatch(rootClose, /sendCancel/)

assert.equal(change(null, {...envelope(), reply: "/tmp/stolen"}, now).effect, "none")
assert.equal(change(null, {...envelope(), reply: reply + "/../../stolen"}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyServerPid: 1235}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyServerUid: 1000}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyServerStart: 0}, now).effect, "none")
assert.equal(model.cancelMessage(result.state), "C" + requestId + requestKey)
assert.equal(change(null, {...envelope(), card: {...context(), verified: false}}, now).effect, "none")
assert.equal(change(null, {...envelope(), card: {...context(), requestId: "1".repeat(32)}}, now).effect, "none")
assert.equal(change(null, {...envelope(), deadlineEpochMs: now - 1}, now).effect, "none")
assert.equal(change(null, {...envelope(), deadlineEpochMs: now + 600_001}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyDeadlineEpochMs: undefined}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyDeadlineEpochMs: now + 89_999}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyDeadlineEpochMs: now + 600_001,
  deadlineEpochMs: now + 600_001}, now).effect, "none")
assert.equal(change(null, {...envelope(), replyDeadlineEpochMs: now - 1,
  deadlineEpochMs: now - 1}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), requestKey: "0".repeat(32)}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), card: {...context("touch"), target: "omarchy-main"}}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), card: {...context("touch"), argv: [[120]]}}, now).effect, "none")
const secondKey = "a".repeat(32)
const secondId = "b".repeat(32)
assert.equal(change(result.state, {...envelope(), requestId: secondId, requestKey: secondKey,
  reply: "@omarchy-privilege-root-" + replyServerPid + "-" + secondKey,
  card: {...context(), requestId: secondId}}, now + 3).effect, "none")
assert.equal(model.submit(result.state, "bad\nPIN", now + 1).effect, "none")
assert.equal(model.submit(result.state, "1234", now + 90_000).effect, "expired")
const freshState = change(null, envelope(), now).state
assert.equal(model.submit(freshState, "1234", freshState.replyDeadlineEpochMs - 1).effect, "approve")
assert.equal(model.submit(freshState, "1234", freshState.replyDeadlineEpochMs).effect, "expired")
console.log("privilege transport lifecycle: PASS")
