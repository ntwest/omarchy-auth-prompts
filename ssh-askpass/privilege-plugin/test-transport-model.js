const assert = require("node:assert/strict")
const model = require("./TransportModel.js")
const card = require("../plugin/PrivilegeModel.js")

const requestId = "0123456789abcdef0123456789abcdef"
const requestKey = "fedcba9876543210fedcba9876543210"
const now = 1_000_000
const reply = "/run/user/1000/omarchy-privilege/seat/r." + requestKey
const change = (state, event, time) => model.transition(state, event, time, card.validate)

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
  return {action, card: context(phase), deadlineEpochMs: now + 90_000,
    requestId, requestKey, reply}
}

let result = change(null, envelope(), now)
assert.equal(result.effect, "open")
assert.equal(result.state.card.requestId, requestId)
assert.equal(result.state.reply, reply)

const input = model.submit(result.state, "123456", now + 1)
assert.equal(input.effect, "approve")
assert.deepEqual(JSON.parse(input.message), {requestId, requestKey, action: "approve", pin: "123456"})
assert.equal(input.state.submitted, true)
assert.equal(model.submit(input.state, "another", now + 2).effect, "none")

result = change(input.state, envelope("update", "touch"), now + 2)
assert.equal(result.effect, "update")
assert.equal(result.state.card.phase, "touch")
assert.equal(result.state.submitted, true)

const wrongClose = {action: "close", requestId, requestKey: "0".repeat(32)}
assert.equal(change(result.state, wrongClose, now + 3).effect, "none")
assert.equal(change(result.state, {action: "close", requestId, requestKey}, now + 3).effect, "close")

assert.equal(change(null, {...envelope(), reply: "/tmp/stolen"}, now).effect, "none")
assert.equal(change(null, {...envelope(), reply: reply + "/../../stolen"}, now).effect, "none")
assert.equal(change(null, {...envelope(), card: {...context(), verified: false}}, now).effect, "none")
assert.equal(change(null, {...envelope(), card: {...context(), requestId: "1".repeat(32)}}, now).effect, "none")
assert.equal(change(null, {...envelope(), deadlineEpochMs: now - 1}, now).effect, "none")
assert.equal(change(null, {...envelope(), deadlineEpochMs: now + 600_001}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), requestKey: "0".repeat(32)}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), card: {...context("touch"), target: "omarchy-main"}}, now).effect, "none")
assert.equal(change(result.state, {...envelope("update"), card: {...context("touch"), argv: [[120]]}}, now).effect, "none")
const secondKey = "a".repeat(32)
const secondId = "b".repeat(32)
assert.equal(change(result.state, {...envelope(), requestId: secondId, requestKey: secondKey,
  reply: "/run/user/1000/omarchy-privilege/seat/r." + secondKey,
  card: {...context(), requestId: secondId}}, now + 3).effect, "none")
assert.equal(model.submit(result.state, "bad\nPIN", now + 1).effect, "none")
assert.equal(model.submit(result.state, "1234", now + 90_000).effect, "expired")
console.log("privilege transport lifecycle: PASS")
