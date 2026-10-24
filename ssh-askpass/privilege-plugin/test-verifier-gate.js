const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const gate = require("./TransportModel.js")
const card = require("../plugin/PrivilegeModel.js")

const requestId = "0123456789abcdef0123456789abcdef"
const requestKey = "fedcba9876543210fedcba9876543210"
const now = 1_000_000
const reply = "@omarchy-privilege-root-1234-" + requestKey

function normalizedEnvelope() {
  return {
    action: "open", admission: {signed: "fixture"},
    card: {
      capability: card.CAPABILITY, verified: true, phase: "approval", requestId,
      requester: "omarchy-main", target: "omarchy-basement", seat: "omarchy-legion-laptop",
      requesterUser: "ntw", executionUser: "root", keyLabel: "0406",
      keyFingerprint: "SHA256:" + "A".repeat(43), expiresInSeconds: 90,
      expiresLabel: "within 90 seconds", argv: [[47, 117, 115, 114, 47, 98, 105, 110, 47, 105, 100]],
      preview: false
    },
    deadlineEpochMs: now + 90_000, replyDeadlineEpochMs: now + 90_000,
    requestId, requestKey, reply,
    replyServerUid: 0, replyServerPid: 1234, replyServerStart: 5678
  }
}

const normalized = JSON.stringify(normalizedEnvelope())
const raw = JSON.stringify({signedAdmission: "opaque-fixture"})
assert.equal(typeof gate.prepareVerification, "function")
assert.equal(typeof gate.fromVerifiedProcess, "function")
assert.equal(gate.prepareVerification(raw, null, null, false), false)
assert.equal(gate.prepareVerification(raw, {}, null, true), false)
assert.equal(gate.prepareVerification(raw, null, {}, true), false)
assert.equal(gate.prepareVerification(raw, null, null, true), true)
assert.equal(gate.prepareVerification(raw + "\n", null, null, true), false)
assert.equal(gate.prepareVerification(" ".repeat(262145), null, null, true), false)
assert.equal(gate.prepareVerification("{\"verified\":true,\"ready\":true}", null, null, false), false)

function complete(output, code = 0, status = 0, enabled = true, observedAt = now) {
  return gate.fromVerifiedProcess(output, code, status, null, observedAt, card.validate, enabled)
}

assert.equal(complete(normalized).effect, "open")
assert.equal(complete(normalized, 0, 0, true, now + 89_999).effect, "open")
assert.equal(complete(normalized, 0, 0, true, now + 90_000).effect, "none")
const {replyDeadlineEpochMs, ...oldEnvelope} = normalizedEnvelope()
assert.equal(complete(JSON.stringify(oldEnvelope)).effect, "none")
assert.equal(complete(JSON.stringify({...normalizedEnvelope(), replyDeadlineEpochMs: now + 91_000})).effect, "none")
assert.equal(complete(normalized, 1).effect, "none")
assert.equal(complete(normalized, 0, 1).effect, "none")
assert.equal(complete(normalized, 0, 0, false).effect, "none")
assert.equal(complete(normalized + "\n").effect, "none")
assert.equal(complete(normalized + normalized).effect, "none")
assert.equal(complete("{\"verified\":true,\"ready\":true}").effect, "none")
assert.equal(complete(JSON.stringify({...normalizedEnvelope(), action: "update"})).effect, "none")
assert.equal(complete(JSON.stringify({...normalizedEnvelope(), replyServerUid: 1000})).effect, "none")
assert.equal(complete(JSON.stringify({...normalizedEnvelope(), reply: "/tmp/stolen"})).effect, "none")

const shell = fs.readFileSync(path.join(__dirname, "shell.qml"), "utf8")
assert.match(shell, /\/usr\/libexec\/omarchy-privilege\/privilege-popup-verify/)
assert.match(shell, /PrivilegeModel\.CAPABILITY\.ready/)
assert.match(shell, /StdioCollector\s*\{/)
assert.match(shell, /onExited/)
assert.match(shell, /verificationTimeout/)
assert.match(shell, /expiryTimeout\.interval\s*=\s*Math\.max\(1,\s*result\.state\.replyDeadlineEpochMs\s*-\s*Date\.now\(\)\)/)
assert.match(shell, /root\.activeState\.replyDeadlineEpochMs\s*-\s*Date\.now\(\)/)
assert.doesNotMatch(shell, /JSON\.parse\(payloadJson\)/)
console.log("privilege verifier gate: PASS")
