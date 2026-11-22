// Node tests for the remote privilege card's complete, bounded presentation model.
const assert = require("node:assert/strict")
const model = require("./PrivilegeModel.js")

const capability = {
  version: 3,
  completeContext: true,
  requestCleanup: true,
  combinedApproval: true,
  boundInvocation: true,
  boundReplySocket: true,
  signedEnvelope: true,
  ready: true
}

function payload(phase = "approval") {
  return {
    capability,
    verified: true, // Controller assertion; the model does not authenticate JSON.
    phase,
    requestId: "0123456789abcdef0123456789abcdef",
    requester: "Main",
    target: "Basement",
    seat: "Laptop",
    requesterUser: "ntw",
    executionUser: "root",
    keyLabel: "0406",
    keyFingerprint: "SHA256:" + "A".repeat(43), // Deliberate software fixture, not a host or owner key.
    expiresInSeconds: 90,
    expiresLabel: "2026-10-23 13:45 EDT",
    argv: [Array.from(Buffer.from("/usr/bin/printf")), Array.from(Buffer.from('a"b\\c')),
      [0x09], []],
    preview: false
  }
}

const good = payload()
assert.equal(model.validate(good), true)
assert.equal(model.validate({...good, keyLabel: "0408"}), true)
assert.equal(model.rows({...good, keyLabel: "0408"}).selectedKey, "0408")
assert.equal(model.validate({...good, keyLabel: "0409"}), false)
const view = model.rows(good)
assert.equal(view.heading, "Approve root command on Basement")
assert.equal(view.route, "Runs on Basement · User: ntw → root")
assert.equal(view.requester, "Requested through Main")
assert.equal(view.seat, "Approve on Laptop · Key 0406")
assert.equal(view.selectedKey, "0406")
assert.equal(view.keyFingerprint, good.keyFingerprint)
assert.equal(view.requestId, good.requestId)
assert.equal(view.expiry, "Approval expires: 2026-10-23 13:45 EDT (90s remaining)")
assert.deepEqual(view.arguments, [
  "0 [15 bytes]: /usr/bin/printf",
  '1 [5 bytes]: a"b\\\\c',
  "2 [1 byte]: \\x09",
  "3 [0 bytes]: "
])
assert.equal(view.arguments.join("\n"), view.command)
assert.equal(view.summary.length <= 120, true)
assert.match(view.summary, /Main.*Basement.*Laptop.*0406/)
assert.equal(view.summary.includes(good.requestId), false)
assert.equal(view.summary.includes(good.requestId.slice(0, 8)), false)
assert.deepEqual(view.diagnostics, [
  {text: "Request: " + good.requestId, level: "metadata"},
  {text: "Key fingerprint: " + good.keyFingerprint, level: "metadata"}
])
const actions = {
  approval: "Enter PIN and approve this root command", pin: "Enter PIN and approve this root command",
  retry: "Enter the PIN again to approve this root command",
  touch: "Touch the selected key to approve this root command", queue: "Waiting for the authentication queue",
  wait: "Waiting for the target result", cancelled: "Request cancelled", failed: "Approval failed"
}
const hostile = {...good, argv: [...good.argv, Array.from(Buffer.from('<b>Job: fake</b> $(touch /tmp/no)')),
  [0x09, 0x1b, 0x7f]]}
for (const phase of Object.keys(actions)) {
  const state = model.rows({...hostile, phase})
  assert.equal(state.action, actions[phase])
  assert.equal(state.command, model.rows(hostile).command)
  for (const name of ["route", "requester", "seat", "expiry"])
    assert.equal(state[name], view[name], phase + " retains " + name)
  assert.deepEqual(state.diagnostics, view.diagnostics)
  assert.match(state.command, /<b>Job: fake<\/b> \$\(touch \/tmp\/no\)/)
  assert.equal(state.arguments.at(-1), String.raw`5 [3 bytes]: \x09\x1b\x7f`)
}
assert.equal(model.validate({...good, phase: "completed"}), false)
const controls = payload()
controls.argv = [[0x22, 0x5c, 0x1b, 0x7f, 0xc3, 0xa9]]
assert.equal(model.rows(controls).arguments[0], String.raw`0 [6 bytes]: "\\\x1b\x7f\xc3\xa9`)

for (const invalidUtf8 of [
  [0x80],                 // Continuation byte without a lead byte.
  [0xc3],                 // Truncated two-byte character.
  [0xc0, 0x80],           // Overlong encoding.
  [0xed, 0xa0, 0x80],     // UTF-16 surrogate.
  [0xf4, 0x90, 0x80, 0x80], // Above U+10FFFF.
  [0x61, 0xf0, 0x9f, 0x94] // Truncated final character.
]) {
  const invalid = {...good, argv: [good.argv[0], invalidUtf8]}
  assert.equal(model.validate(invalid), false, "invalid UTF-8 must refuse before PIN")
  assert.equal(model.rows(invalid), null)
  assert.deepEqual(model.afterSubmit(invalid), {view: "none", ms: 0})
}

for (const phase of ["approval", "pin", "touch", "queue", "wait", "retry", "cancelled", "failed"]) {
  const state = model.rows(payload(phase))
  assert.equal(state.command, view.command, phase + " retains full command")
  assert.equal(state.requestId, good.requestId, phase + " retains request ID")
  assert.equal(state.keyFingerprint, good.keyFingerprint, phase + " retains exact key")
  assert.equal(state.phase, phase)
}

assert.deepEqual(model.afterSubmit(good), {view: "touch", ms: 0})
assert.deepEqual(model.afterSubmit(payload("pin")), {view: "touch", ms: 0})
assert.deepEqual(model.afterSubmit(payload("queue")), {view: "none", ms: 0})
assert.deepEqual(model.afterSubmit({...good, preview: true}), {view: "none", ms: 0})

const long = payload("queue")
long.argv = [4079, 4079, 4079, 4080].map(size => Array(size).fill(0x78))
assert.equal(model.validate(long), true)
const longView = model.rows(long)
assert.equal(longView.arguments.length, 4)
assert.equal(longView.command.length, 16384, "numbered inspection reaches the display ceiling")
assert.equal(longView.arguments[3].length, 4080 + "3 [4080 bytes]: ".length)
assert.equal(longView.command.includes("x".repeat(4080)), true)
assert.equal(model.rows({...long, phase: "wait"}).command, longView.command)
assert.equal(longView.summary.length <= 120, true)
const names = {...good, requester: "R".repeat(80), target: "T".repeat(80), seat: "S".repeat(80)}
assert.equal(model.rows(names).summary.length <= 120, true)
assert.match(model.rows(names).summary, /Key 0406$/)
const escapedBoundary = {...good, argv: [Array(4092).fill(0x01)]}
assert.equal(model.validate(escapedBoundary), true)
assert.equal(model.rows(escapedBoundary).command.length, 16384)

for (const bad of [
  {...good, verified: false},
  {...good, capability: {...capability, version: 2}},
  {...good, capability: {...capability, signedEnvelope: false}},
  {...good, capability: {...capability, boundInvocation: false}},
  {...good, capability: {...capability, extra: true}},
  {...good, keyFingerprint: "unknown"},
  {...good, keyLabel: "unknown"},
  {...good, requestId: "short"},
  {...good, target: "Basement\nApprove anything"},
  {...good, target: "Base\u200bment"},
  {...good, requester: "Main\t"},
  {...good, seat: "Lap\x1btop"},
  {...good, expiresLabel: "tomorrow\x7f"},
  {...good, seat: "Lap\u00adtop"},
  {...good, requester: "Ma\u2060in"},
  {...good, requester: "unknown"},
  {...good, seat: "Unknown"},
  {...good, phase: "mystery"},
  {...good, expiresInSeconds: 0},
  {...good, argv: [[0x00]]},
  {...good, argv: [[], [0x61]]},
  {...good, argv: [[256]]},
  {...good, argv: [Array(4097).fill(0x61)]},
  {...good, argv: [Array(4080).fill(0x78), ...long.argv.slice(1)]},
  {...good, argv: Array.from({length: 4}, () => Array(4095).fill(0x01))},
  {...good, argv: [Array(4093).fill(0x01)]},
  {...good, reply: "/tmp/forged-fifo"},
  {...good, cleanupPath: "/tmp/other-request"},
  {...good, preview: "true"}
]) {
  assert.equal(model.validate(bad), false, JSON.stringify(bad).slice(0, 100))
  assert.equal(model.rows(bad), null)
}

// v4: empty keyLabel plus the allowed key labels, with generic key text.
function v4(phase = "approval", labels = ["0406", "0407"]) {
  return {...payload(phase), keyLabel: "", keyLabels: labels}
}
const v4Pin = v4("pin")
assert.equal(model.validate(v4Pin), true)
assert.equal(model.presentation(v4Pin).promptLabel, "Seat approval security-key PIN")
assert.equal(model.presentation(v4("touch")).status, "Touch your security key")
assert.equal(model.rows(v4("touch")).action, "Touch your security key to approve this root command")
assert.equal(model.rows(v4Pin).seat, "Approve on Laptop")
assert.equal(model.rows(v4Pin).summary.includes("Key"), false)
assert.equal(model.presentation(v4Pin).details.some(row => row.text === "Allowed keys: 0406, 0407"), true)
assert.deepEqual(model.rows(v4Pin).diagnostics[1], {text: "Key set: " + good.keyFingerprint, level: "metadata"})
assert.equal(model.presentation(v4Pin).details.some(row => row.text.startsWith("Key fingerprint")), false)
assert.equal(model.presentation(v4("touch", ["a_b-C"])).status, "Touch your security key")
assert.equal(model.validate(v4("approval", Array.from({length: 8}, (_, i) => "k" + i))), true)
assert.equal(model.validate(v4("approval", ["A".repeat(16)])), true)
// v2 still shows its key.
assert.equal(model.presentation(payload("pin")).promptLabel, "Seat approval PIN for key 0406")
assert.equal(model.presentation(payload("touch")).status, "Touch key 0406")
assert.equal(model.presentation(payload("pin")).details.some(row => row.text.startsWith("Allowed keys")), false)

for (const bad of [
  {...good, keyLabels: ["0406"]},                       // keyLabels with a v2 keyLabel
  {...v4Pin, keyLabel: "0406"},                         // v4 needs an empty keyLabel
  {...v4Pin, keyLabels: []},
  {...v4Pin, keyLabels: Array.from({length: 9}, (_, i) => "k" + i)},
  {...v4Pin, keyLabels: ["0406", "0406"]},
  {...v4Pin, keyLabels: ["A".repeat(17)]},
  {...v4Pin, keyLabels: [""]},
  {...v4Pin, keyLabels: ["04.06"]},
  {...v4Pin, keyLabels: ["04 06"]},
  {...v4Pin, keyLabels: ["04/06"]},
  {...v4Pin, keyLabels: ["é"]},
  {...v4Pin, keyLabels: ["04\n"]},
  {...v4Pin, keyLabels: [406]},
  {...v4Pin, keyLabels: "0406"},
  {...v4Pin, keyLabels: null},
  {...v4Pin, extra: true},
  {...good, keyLabel: ""},                              // empty keyLabel without keyLabels
  (() => { const p = {...v4Pin}; delete p.keyLabel; return p })()
]) {
  assert.equal(model.validate(bad), false, JSON.stringify(bad).slice(0, 120))
  assert.equal(model.rows(bad), null)
  assert.equal(model.presentation(bad), null)
}

console.log("privilege model tests pass")
