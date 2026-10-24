const assert = require("node:assert/strict")
const fs = require("node:fs")
const vm = require("node:vm")

const model = vm.runInNewContext(
  fs.readFileSync(`${__dirname}/PanelModel.js`, "utf8") + "\n({ rows })",
  {}
)

function payload(preview) {
  return {
    phase: "pin",
    requestId: "42".repeat(16),
    requester: "Main",
    target: "Basement",
    seat: "Laptop",
    requesterUser: "ntw",
    executionUser: "root",
    keyLabel: "0406",
    keyFingerprint: "SHA256:" + "A".repeat(43),
    expiresLabel: "within 90 seconds",
    argv: [[47, 117, 115, 114, 47, 98, 105, 110, 47, 105, 100]],
    preview
  }
}

assert.equal(model.rows(payload(true), false).selectedKey, "0406")
assert.equal(model.rows(payload(false), true).command, "0 [11 bytes]: /usr/bin/id")
assert.equal(model.rows(payload(false), false), null)
assert.equal(model.rows(payload(true), true), null)
assert.equal(model.rows({...payload(false), target: "unknown"}, true), null)
assert.equal(model.rows({...payload(false), argv: [[47], [0]]}, true), null)
