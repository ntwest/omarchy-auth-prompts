#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_dir"
mkdir -p .privilege-build/ui-preview
touch .privilege-build/ui-preview/.nobackup

# Qt can otherwise send QML errors to the desktop journal instead of this test's log.
render_preview() {
  local preview_source="$1"
  local preview_log="$2"
  QT_FORCE_STDERR_LOGGING=1 QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
    qml6 --quit-after 30000 -I tests/fixtures/privilege-card-preview \
    "$preview_source" > "$preview_log" 2>&1
  cat "$preview_log"
  if rg 'TypeError|ReferenceError|Unable to assign|failed to load|Binding loop|Error:' "$preview_log"; then
    return 1
  fi
}

node tests/fixtures/privilege-card-preview/build-prompt-fixtures.js --output .privilege-build/ui-preview
render_preview tests/fixtures/privilege-card-preview/EndPreview.qml .privilege-build/ui-preview/end.log
render_preview tests/fixtures/privilege-card-preview/AccentProbe.qml .privilege-build/ui-preview/accent.log
render_preview .privilege-build/ui-preview/PromptFixtures.qml .privilege-build/ui-preview/states.log

node <<'JS'
const assert = require("node:assert/strict")
const fs = require("node:fs")
const vm = require("node:vm")
const base = ".privilege-build/ui-preview/"
const data = {}
vm.runInNewContext(fs.readFileSync(base + "FixtureData.js", "utf8"), data)
const expected = data.states.flatMap(state => [state.name + "-normal.png", state.name + "-narrow.png"])
expected.push("delegated-long-end-narrow-short.png", "normal-end.png", "narrow-end.png")
const log = fs.readFileSync(base + "states.log", "utf8") + fs.readFileSync(base + "end.log", "utf8")
for (const name of expected) {
  assert.ok(log.includes(base + name), "fresh capture: " + name)
  assert.ok(fs.statSync(base + name).size > 0, "PNG exists: " + name)
}
const accents = fs.readFileSync(base + "accent.log", "utf8")
assert.equal((accents.match(/three readable, distinct approval accents/g) || []).length, 3)
console.log(expected.length + " fresh PNG captures; final markers reachable; three accent checks passed")
JS
