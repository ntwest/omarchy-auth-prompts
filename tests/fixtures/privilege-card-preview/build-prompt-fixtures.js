// Extract visuals only. Never instantiate the canonical controller roots in the preview.
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const {pathToFileURL} = require("node:url")
const askpass = require("../../../ssh-askpass/plugin/AskpassModel.js")
const polkit = require("../../../polkit-dialog/PolkitModel.js")
const privilege = require("../../../ssh-askpass/plugin/PrivilegeModel.js")
const repo = path.resolve(__dirname, "../../..")
assert.equal(process.argv[2], "--output")
assert.equal(process.argv.length, 4)
const output = path.resolve(repo, process.argv[3])
assert.equal(output, path.join(repo, ".privilege-build/ui-preview"), "output stays in ignored preview directory")
fs.mkdirSync(output, {recursive: true})

function visual(file, namespace) {
  const source = fs.readFileSync(path.join(repo, file), "utf8")
  const boundary = "  PanelWindow {\n    id: panel\n"
  assert.equal(source.split(boundary).length, 2, "exact final panel boundary: " + file)
  assert.ok(source.endsWith("\n  }\n}\n"), "final panel suffix: " + file)
  let body = source.slice(source.indexOf(boundary), -3)
  const removals = [
    '    color: "transparent"\n',
    "    anchors { top: true; bottom: true; left: true; right: true }\n",
    '    WlrLayershell.namespace: "' + namespace + '"\n',
    "    WlrLayershell.layer: WlrLayer.Overlay\n",
    "    WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive\n",
    "    exclusionMode: ExclusionMode.Ignore\n"
  ]
  for (const line of removals) {
    assert.equal(body.split(line).length, 2, "expected removal remains exact: " + line)
    body = body.replace(line, "")
  }
  body = body.replace("  PanelWindow {", "  Item {\n    anchors.fill: parent")
  body = body.replaceAll(/(?:AskpassModel|PolkitModel)\.PREVIEW_BACKDROP\.width/g, "760")
    .replaceAll(/(?:AskpassModel|PolkitModel)\.PREVIEW_BACKDROP\.height/g, "520")
  assert.doesNotMatch(body, /\b(?:Process|IpcHandler|PolkitAgent|InstallPaths|Quickshell|WlrLayershell|ExclusionMode|Timer)\b/,
    "fixture must contain visuals only")
  return body
}
const common = `
  id: root
  property var fixture: ({})
  property string fontFamily: Style.font.menuFamily
  property color accent: fixture.accent || "#3fa7d6"
  property color background: Color.polkit.background
  property color foreground: Color.polkit.text
  property color scrim: "transparent"
  property var borderSpec: ({color: accent, width: 2})
  property int cornerRadius: Style.cornerRadius
  property int contentMargin: Style.spacing.panelPadding
  property int fieldHeight: 42
  property int cardHeight: fieldHeight + contentMargin * 2
  property int inputCardWidth: Math.min(540, panel.width - Style.gapsOut * 2)
  property bool submitted: false
  property bool labelReversed: false
  property string securityKeyGlyph: "\uf43d"
  property var previewOpts: ({tag: true, backdrop: false, border: "", borderWidth: 2})
  function refocus() {}
  function submitResponse() {}
`
const ssh = common + `
  property bool opened: true
  property bool preview: true
  property string mode: fixture.mode || "pin"
  property bool verified: fixture.verified !== false
  property bool rootLogin: fixture.rootLogin || !verified
  property bool waiting: mode === "wait"
  property bool touchMode: mode === "touch"
  property bool keyView: touchMode || waiting
  property int cardWidth: keyView ? cardHeight : inputCardWidth
  property bool blinkKey: false
  property bool clearText: false
  property string placeholder: fixture.placeholder || "Security key PIN"
  property var messages: fixture.primary || []
  property var displayMessages: messages
  property var diagnostics: fixture.diagnostics || []
  property bool diagnosticsExpanded: fixture.expanded === true
  function labelText() { return fixture.heading || "Authorize SSH: ntw@Basement" }
  property int dismissCount: 0
  function dismiss() { dismissCount++ }
  function accentTextColor() { return "#101315" }
`
const local = common + `
  property bool dialogVisible: true
  property bool previewing: true
  property bool cardShown: true
  property int shakeOffset: 0
  property bool inputGuard: false
  property bool pinRequested: fixture.mode === "pin"
  property bool fingerprintMode: fixture.mode === "fingerprint"
  property bool securityKeyMode: fixture.mode === "key"
  property bool securityKeyWaitingGlyph: fixture.mode === "waiting"
  property bool showSecurityKeyGlyph: securityKeyMode
  property bool waitingMode: fingerprintMode || securityKeyMode || securityKeyWaitingGlyph
  property int cardWidth: waitingMode ? cardHeight : inputCardWidth
  property bool blinkSecurityKeyIcon: false
  property bool errorFlash: fixture.mode === "error"
  property bool responseVisible: false
  property bool responseRequired: !waitingMode
  property color reversedLabelText: "#101315"
  property var localContext: fixture.context || ({})
  property string localAction: fixture.action || ""
  property var messages: fixture.messages || []
  function cancelRequest() {}
`
for (const [name, file, namespace, props] of [
  ["SshFixture", "ssh-askpass/plugin/shell.qml", "omarchy-ssh-askpass", ssh],
  ["PolkitFixture", "polkit-dialog/PolkitAgent.qml", "omarchy-polkit", local]
]) {
  const qml = ('import QtQuick\nimport qs.Commons as Commons\nimport qs.Ui\nItem {\n' + props + visual(file, namespace) + "\n}\n").replace(/\b(Style|Color|Util)\./g, "Commons.$1.")
  assert.doesNotMatch(qml, /\b(?:Process|IpcHandler|PolkitAgent|InstallPaths|Quickshell|WlrLayershell|ExclusionMode|Timer)\b/)
  fs.writeFileSync(path.join(output, name + ".qml"), qml)
}

const bytes = text => Array.from(Buffer.from(text))
const payload = {
  capability: privilege.CAPABILITY, verified: true, phase: "approval", preview: true,
  requestId: "0123456789abcdef0123456789abcdef", requester: "Main", target: "Basement", seat: "Laptop",
  requesterUser: "ntw", executionUser: "root", keyLabel: "0407", keyFingerprint: "SHA256:" + "A".repeat(43),
  expiresInSeconds: 90, expiresLabel: "2026-10-29 15:00 EDT",
  argv: [bytes("/usr/bin/printf"), bytes('<b>Job: fake</b> $(echo literal) "quotes" \\'), [], [9, 27, 127]]
}
const states = []
for (const phase of ["approval", "pin", "touch", "queue", "wait", "retry", "cancelled", "failed"])
  states.push({name: "root-" + phase, type: "root", payload: {...payload, phase}})
states.push({name: "root-diagnostics", type: "root", payload, expanded: true})
states.push({name: "root-long-end", type: "root", end: true,
  payload: {...payload, requester: "M".repeat(80), target: "B".repeat(80), seat: "L".repeat(80),
    argv: [Array(3900).fill(1), bytes("FINAL_ARGUMENT_REACHED_7F21")]}})
states.push({...states.find(state => state.name === "root-long-end"), name: "root-long-context", end: false})
const seat = "Main → ntw@Basement · Key: Owner 0407 · Seat: Laptop · Job: " + "a".repeat(32) +
  " · Expires: 2026-10-29 15:00 EDT · Submitted description: "
for (const delegated of [true, false]) {
  for (const mode of ["confirm", "pin", "touch", "wait"]) {
    const action = mode === "confirm" ? "Press Enter to approve SSH" : mode === "pin" ? "Enter PIN to log in" :
      mode === "touch" ? "Touch your security key to log in" : "Waiting for SSH login"
    const options = delegated ? {seatDetails: seat + '<b>Job: fake</b> $(echo literal)'} :
      {requestingMachine: "Main", detail: "SSH key file: /home/example/.ssh/id_ed25519_sk"}
    const messages = askpass.cardMessages({...options, action})
    states.push({name: (delegated ? "delegated-" : "ordinary-") + mode, type: "ssh", mode,
      primary: messages, diagnostics: askpass.diagnosticMessages(options),
      placeholder: askpass.placeholder(mode, "SSH passphrase", false)})
  }
}
const delegated = states.find(state => state.name === "delegated-pin")
states.push({...delegated, name: "delegated-diagnostics", expanded: true})
states.push({...delegated, name: "delegated-long-end", end: true, heading: "Authorize SSH: ntw@" + "B".repeat(80),
  primary: askpass.cardMessages({seatDetails: seat.replace("Main", "M".repeat(80)) +
    "<b>Job: fake</b> ".repeat(180) + "FINAL_DESCRIPTION_REACHED_7F21", action: "Enter PIN to log in"})})
states.push({...delegated, name: "ssh-root-warning", heading: "Authorize SSH: root@Basement", rootLogin: true})
states.push({...delegated, name: "ssh-unverified", heading: "Authorize SSH: unverified host", verified: false,
  primary: askpass.cardMessages({requestingMachine: "Main", detail: "Unverified server asks: Password:", action: "Answer to log in"}), diagnostics: []})
const localActions = {password: "Enter password to authorize this local action", pin: "Enter PIN to authorize this local action",
  key: "Touch the selected key to authorize this local action", fingerprint: "Scan your finger to authorize this local action",
  waiting: "Waiting for local authentication", error: "Authentication failed"}
for (const mode of Object.keys(localActions))
  states.push({name: "local-" + mode, type: "local", mode, accent: "#e68e0d",
    context: polkit.localPresentation({message: "Authentication is required to install software. <b>literal action</b>", mode}),
    action: localActions[mode], messages: mode === "error" ? [{text: "Authentication failed. Try again.", level: "error"}] : []})
states.push({name: "local-long-end", type: "local", mode: "password", accent: "#e68e0d", end: true,
  context: polkit.localPresentation({message: "Long <b>literal action</b> ".repeat(160) + "FINAL_ACTION_REACHED_7F21", mode: "password"}),
  action: localActions.password})
for (const type of ["root", "ssh", "local"])
  states.push({...states.find(state => state.type === type), name: type + "-light", light: true,
    accent: type === "ssh" ? "#217384" : "#613b85"})
states.push({name: "completed-closed", type: "closed"})
for (const state of states.filter(state => state.type === "root"))
  assert.equal(privilege.validate(state.payload), true, "accepted payload: " + state.name)
fs.writeFileSync(path.join(output, "FixtureData.js"), "var states = " + JSON.stringify(states, null, 2) + "\n")
const harness = fs.readFileSync(path.join(__dirname, "PromptFixtures.qml"), "utf8")
assert.equal(harness.split("__ROOT_COMPONENTS__").length, 2)
fs.writeFileSync(path.join(output, "PromptFixtures.qml"), harness.replace("__ROOT_COMPONENTS__", pathToFileURL(path.join(repo, "ssh-askpass/plugin")).href))
console.log(states.length + " isolated fixture states generated; all root payloads accepted")
