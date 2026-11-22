// Unit tests for AskpassModel.js: `node test-model.js`.
const assert = require("assert")
const m = require("./AskpassModel.js")
let passed = 0
function check(actual, expected, name) { assert.deepStrictEqual(actual, expected, name); passed++ }

check(m.pinNote(8, 1), {text: "8 PIN tries left", level: "muted"}, "plenty")
check(m.pinNote(4, 1), {text: "4 PIN tries left", level: "muted"}, "four")
check(m.pinNote(3, 1), {text: "Only 3 PIN tries left", level: "warn"}, "three")
check(m.pinNote(2, 1), {text: "Only 2 PIN tries left", level: "warn"}, "two")
check(m.pinNote(1, 1), {text: "Last PIN attempt — another mistake blocks the key", level: "critical"}, "last")
check(m.pinNote(-1, 1), {text: "", level: "none"}, "unknown")
check(m.pinNote(8, 2), {text: "", level: "none"}, "two keys: no line")
check(m.pinNote(8, 0), {text: "", level: "none"}, "no key: no line")

const entries = [
  {seq: 1, kind: "ssh", state: "active", label: "root@office-tower-omarchy", requester: "claude (pid 4711) in kitty"},
  {seq: 2, kind: "pkexec", state: "waiting", label: "pkexec /usr/bin/true", requester: "bash (pid 9)"},
  {seq: 3, kind: "pkexec", state: "waiting", label: "pkexec /usr/bin/false", requester: "bash (pid 10)"}]
check(m.nextLine(entries), "Next: pkexec /usr/bin/true (bash (pid 9)) · +1 more", "next with more")
check(m.nextLine(entries.slice(0, 2)), "Next: pkexec /usr/bin/true (bash (pid 9))", "next alone")
check(m.nextLine(entries.slice(0, 1)), "", "nothing queued")
check(m.nextLine([{state: "waiting", label: "Authorize running '/usr/bin/true'", requester: ""}]), "Next: Authorize running '/usr/bin/true'", "empty requester: no ()")
check(m.queueEntries(JSON.stringify({entries: entries, polkit_busy: false})).length, 3, "parse")
check(m.queueEntries("Traceback (most recent call last)"), [], "garbage")
check(m.queueEntries('{"entries": 5}'), [], "wrong shape")

check(m.labelText("root@h", true), "Authorize SSH: root@h", "verified label")
check(m.labelText("root@h", false), "Authorize SSH: unverified host", "unverified label")
check(m.labelText("github.com", false, "git"), "Authorize git: github.com", "git's prompt names the site")
check(m.labelText("", false, "git"), "Authorize git: unknown site", "git with no site")
check(m.warnUnverified(false, "ssh"), true, "an unverified ssh prompt is flagged")
check(m.warnUnverified(false, "git"), false, "git's own prompt is not an SSH prompt")
check(m.warnUnverified(true, "ssh"), false, "verified")

check(m.placeholder("pin", "Enter PIN for ED25519-SK key k: ", false), "Security key PIN", "pin placeholder")
check(m.placeholder("text", "(root@h) Password: ", true), "Server asks: (root@h) Password:", "server prompt")
check(m.placeholder("text", "  ", false), "Answer", "empty prompt")
const hostKey = "The authenticity of host 'h (1.2.3.4)' can't be established.\nED25519 key fingerprint is SHA256:abc.\nAre you sure you want to continue connecting (yes/no/[fingerprint])?"
check(m.placeholder("text", hostKey, false), "yes / no / fingerprint", "host key: short label in the field")
check(m.promptDetail("text", hostKey, false), "The authenticity of host 'h (1.2.3.4)' can't be established.\nED25519 key fingerprint is SHA256:abc.\nAre you sure you want to continue connecting (yes/no/[fingerprint])?", "host key: the question moves under the card")
check(m.promptDetail("text", "Password: ", false), "", "one short line: no detail")
check(m.promptDetail("pin", "a\nEnter PIN for ED25519-SK key k: ", false), "", "pin: no detail")
const passphrase = "Enter passphrase for key '/tmp/claude-1000/scratchpad/lab/sk_pin_touch_pw':"
check(m.placeholder("text", passphrase, false), "SSH passphrase", "passphrase prompt: short label")
check(m.promptDetail("text", passphrase, false), "Key file: '/tmp/claude-1000/scratchpad/lab/sk_pin_touch_pw'", "passphrase prompt: the key file under the card")
check(m.placeholder("text", "Enter passphrase for key 'k':", false), "SSH passphrase", "short passphrase prompt: same label")
check(m.promptDetail("text", "Enter passphrase for key 'k':", false), "Key file: 'k'", "short passphrase prompt: key file")
check(m.placeholder("text", "(root@h) Enter passphrase for key 'k':", true), "Server asks: answer below", "a server's look-alike is not ssh's passphrase")
check(m.promptDetail("text", "(root@h) Enter passphrase for key 'k':", true), "Server asks: (root@h) Enter passphrase for key 'k':", "and stays marked as the server's")
const longServer = "(root@h) Verification code from your authenticator app:"
check(m.placeholder("text", longServer, true), "Server asks: answer below", "long server question: short label")
check(m.promptDetail("text", longServer, true), "Server asks: " + longServer, "long server question: still marked as the server's")
check(m.placeholder("text", "Some quite long local question that will not fit?", false), "Answer", "long other question")
check(m.placeholder("text", "Banner\n(root@h) Password: ", true), "Server asks: (root@h) Password:", "server question line")
const gitUser = "Username for 'https://github.com': "
check(m.placeholder("text", gitUser, false, false), "Username", "measured too wide: git's username gets a short label")
check(m.promptDetail("text", gitUser, false, false), "Username for 'https://github.com':", "and the question goes under the card")
check(m.placeholder("text", gitUser, false, true), "Username for 'https://github.com':", "measured to fit: stays in the field")
check(m.promptDetail("text", gitUser, false, true), "", "fits: nothing under the card")
check(m.placeholder("text", "Password for 'https://u@github.com': ", false, false), "Password", "git's password label")
check(m.placeholder("text", "(root@h) Password: ", true, false), "Server asks: answer below", "measured too wide beats the count")
check(m.showClear("text", false, hostKey, false), true, "host key question still clear")
check(m.afterSubmit("pin", "touch"), {view: "touch", ms: 3000}, "PIN then touch: switch to the key in place")
check(m.afterSubmit("pin", "maybe"), {view: "wait", ms: 1500}, "PIN, touch unknown: wait briefly for ssh's touch notice")
check(m.afterSubmit("pin", "none"), {view: "close", ms: 0}, "PIN, no touch: close at once")
check(m.afterSubmit("text", "wait"), {view: "wait", ms: 3000}, "a security key's passphrase: hold for its PIN or touch")
check(m.afterSubmit("text", "none"), {view: "close", ms: 0}, "anything else: close")
check(m.afterSubmit("pin", true), {view: "close", ms: 0}, "unknown value: close")
check(m.keyHint(false, 1), "Touch your security key to log in", "touch, one key")
check(m.keyHint(false, 2), "Touch the blinking key to log in", "touch, two keys")
check(m.longestLine("ab\nabcd\nabc"), "abcd", "longest line")
check(m.longestLine(""), "", "no text")
check(m.keyHint(true, 1), "Waiting for security key", "waiting, like the polkit card")
check(m.keyHint(false, 1, true), "Scan your finger on the key", "a key with a fingerprint sensor")
check(m.keyHint(false, 2, true), "Touch the blinking key to log in", "two keys: today's wording")
check(m.keyHint(true, 1, true), "Waiting for security key", "waiting: no finger yet")
check(m.fingerNote(3, 1), {text: "3 fingerprint tries left", level: "muted"}, "fingerprint tries")
check(m.fingerNote(1, 1), {text: "1 fingerprint try left", level: "warn"}, "last fingerprint try")
check(m.fingerNote(0, 1), {text: "0 fingerprint tries left", level: "warn"}, "none left: the key asks for its PIN")
check(m.fingerNote(-1, 1), {text: "", level: "none"}, "unknown")
check(m.fingerNote(3, 2), {text: "", level: "none"}, "two keys: no line")
check(m.cardMessages({keyView: true, hint: "Scan your finger on the key", finger: {text: "1 fingerprint try left", level: "warn"}}),
      [{text: "Scan your finger on the key", level: "muted"}, {text: "1 fingerprint try left", level: "warn"}], "touch view: hint, then tries")
check(m.cardMessages({keyView: false, finger: {text: "3 fingerprint tries left", level: "muted"}}), [], "no fingerprint tries off the key view")

check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/r.0a1b2c3d4e5f"), true, "new path")
check(m.replyPathOk("/run/user/1000/ssh-askpass/r.0a1b2c3d4e5f"), false, "old path refused")
check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/../x"), false, "traversal refused")
check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/r.0a1b2c3d4e5f\n"), false, "newline refused")

check(m.showClear("text", false, "Username for 'https://github.com': ", true), true, "git username in clear")
check(m.showClear("text", false, "Password for 'https://u@github.com': ", false), false, "git password masked")
check(m.showClear("text", false, "Are you sure (yes/no)? ", false), true, "host key in clear")
check(m.showClear("text", true, "(root@h) Username: ", true), false, "server prompt never in clear")
check(m.showClear("pin", false, "Enter PIN", true), false, "pin never in clear")

// Preview: never a real prompt, takes no input; the tag can be dropped only on the backdrop
check(m.previewOptions({}), {tag: true, backdrop: false, border: "", borderWidth: 2}, "preview defaults")
check(m.previewOptions({tag: false}), {tag: true, backdrop: false, border: "", borderWidth: 2}, "tag stays without the backdrop")
check(m.previewOptions({backdrop: true, tag: false, border: "#e68e0d", borderWidth: 2}), {tag: false, backdrop: true, border: "#e68e0d", borderWidth: 2}, "screenshot options")
check(m.previewOptions({backdrop: true, border: "url(x)", borderWidth: -1}), {tag: true, backdrop: true, border: "", borderWidth: 2}, "bad values fall back")
check(m.previewQueue([{seq: 1, kind: "ssh", state: "active", label: "a", requester: "r"}, {seq: 2, kind: "pkexec", state: "waiting", label: "pkexec /usr/bin/true", requester: "bash (pid 9)"}]),
      "Next: pkexec /usr/bin/true (bash (pid 9))", "preview queue line from given entries")
check(m.previewQueue("nope"), "", "no entries: no line")
// Messages: everything besides the field or icon, in one box under the card, in this order
check(m.cardMessages({keyView: true, hint: "Touch your security key to log in", queue: "Next: x"}),
      [{text: "Touch your security key to log in", level: "muted"}, {text: "Next: x", level: "muted"}], "icon card")
check(m.cardMessages({keyView: false, hint: "Touch", pin: {text: "Only 3 PIN tries left", level: "warn"}, detail: "Key file: 'k'"}),
      [{text: "Key file: 'k'", level: "text"}, {text: "Only 3 PIN tries left", level: "warn"}], "input card: detail before state")
check(m.cardMessages({keyView: true, detail: "Full original detail", action: "Waiting for SSH login"}),
      [{text: "Full original detail", level: "text"}, {text: "Waiting for SSH login", level: "text"}], "wait preserves detail before SSH action")
check(m.cardMessages({pin: {text: "Last PIN attempt — another mistake blocks the key", level: "critical"}}),
      [{text: "Last PIN attempt — another mistake blocks the key", level: "error"}], "last try is an error")
check(m.cardMessages({pin: {text: "", level: "none"}, detail: "", queue: ""}), [], "nothing to say")
check(m.placeholder("confirm", "", false), "Enter to approve · Escape to cancel", "explicit delegated confirmation")
;["confirm", "pin", "touch", "retry", "wait"].forEach(function(phase) {
  check(m.cardMessages({keyView: phase === "touch", seatDetails: "Laptop → ntw@Basement · Key: owner · Seat: Main · Job: ab · Expires: tomorrow"})[0],
        {text: "Laptop → ntw@Basement · Key: owner · Seat: Main · Job: ab · Expires: tomorrow", level: "text"}, phase + " retains complete context")
})
check(m.cardMessages({requestingMachine: "Main"}), [{text: "Requesting machine: Main", level: "text"}], "ordinary outer requester")
const seatLabel = "Main → ntw@Basement · Key: Owner 0406 · Seat: Laptop · Job: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa · Expires: 2026-10-22 12:00:00 EDT · Submitted description: hostname"
check(typeof m.seatPresentation, "function", "seat presentation interface")
check(typeof m.diagnosticMessages, "function", "diagnostic interface")
const seatDiagnostics = [{text: "Job: " + "a".repeat(32), level: "metadata"}]
check(m.diagnosticMessages({seatDetails: seatLabel}), seatDiagnostics, "exact Job is diagnostic")
check(m.seatPresentation("legacy Job: " + "a".repeat(32)),
  {primary: [{text: "legacy Job: " + "a".repeat(32), level: "text"}], diagnostics: []}, "no arbitrary ID parsing")
check(m.diagnosticMessages({seatDetails: seatLabel + " · Job: fake"}), seatDiagnostics, "description cannot replace Job")
check(m.diagnosticMessages({seatDetails: seatLabel.replace("Owner 0406", "Owner · 0406")}), [], "ambiguous grammar has no diagnostics")
const longSeat = seatLabel.replace("Main", "M".repeat(80)).replace("hostname", "<b>literal</b> $(no) Job: fake")
check(m.seatPresentation(longSeat).primary[0].text, "M".repeat(80) + " → ntw@Basement", "full machine name")
check(m.seatPresentation(longSeat).primary[1].text, "Submitted description: <b>literal</b> $(no) Job: fake", "literal description")
const seatLines = [
  {text: "Main → ntw@Basement", level: "route"},
  {text: "Submitted description: hostname", level: "description"},
  {text: "Approve on Laptop · Key: Owner 0406", level: "text"},
  {text: "Expires: 2026-10-22 12:00:00 EDT", level: "metadata"}
]
;["confirm", "pin", "touch", "retry", "wait"].forEach(function(phase) {
  check(m.cardMessages({keyView: phase === "touch", seatDetails: seatLabel}), seatLines,
        phase + " separates complete seat context into readable lines")
})
check(m.cardMessages({seatDetails: seatLabel + " · Job: misleading <b>text</b>"})[1],
      {text: "Submitted description: hostname · Job: misleading <b>text</b>", level: "description"},
      "description separators and markup stay literal description text")
check(m.cardMessages({seatDetails: seatLabel.replace("Owner 0406", "Owner · 0406")}),
      [{text: seatLabel.replace("Owner 0406", "Owner · 0406"), level: "text"}],
      "ambiguous context keeps its full original text")
check(m.closeMatches("aaaaaaaaaaaa", "aaaaaaaaaaaa"), true, "close own card")
check(m.closeMatches("bbbbbbbbbbbb", "aaaaaaaaaaaa"), false, "stale cleanup preserves next card")
check(m.closeMatches("", ""), false, "empty cleanup cannot close ordinary card")
check(m.afterSubmit("pin", "touch", true), {view: "touch", ms: 0}, "labelled PIN handoff persists until notifier or terminal")
check(m.afterSubmit("pin", "touch", false), {view: "touch", ms: 3000}, "ordinary PIN prediction remains bounded")
check(m.cancelCommand("/release/bin/auth-turn", "12", "345"), ["/release/bin/auth-turn", "cancel", "--seq", "12", "--start", "345"], "handoff cancellation uses exact turn identity")
;["", "0", "-1", "1;bad", "01", "9007199254740992"].forEach(function(value) {
  check(m.cancelCommand("/release/bin/auth-turn", value, "345"), [], "unsafe cancellation seq refused " + value)
  check(m.cancelCommand("/release/bin/auth-turn", "12", value), [], "unsafe cancellation start refused " + value)
})
check(m.cancelCommand("relative", "12", "345"), [], "only installed absolute launcher")

check(m.placeholder("approve-pin", "", false), "PIN and approve SSH", "combined approval collects PIN")
check(m.afterSubmit("approve-pin", "touch", true), {view: "touch", ms: 0}, "combined approval retains owned touch")
check(m.showClear("approve-pin", false, "", true), false, "combined PIN is masked")

for (const [key, seq, start] of [["aaaaaaaaaaaa", "12", "345"], ["bbbbbbbbbbbb", "13", "346"]]) {
  check(m.closeMatches(key, key), true, "own exact close")
  check(m.closeMatches(key, key === "aaaaaaaaaaaa" ? "bbbbbbbbbbbb" : "aaaaaaaaaaaa"), false, "successor survives stale close")
  check(m.cancelCommand("/release/bin/auth-turn", seq, start), ["/release/bin/auth-turn", "cancel", "--seq", seq, "--start", start], "exact independent turn")
  for (const invalid of ["", "x", "aaaaaaaaaaaa\n", null]) check(m.closeMatches(key, invalid), false, "malformed close")
}
check(m.presentation({mode: "pin", kind: "ssh"}).promptLabel,
  "SSH login security-key PIN", "PIN prompt names SSH login")
console.log(passed + " askpass model tests pass")
