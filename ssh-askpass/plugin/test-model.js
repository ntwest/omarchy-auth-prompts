// Unit tests for AskpassModel.js: `node test-model.js`.
const assert = require("assert")
const m = require("./AskpassModel.js")
let passed = 0
function check(actual, expected, name) { assert.deepStrictEqual(actual, expected, name); passed++ }

check(m.pinNote(8, 1), {text: "8 PIN tries left", level: "muted"}, "plenty")
check(m.pinNote(4, 1), {text: "4 PIN tries left", level: "muted"}, "four")
check(m.pinNote(3, 1), {text: "Only 3 PIN tries left", level: "warn"}, "three")
check(m.pinNote(2, 1), {text: "Only 2 PIN tries left", level: "warn"}, "two")
check(m.pinNote(1, 1), {text: "Last try: wrong PIN erases key's logins", level: "critical"}, "last")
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
check(m.queueEntries(JSON.stringify({entries: entries, polkit_busy: false})).length, 3, "parse")
check(m.queueEntries("Traceback (most recent call last)"), [], "garbage")
check(m.queueEntries('{"entries": 5}'), [], "wrong shape")

check(m.labelText("root@h", true), "Authorize SSH: root@h", "verified label")
check(m.labelText("root@h", false), "Authorize SSH: unverified host", "unverified label")

check(m.placeholder("pin", "Enter PIN for ED25519-SK key k: ", false), "Security key PIN", "pin placeholder")
check(m.placeholder("text", "(root@h) Password: ", true), "Server asks: (root@h) Password:", "server prompt")
check(m.placeholder("text", "  ", false), "Answer", "empty prompt")
const hostKey = "The authenticity of host 'h (1.2.3.4)' can't be established.\nED25519 key fingerprint is SHA256:abc.\nAre you sure you want to continue connecting (yes/no/[fingerprint])?"
check(m.placeholder("text", hostKey, false), "Are you sure you want to continue connecting (yes/no/[fingerprint])?", "question line only")
check(m.promptDetail("text", hostKey), "The authenticity of host 'h (1.2.3.4)' can't be established.\nED25519 key fingerprint is SHA256:abc.", "detail lines")
check(m.promptDetail("text", "Password: "), "", "one line: no detail")
check(m.promptDetail("pin", "a\nEnter PIN for ED25519-SK key k: "), "", "pin: no detail")
check(m.placeholder("text", "Banner\n(root@h) Password: ", true), "Server asks: (root@h) Password:", "server question line")
check(m.showClear("text", false, hostKey, false), true, "host key question still clear")
check(m.afterSubmit("pin", "touch"), {view: "touch", ms: 3000}, "PIN then touch: switch to the key in place")
check(m.afterSubmit("pin", "maybe"), {view: "wait", ms: 1500}, "PIN, touch unknown: wait briefly for ssh's touch notice")
check(m.afterSubmit("pin", "none"), {view: "close", ms: 0}, "PIN, no touch: close at once")
check(m.afterSubmit("text", "wait"), {view: "wait", ms: 3000}, "a security key's passphrase: hold for its PIN or touch")
check(m.afterSubmit("text", "none"), {view: "close", ms: 0}, "anything else: close")
check(m.afterSubmit("pin", true), {view: "close", ms: 0}, "unknown value: close")
check(m.placeholder("pin", "Enter PIN for ED25519-SK key k: ", false, true), "Waiting for security key…", "waiting placeholder")
check(m.placeholder("text", "Enter passphrase for key 'k': ", false, true), "Waiting for security key…", "waiting after passphrase")

check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/r.0a1b2c3d4e5f"), true, "new path")
check(m.replyPathOk("/run/user/1000/ssh-askpass/r.0a1b2c3d4e5f"), false, "old path refused")
check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/../x"), false, "traversal refused")
check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/r.0a1b2c3d4e5f\n"), false, "newline refused")

check(m.showClear("text", false, "Username for 'https://github.com': ", true), true, "git username in clear")
check(m.showClear("text", false, "Password for 'https://u@github.com': ", false), false, "git password masked")
check(m.showClear("text", false, "Are you sure (yes/no)? ", false), true, "host key in clear")
check(m.showClear("text", true, "(root@h) Username: ", true), false, "server prompt never in clear")
check(m.showClear("pin", false, "Enter PIN", true), false, "pin never in clear")

console.log(passed + " askpass model tests pass")
