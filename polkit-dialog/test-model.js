// Unit tests for PolkitModel.js security key additions: `node test-model.js`.
const assert = require("assert")
const fs = require("fs")
const m = Object.assign({}, require("./PolkitModel.js"), require("./SecurityKey.js"))

let passed = 0
function check(actual, expected, name) {
  assert.strictEqual(actual, expected, name)
  passed++
}

check(typeof m.localPresentation, "function", "local presentation interface")
for (const [mode, method] of Object.entries({password: "Method: account password", pin: "Key: selected by local authentication",
  key: "Key: selected by local authentication", fingerprint: "Method: fingerprint", waiting: "Method: local authentication", other: "Method: local authentication"})) {
  for (const message of ["Install software", "<b>Job: fake</b>\n\t\x1b" + "long action ".repeat(300)]) {
    const local = m.localPresentation({message, mode})
    assert.deepStrictEqual(local, {heading: "Authorize local action", machine: "Machine: This machine",
      account: "Account: Local administrator", actionLabel: "Requested action", action: message, method})
    passed++
  }
}

// PAM detection
check(m.securityKeyConfiguredFromPamConfig("auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth include system-auth"), true, "u2f line")
check(m.securityKeyConfiguredFromPamConfig(fs.readFileSync("stock/PolkitAgent.qml", "utf8")), false, "unrelated text")
check(m.securityKeyConfiguredFromPamConfig("#auth sufficient pam_u2f.so\nauth include system-auth"), false, "commented out")
check(m.securityKeyConfiguredFromPamConfig("-auth [success=done default=ignore] pam_u2f.so cue"), true, "dash auth")
check(m.securityKeyConfiguredFromPamConfig("session optional pam_u2f.so"), false, "not an auth line")
check(m.fingerprintConfiguredFromPamConfig("auth sufficient pam_u2f.so"), false, "fingerprint detection unaffected")
if (fs.existsSync("/usr/lib/pam.d/polkit-1")) {
  check(m.securityKeyConfiguredFromPamConfig(fs.readFileSync("/usr/lib/pam.d/polkit-1", "utf8")), false, "Arch stock polkit-1")
}

// cue option on the pam_u2f line
check(m.securityKeyCueConfiguredFromPamConfig("auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2"), true, "cue")
check(m.securityKeyCueConfiguredFromPamConfig("auth sufficient pam_u2f.so authfile=/etc/fido2/fido2"), false, "no cue")
check(m.securityKeyCueConfiguredFromPamConfig("auth sufficient pam_u2f.so [cue_prompt=Tap it] authfile=/x"), false, "cue_prompt alone is not cue")
check(m.securityKeyCueConfiguredFromPamConfig("auth sufficient pam_u2f.so cue [cue_prompt=Tap it]"), true, "cue with cue_prompt")
check(m.securityKeyCueConfiguredFromPamConfig("#auth sufficient pam_u2f.so cue"), false, "commented out")
check(m.securityKeyCueConfiguredFromPamConfig("auth sufficient pam_fprintd.so cue"), false, "cue on another module")
if (fs.existsSync("/etc/pam.d/polkit-1")) {
  check(m.securityKeyCueConfiguredFromPamConfig(fs.readFileSync("/etc/pam.d/polkit-1", "utf8")), true, "tower polkit-1 has cue")
}

// Prompts and messages (pam_u2f 1.4.0 strings)
check(m.promptLooksSecurityKeyPin("Please enter the PIN: "), true, "pam_u2f PIN prompt")
check(m.promptLooksSecurityKeyPin("Password: "), false, "password prompt")
check(m.promptLooksSecurityKeyPin(""), false, "empty prompt")
check(m.messageLooksSecurityKey("Please touch the FIDO authenticator."), true, "pam_u2f cue")
check(m.messageLooksSecurityKey("Place your finger on the reader"), false, "fingerprint message")

// security-key-icon
check(m.glyphFromSetting("U+F43D"), String.fromCodePoint(0xF43D), "code point")
check(m.glyphFromSetting("u+f43d", "U+F43D"), String.fromCodePoint(0xF43D), "lowercase u+ is not a code point: fallback")
check(m.glyphFromSetting("", "U+F0306"), String.fromCodePoint(0xF0306), "empty uses fallback")
check(m.glyphFromSetting(undefined, "U+F43D"), String.fromCodePoint(0xF43D), "missing uses fallback")
check(m.glyphFromSetting("\u{F084}", "U+F43D"), "\u{F084}", "pasted glyph")
check(m.glyphFromSetting("U+110000", "U+F43D"), String.fromCodePoint(0xF43D), "out of range: fallback")
check(m.glyphFromSetting("U+ZZZZ", "U+F43D"), String.fromCodePoint(0xF43D), "not hex: fallback (drew text across the card in S4b)")
check(m.glyphFromSetting("key", "U+F43D"), String.fromCodePoint(0xF43D), "a word: fallback")
check(m.glyphFromSetting("U+D800", "U+F43D"), String.fromCodePoint(0xF43D), "surrogate: fallback")
check(m.glyphFromSetting("\u{1F511}", "U+F43D"), "\u{1F511}", "one astral character pasted")
check(m.glyphFromSetting("U+ZZZZ"), "", "no fallback given")

// fido2-token -L parsing
const two = "/dev/hidraw1: vendor=0x1050, product=0x0406 (Yubico YubiKey FIDO+CCID)\n/dev/hidraw6: vendor=0x1050, product=0x0406 (Yubico YubiKey FIDO+CCID)\n"
check(m.fidoDeviceCount(two), 2, "two devices")
check(m.fidoDeviceCount(""), 0, "no output")

// security-key-hint
check(m.securityKeyHint(undefined, 1), "Touch your security key", "default, one device")
check(m.securityKeyHint(undefined, 0), "Touch your security key", "default, count unknown")
check(m.securityKeyHint(undefined, 2), "Touch the blinking key", "default, two devices")
check(m.securityKeyHint("none", 2), "", "off")
check(m.securityKeyHint("None", 1), "", "off, any case")
check(m.securityKeyHint("Tap the YubiKey", 2), "Tap the YubiKey", "custom text wins")
check(m.securityKeyHint(undefined, 1, true), "Scan your finger on the key", "a key with a fingerprint sensor")
check(m.securityKeyHint(undefined, 2, true), "Touch the blinking key", "two keys: no finger hint")
check(m.securityKeyHint(undefined, 1, false), "Touch your security key", "no reading: generic")
check(m.securityKeyHint("Tap the YubiKey", 1, true), "Tap the YubiKey", "custom text still wins")
check(m.securityKeyHint("none", 1, true), "", "off stays off")

// security-key-icon-blink
check(m.securityKeyBlink(undefined, 1), false, "default, one device")
check(m.securityKeyBlink(undefined, 2), true, "default, two devices")
check(m.securityKeyBlink("multiple", 0), false, "multiple, count unknown")
check(m.securityKeyBlink("Always", 1), true, "always, any case")
check(m.securityKeyBlink("never", 3), false, "never")
check(m.securityKeyBlink("none", 3), false, "none")
check(m.securityKeyBlink("bogus", 2), true, "unknown value uses default")

// security-key-status.py
const st = m.securityKeyStatusFromJson('{"holders":[{"pid":1,"comm":"polkit-agent-he","hidraw":"/dev/hidraw1","ageMs":31000}],"waiters":[{"pid":2,"comm":"polkit-agent-he","hidraw":"/dev/hidraw1","ageMs":400}]}')
check(st.holders.length, 1, "holders parsed")
check(st.waiters.length, 1, "waiters parsed")
check(m.securityKeyStatusFromJson("not json").holders.length, 0, "bad JSON")
check(m.securityKeyStatusFromJson('{"error":"x"}').waiters.length, 0, "missing lists")
check(m.securityKeyOrphaned(st, 500, 300), true, "holder 31 s old, request 0.5 s old: orphan")
check(m.securityKeyOrphaned({holders: [{comm: "polkit-agent-he", ageMs: 620}]}, 500, 300), false, "holder about as old as the request: its own helper")
check(m.securityKeyOrphaned({holders: [{comm: "ssh", ageMs: 31000}]}, 500, 300), false, "old holder that is not polkit is not an orphan")
check(m.securityKeyOtherHolder({holders: [{comm: "ssh", ageMs: 5000}]}), "ssh", "other holder named")
check(m.securityKeyOtherHolder(st), "", "polkit holder is not other")
check(m.securityKeyOtherHolder({holders: [{comm: null}]}), "", "unknown process name")
check(m.securityKeyOrphaned({holders: [{comm: "polkit-agent-he", ageMs: null}]}, 500, 300), false, "unknown age")
check(m.securityKeyOrphaned({holders: []}, 500, 300), false, "no holders")
check(m.securityKeyStatusText({keyMode: true, hint: "Touch your security key"}), "Touch your security key", "key mode shows hint")
check(m.securityKeyStatusText({keyMode: true, hint: ""}), "", "key mode, hint off")
check(m.securityKeyStatusText({pending: true, orphaned: true, revealed: false}),
  "Key held by a cancelled request\nTouch to release it (it will not run), or wait ~30 s", "orphan shows at once")
check(m.securityKeyStatusText({pending: true, otherHolder: "ssh", revealed: false}), "Key in use by ssh \u2014 waiting", "other holder shows at once")
check(m.securityKeyStatusText({pending: true, otherHolder: "ssh", orphaned: true}), "Key in use by ssh \u2014 waiting", "never suggest a touch while another program holds the key")
check(m.securityKeyStatusText({pending: true, revealed: false, deviceCount: 1}), "", "pending, not revealed")
check(m.securityKeyStatusText({pending: true, revealed: true, deviceCount: 1}), "Waiting for security key", "revealed with a key")
check(m.securityKeyStatusText({pending: true, revealed: true, deviceCount: 0}), "Waiting for authentication", "revealed without a key")
check(m.securityKeyStatusText({pending: false}), "", "password field")

// Other programs using the key
const brave = m.securityKeyStatusFromJson('{"holders":[],"waiters":[],"openers":[{"pid":54838,"comm":"brave","hidraw":"/dev/hidraw1"}]}')
check(brave.openers.length, 1, "openers parsed")
check(m.securityKeyStatusFromJson('{"holders":[]}').openers.length, 0, "missing openers")
check(m.securityKeyInUseBy(brave), "brave", "opener named")
check(m.securityKeyInUseBy({holders: [{comm: "ssh"}], openers: [{comm: "brave"}]}), "ssh", "lock holder wins over opener")
// Changed 2026-09-20: the dialog no longer runs `fido2-token -L` (it opened the key and wedged
// the applet), so a fido2-token on the device is now a genuine third party and must be named.
check(m.securityKeyInUseBy({openers: [{comm: "fido2-token"}]}), "fido2-token", "a user-run fido2-token is a third party")
check(m.securityKeyInUseBy({holders: [{comm: "polkit-agent-he"}], openers: []}), "", "polkit helper is not another program")
check(m.securityKeyPasswordNote({passwordPrompt: true, cueSeen: false, inUseBy: "brave"}), "Security key in use by brave", "password note")
check(m.securityKeyPasswordNote({passwordPrompt: true, cueSeen: true, inUseBy: "brave"}), "", "key was reached: no note")
check(m.securityKeyPasswordNote({passwordPrompt: false, cueSeen: false, inUseBy: "brave"}), "", "not a password prompt")
check(m.securityKeyPasswordNote({passwordPrompt: true, cueSeen: false, inUseBy: ""}), "", "nobody else")

// Requests while the screen is locked
check(m.sessionLockState(0), "locked", "exit 0 locked")
check(m.sessionLockState(1), "unlocked", "exit 1 unlocked")
check(m.sessionLockState(2), "unknown", "exit 2 unknown")

// approve-pam first in the polkit-1 stack
const APPROVE = "auth [success=done default=ignore] pam_exec.so /usr/local/lib/remote-approval/approve-pam"
const WAS_REFUSED = "auth [success=die default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/remote-approval/approve-pam --was-refused"
const WAITER = "auth [success=1 default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
const U2F = "auth sufficient pam_u2f.so debug cue authfile=/etc/fido2/fido2"
check(m.approvePamFirstFromPamConfig([APPROVE, WAS_REFUSED, WAITER, U2F].join("\n")), true, "main's live line 1 (no quiet) holds")
for (const line of [APPROVE, APPROVE.replace("pam_exec.so", "pam_exec.so quiet"), APPROVE.replace("pam_exec.so", "pam_exec.so quiet_log quiet"),
  APPROVE + "   # remote approval", "# note\n\n  " + APPROVE]) check(m.approvePamFirstFromPamConfig(line + "\n" + U2F), true, "accepted: " + line)
// the near-miss lines of tests/test_pam_edit.py (cards-hide-again 4bb1de8), none of them the strict shape
const NEAR = [
  APPROVE.replace("/usr/local/lib", "/tmp"), APPROVE.replace("approve-pam", "approve-pam2"),
  APPROVE.replace("pam_exec.so", "pam_exec.so stdout"), APPROVE.replace("pam_exec.so", "pam_exec.so expose_authtok"),
  APPROVE.replace("pam_exec.so", "pam_exec.so quiet seteuid"), APPROVE.replace("pam_exec.so", "pam_exec.so log=/tmp/x"),
  APPROVE.replace("pam_exec.so", "pam_exec.so type=auth"),
  APPROVE.replace("success=done", "success=1"), APPROVE.replace("success=done", "success=2"),
  APPROVE.replace("default=ignore", "default=done"), APPROVE.replace("[success=done default=ignore]", "[default=ignore success=done]"),
  APPROVE.replace("[success=done default=ignore]", "sufficient"), APPROVE.replace("[success=done default=ignore]", "required"),
  APPROVE.replace("[success=done default=ignore]", "[success=done]"),
  APPROVE + " --was-refused", APPROVE + " extra", WAS_REFUSED,
  APPROVE.replace("pam_exec.so", "pam_exec.so /bin/true"), APPROVE.replace("pam_exec.so", "pam_exec.so /usr/bin/true approve-pam"),
  APPROVE.replace("pam_exec.so", "pam_u2f.so"), APPROVE.replace("pam_exec.so", "/lib/security/pam_exec.so"),
  APPROVE.replace("auth ", "-auth "), APPROVE.replace("auth ", "account "), APPROVE.replace("auth ", "auth sufficient "),
  "auth substack " + "/usr/local/lib/remote-approval/approve-pam", "auth include remote-approval", "# " + APPROVE, "",
  "auth required pam_unix.so /x/approve-pam"]
for (const line of NEAR) check(m.approvePamFirstFromPamConfig(line + "\n" + U2F), false, "rejected: " + line)
check(m.approvePamFirstFromPamConfig([WAITER, APPROVE, U2F].join("\n")), false, "approve-pam not first")

// lockedAction: every branch
const HOLD = m.lockedHoldMs()
const PROV = m.provisionalHoldMs()
check(HOLD, 30000, "hold is 30 s")
check(PROV, 1000, "provisional hold is 1 s")
check(PROV <= 1500, true, "provisional hold keeps 0.5 s under claim_wait (2 s)")
function act(o) {
  return m.lockedAction(Object.assign({lock: "locked", approvePam: true, cue: true, companion: "waiting", pamSeen: false,
    cardAppeared: false, confirmed: false, requestAgeMs: 100, heldMs: 0, holdMs: HOLD, provisionalMs: PROV}, o))
}
check(act({lock: "unlocked"}), "none", "unlocked: nothing")
check(act({}), "hold", "locked, approve-pam, cue, waiting: hold")
check(act({companion: "", requestAgeMs: PROV - 1}), "hold", "silent companion, early: provisional hold")
check(act({companion: "", requestAgeMs: PROV}), "cancel", "silent companion at the bound: cancel")
check(act({companion: "starting", confirmed: true}), "cancel", "confirmed hold, companion back to starting: cancel at once")
check(act({companion: "", confirmed: true}), "cancel", "confirmed hold, companion silent: cancel at once")
check(act({cue: false}), "cancel", "no cue on pam_u2f: nothing would stop the key, cancel")
check(act({heldMs: HOLD}), "cancel", "expiry: cancel")
check(act({approvePam: false}), "cancel", "no approve-pam: cancel as today")
check(act({companion: "turn"}), "cancel", "companion said turn: cancel")
check(act({pamSeen: true}), "cancel", "PAM conversation event: cancel")
check(act({cardAppeared: true}), "cancel", "a card that is already up: cancel as today")

// lockTransition: the card's hold across polls
{
const NO = m.noLockHold()
function step(prev, o) {
  return m.lockTransition(prev, Object.assign({lock: "locked", approvePam: true, cue: true, companion: "waiting",
    pamSeen: false, cardAppeared: false, nowMs: 10000, requestAgeMs: 200, holdMs: HOLD, provisionalMs: PROV,
    flowCompleted: false}, o))
}
function show(r) { return JSON.stringify([r.hold.held, r.hold.startMs, r.hold.confirmed, r.words, r.cancel]) }
const first = step(NO, {companion: "starting"})
check(show(first), JSON.stringify([true, 10000, false, ["locked"], false]), "first locked poll: provisional hold, `locked` once")
const again = step(first.hold, {companion: "starting", nowMs: 10500, requestAgeMs: 700})
check(show(again), JSON.stringify([true, 10000, false, [], false]), "repeated locked poll: no second word, clock kept")
const waiting = step(again.hold, {companion: "waiting", nowMs: 11000, requestAgeMs: 1200})
check(show(waiting), JSON.stringify([true, 10000, true, [], false]), "`waiting` confirms the hold")
check(step(waiting.hold, {lock: "unknown", nowMs: 11500}).hold.held, true, "unknown during a hold: still held")
check(step(waiting.hold, {lock: "unknown", nowMs: 11500, companion: "turn"}).cancel, true, "unknown is locked: turn still cancels")
const unlocked = step(waiting.hold, {lock: "unlocked", nowMs: 12000})
check(show(unlocked), JSON.stringify([false, 0, false, ["unlocked"], false]), "unlocked ends the hold with one word")
const relock = step(unlocked.hold, {nowMs: 20000, requestAgeMs: 9000, companion: "waiting"})
check(show(relock), JSON.stringify([true, 20000, true, ["locked"], false]), "a relock starts a new hold with a new clock")
check(step(first.hold, {companion: "starting", nowMs: 11500, requestAgeMs: PROV}).cancel, true, "provisional hold that never reached waiting: cancel")
check(step(waiting.hold, {companion: "none", nowMs: 11500}).cancel, true, "companion death during a confirmed hold: cancel")
check(step(first.hold, {companion: "none", nowMs: 10100, requestAgeMs: 300}).cancel, true, "companion death during a provisional hold: cancel")
check(step(waiting.hold, {nowMs: 10000 + HOLD}).cancel, true, "expiry: cancel")
check(show(step(waiting.hold, {nowMs: 10000 + HOLD})), JSON.stringify([true, 10000, true, [], true]), "a cancel leaves the hold state for the teardown to reset")
check(show(step(waiting.hold, {nowMs: 10000 + HOLD, flowCompleted: true})), JSON.stringify([true, 10000, true, [], false]), "expiry on a completed flow: no cancel, no label")
check(show(step(NO, {flowCompleted: true, approvePam: false})), JSON.stringify([false, 0, false, [], false]), "completed flow, no hold: left alone")
// assumed hold: the first reading timed out and the companion was started held
const assumed = m.assumedLockHold(5000)
check(show(step(assumed, {lock: "", nowMs: 99999, requestAgeMs: 99999, companion: "starting"})), JSON.stringify([true, 5000, false, [], false]), "assumed hold, timer before any reading: kept, no word, no cancel")
check(show(step(assumed, {lock: "unknown", nowMs: 5500, companion: "starting"})), JSON.stringify([false, 0, false, ["unlocked"], false]), "assumed hold: unknown reading releases it")
check(show(step(assumed, {lock: "unlocked", nowMs: 5500, companion: "starting"})), JSON.stringify([false, 0, false, ["unlocked"], false]), "assumed hold: unlocked reading releases it")
check(show(step(assumed, {lock: "locked", nowMs: 5500, companion: "waiting"})), JSON.stringify([true, 5000, true, [], false]), "assumed hold: locked reading makes it real, no second word")
check(step(assumed, {lock: "locked", approvePam: false, companion: "starting"}).cancel, true, "assumed hold on a stack without approve-pam: cancel")

}

// cardVisible: a held request stays hidden, even when PAM spoke or the hold-back ended
const SHOWN = {active: true, pamSeen: false, companion: "starting", holding: false}
check(m.cardVisible(SHOWN), true, "starting after the hold-back shows")
check(m.cardVisible(Object.assign({lockHeld: true}, SHOWN)), false, "held: hidden")
check(m.cardVisible(Object.assign({lockHeld: true}, SHOWN, {pamSeen: true})), false, "held: hidden until the cancel lands")
check(m.sessionLockState(undefined), "unknown", "no exit code")
check(m.blockedWhileLockedText([]), "", "nothing blocked")
check(m.blockedWhileLockedText(["Authorize running '/usr/bin/true T8c'"]), "Run it again if it was yours.\nAuthorize running '/usr/bin/true T8c'", "one blocked")
check(m.blockedWhileLockedText(["a", "b", "c"]), "Run it again if it was yours.\nc (and 2 more)", "several blocked")
check(m.blockedWhileLockedText(["Authentication is required to restart 'systemd-timesyncd.service'."]), "Run it again if it was yours.\nAuthentication is required to restart 'systemd-timesyncd.service'", "one trailing period dropped")
check(m.blockedWhileLockedText(["x.."]), "Run it again if it was yours.\nx.", "only one period dropped")
check(m.blockedWhileLockedText(["a", "b."]), "Run it again if it was yours.\nb (and 1 more)", "period dropped before the count")
check(m.blockedWhileLockedText(["a\nb\rc\u2028d\te  f<b>&"]), "Run it again if it was yours.\na b c d e f<b>&", "separators flattened")
{
  const cmd = m.notifyCommand("normal", "Privileged request blocked", m.blockedWhileLockedText(["x", "p\nq\rr\u2028s <b>&\"'.\n"]))
  const body = cmd[cmd.length - 1]
  check(body.split("\n").length, 2, "exactly two body lines")
  check(body, "Run it again if it was yours.\np q r s &lt;b&gt;&amp;&quot;&#39; (and 1 more)", "label escaped after flattening")
}
{
  const cmd = m.notifyCommand("low", "S\nT <b>", "a & <b> \"q\" 'r'\nz")
  check(cmd[cmd.length - 2], "S T <b>", "summary flattened, not escaped")
  check(cmd[cmd.length - 1], "a &amp; &lt;b&gt; &quot;q&quot; &#39;r&#39;\nz", "body escaped, our newline kept")
}

// security-key-orphan-notify
check(m.securityKeyOrphanNotify(undefined), false, "default off")
check(m.securityKeyOrphanNotify("on"), true, "on")
check(m.securityKeyOrphanNotify("True"), true, "true, any case")
check(m.securityKeyOrphanNotify("off"), false, "off")
check(m.securityKeyOrphanNotify("bogus"), false, "unknown value is off")
check(m.securityKeyOrphanAfterCancel({holders: [{comm: "polkit-agent-he"}]}), true, "polkit holder after cancel")
check(m.securityKeyOrphanAfterCancel({holders: [{comm: "ssh"}]}), false, "other holder is not ours")
check(m.securityKeyOrphanAfterCancel({holders: []}), false, "nothing held")


// --- 2026-09-20: lockless-opener classification -------------------------------------------------
// The library is not the discriminator; the flock is. A missing `locked` must NOT read as lockless,
// or pairing this file with an older security-key-status.py brands every safe holder as dangerous.
const RISKY = "brave is using your key \u2014 this can leave it unresponsive for about 30 s"
check(m.securityKeyRiskyOpener({openers: [{comm: "brave", locked: false}]}), "brave", "lockless opener picked")
check(m.securityKeyRiskyOpener({openers: [{comm: "ssh", locked: true}]}), "", "lock holder is not risky")
check(m.securityKeyRiskyOpener({openers: [{comm: "ssh"}]}), "", "missing locked field is not risky")
check(m.securityKeyRiskyOpener({openers: [{comm: "polkit-agent-he", locked: false}]}), "", "polkit helper excluded")
check(m.securityKeyRiskyOpener({}), "", "no openers key")
check(m.securityKeyRiskyOpener(undefined), "", "undefined status")
check(m.securityKeyRiskyOpener({openers: [{comm: "ssh", locked: true}, {comm: "ykman", locked: false}]}), "ykman", "first lockless one wins")

check(m.securityKeyRiskyText("brave"), RISKY, "risky text names the consequence")
check(m.securityKeyRiskyText(""), "", "no opener, no text")

check(m.securityKeyStatusText({pending: true, revealed: true, deviceCount: 1, otherHolder: "ssh", riskyOpener: "brave"}),
  RISKY, "risky opener outranks a lock holder")
check(m.securityKeyStatusText({pending: true, revealed: true, deviceCount: 1, orphaned: true, riskyOpener: "brave"}),
  RISKY + " \u2014 touch it to clear", "orphan instruction survives alongside the risky text")
check(m.securityKeyPasswordNote({passwordPrompt: true, cueSeen: false, riskyOpener: "brave"}),
  RISKY, "password note speaks for a risky opener with no inUseBy")
check(m.securityKeyPasswordNote({passwordPrompt: true, cueSeen: true, riskyOpener: "brave"}),
  "", "still silent once the key was reached")

// --- 2026-09-20: the device count comes from a sysfs scan, not fido2-token -L -------------------
check(m.fidoDeviceCount("2\n"), 2, "bare integer")
check(m.fidoDeviceCount(" 3 "), 3, "padded integer")
check(m.fidoDeviceCount("0"), 0, "zero")
check(m.fidoDeviceCount("/dev/hidraw0: vendor=0x1050, product=0x0406\n"), 1, "old fido2-token format still parses")
check(m.fidoDeviceCount("Traceback (most recent call last):"), 0, "a traceback counts as zero, not NaN")
check(m.fidoDeviceCount(""), 0, "empty counts as zero")

// --- 2026-10-05: the orphan card says what the notification said, and which request -------------
const RELEASE = "\nTouch to release it (it will not run), or wait ~30 s"
check(m.securityKeyOrphanText("Authorize running '/usr/bin/true demo-A'"),
  "Key held by the cancelled request '/usr/bin/true demo-A'" + RELEASE, "names the cancelled command")
check(m.securityKeyOrphanText(""), "Key held by a cancelled request" + RELEASE, "unknown label")
check(m.securityKeyOrphanText("Mount a filesystem"),
  "Key held by the cancelled request 'Mount a filesystem'" + RELEASE, "non-pkexec action text is used as is")
const longCmd = "Authorize running '/usr/bin/bash /tmp/claude-1000/-home-ntw-machine-configuration-omarchy-main/09a85a46/scratchpad/root-docker.sh'"
const longLine = m.securityKeyOrphanText(longCmd).split("\n")[0]
check(longLine.length <= 90, true, "long command is shortened")
check(longLine.indexOf("\u2026") > 0 && longLine.endsWith("root-docker.sh'"), true, "shortened in the middle, keeps the end")
check(m.securityKeyStatusText({pending: true, orphaned: true, cancelledLabel: "Authorize running '/usr/bin/true x'"}),
  "Key held by the cancelled request '/usr/bin/true x'" + RELEASE, "status text carries the cancelled label")
check(m.securityKeyStatusText({pending: true, revealed: true, deviceCount: 1, orphaned: true, riskyOpener: "brave"}).indexOf("\n"), -1,
  "risky-opener text stays one line")
check(m.longestLine("ab\nabcd\nc"), "abcd", "longest line")
check(m.lineCount("a\nb"), 2, "two lines")
check(m.lineCount(""), 1, "empty is one line")

// Preview: a card drawn from a described state, never a real request
function checkDeep(actual, expected, name) { assert.deepStrictEqual(actual, expected, name); passed++ }
checkDeep(m.previewOptions({}), {tag: true, backdrop: false, border: "", borderWidth: 2, labelStyle: ""}, "preview defaults")
checkDeep(m.previewOptions({tag: false}), {tag: true, backdrop: false, border: "", borderWidth: 2, labelStyle: ""}, "the tag stays without the backdrop")
checkDeep(m.previewOptions({backdrop: true, tag: false, border: "#e68e0d", borderWidth: 3, labelStyle: "plain"}),
          {tag: false, backdrop: true, border: "#e68e0d", borderWidth: 3, labelStyle: "plain"}, "screenshot options")
checkDeep(m.previewOptions({backdrop: true, border: "red; x", borderWidth: 99, labelStyle: "loud"}),
          {tag: true, backdrop: true, border: "", borderWidth: 2, labelStyle: ""}, "bad values fall back")
const pw = m.previewState({mode: "password", inUseBy: "brave", failed: true})
check(pw.responseRequired, true, "password asks for input")
check(pw.prompt, "Password: ", "password prompt")
check(pw.failed, true, "a failed try")
check(pw.inUseBy, "brave", "password note names the program")
check(m.previewState({mode: "pin"}).prompt.indexOf("PIN") !== -1, true, "pin prompt looks like a PIN")
check(m.previewState({mode: "key", deviceCount: 2}).deviceCount, 2, "two keys")
check(m.previewState({mode: "key"}).cueSeen, true, "key mode has key evidence")
const w = m.previewState({mode: "waiting", orphanLabel: "Authorize running '/usr/bin/true'", otherHolder: "ssh"})
check(w.cueSeen, false, "waiting has no evidence yet")
check(w.orphanLabel, "Authorize running '/usr/bin/true'", "orphan label")
check(w.otherHolder, "ssh", "other holder")
check(m.previewState({mode: "fingerprint"}).fingerprint, true, "fingerprint")
check(m.previewState({mode: "fingerprint"}).securityKey, false, "fingerprint alone")
check(m.previewState({mode: "bogus"}).prompt, "Password: ", "unknown mode: password")
check(m.previewState({mode: "key", inUseBy: "x", otherHolder: "y"}).inUseBy + m.previewState({mode: "key", otherHolder: "y"}).otherHolder, "", "notes only where they belong")
check(m.previewState({message: "a\nb"}).message, "a b", "message one line")

// Messages: everything said besides the field or icon, in one box under the card
checkDeep(m.cardMessages({status: "Touch your security key", showStatus: true, note: "", showNote: false}),
          [{text: "Touch your security key", level: "muted"}], "status under the icon card")
checkDeep(m.cardMessages({status: "x", showStatus: false, note: "Security key in use by brave", showNote: true}),
          [{text: "Security key in use by brave", level: "muted"}], "note under the input card")
checkDeep(m.cardMessages({status: "", showStatus: true, note: "", showNote: true}), [], "nothing to say")
checkDeep(m.cardMessages({}), [], "no input")

// Begin a request once per flow object, whichever of flowChanged and authenticationRequestStarted
// comes first (a queued request's start can arrive while flow still names the previous one)
const first = {cookie: "1"}, second = {cookie: "2"}
check(m.shouldBegin(null, first), true, "a new flow begins")
check(m.shouldBegin(first, first), false, "the same flow does not begin twice")
check(m.shouldBegin(first, second), true, "the next flow begins")
check(m.shouldBegin(first, null), false, "no flow: nothing to begin")
check(m.shouldBegin(null, undefined), false, "undefined flow: nothing to begin")

const start = JSON.parse(m.companionStartLine("c0ok1e", "Authentication is needed to run `/usr/bin/true' as the super user", "org.freedesktop.policykit.exec"))
check(start.cookie, "c0ok1e", "start line carries the cookie")
check(start.label, "Authorize running '/usr/bin/true'", "start line carries the label")
check(m.companionStartLine("c", "x", "a").slice(-1), "\n", "one line")
check(JSON.parse(m.companionStartLine("c", "x", "a")).locked, false, "no lock reading counts as unlocked")
check(JSON.parse(m.companionStartLine("c", "x", "a", true)).locked, true, "locked reading")
check(m.companionMessage('{"state":"waiting","place":2,"blockedBy":"Brave (brave, pid 4120)","waitedMs":1800}').place, 2, "waiting parsed")
check(m.companionMessage('{"state":"bogus"}'), null, "unknown state ignored")
check(m.companionMessage('{"state":"turn","bio":true}').bio, true, "bio parsed")
check(m.companionMessage('{"state":"turn","bio":"yes"}').bio, false, "bio only when true")
check(m.companionMessage('{"state":"turn"}').bio, false, "no bio: false")
check(m.previewState({mode: "key", deviceCount: 1, bio: true}).bio, true, "preview of a fingerprint key")
check(m.previewState({mode: "password", bio: true}).bio, false, "bio only on the key view")
check(m.companionMessage("not json"), null, "garbage ignored")
const vis = (o) => m.cardVisible(Object.assign({previewing: false, closing: false, shownBeforeClose: false,
  active: true, pamSeen: false, companion: ""}, o))
check(vis({}), true, "nothing said yet, after the hold-back: shown")
check(vis({holding: true}), false, "spec v2.3: nothing said yet within the hold-back: held back")
check(vis({holding: true, companion: "starting"}), false, "not confirmed within the hold-back: held back")
check(vis({holding: false, companion: "starting"}), true, "no confirmation within the hold-back: shown")
check(vis({holding: true, companion: "waiting"}), false, "confirmed waiting: never shown")
check(vis({holding: false, companion: "waiting"}), false, "confirmed waiting stays hidden past the hold-back")
check(vis({holding: true, pamSeen: true}), true, "a PAM event first: shown at once")
check(vis({holding: true, companion: "starting", pamSeen: true}), true, "a PAM event beats the hold-back")
check(vis({holding: true, companion: "turn"}), true, "turn: shown at once")
check(vis({holding: true, companion: "none"}), true, "no companion: shown at once")
check(vis({holding: true, companion: "cancelled"}), false, "cancelled within the hold-back: never flashes")
check(m.holdBackMs(), 1000, "the hold-back is 1 s")
// The hold-back outlasts beginFlow's guard: the show at its end re-arms the guard
// (onDialogVisibleChanged, pinned in test_polkit_card_wiring.py), so a short guard is enough.
check(m.inputGuardMs() <= 500, true, "the input guard stays short: a card never ignores keys for long")
check(m.companionMessage('{"state":"starting","reason":"x"}').state, "starting", "starting parsed")
check(vis({companion: "waiting"}), false, "waiting: no window")
check(vis({companion: "waiting", pamSeen: true}), true, "a PAM message while waiting shows the card")
check(vis({companion: "turn"}), true, "turn: shown")
check(vis({companion: "none"}), true, "no companion: today's behaviour")
check(vis({companion: "cancelled"}), false, "cancelled while hidden: never flashes")
check(vis({active: false}), false, "no request")
check(vis({closing: true, shownBeforeClose: false}), false, "closing a hidden request: no flash")
check(vis({closing: true, shownBeforeClose: true, active: false}), true, "closing a shown card: fades as today")
check(vis({previewing: true, active: false}), true, "preview")
check(vis({companion: "waiting"}), false, "never appeared and waiting: hidden")
// Final review 2 M-1: isActiveChanged may come before flowChanged (beginFlow). The state a request's
// end leaves (holding, appeared cleared, companion reset) keeps the next request's window down then.
check(vis({holding: true, companion: ""}), false, "a new request before beginFlow, after a request ended: held back")
check(vis({holding: false, appeared: false, companion: ""}), true, "why the end resets them: a lapsed hold-back would show it")
check(m.pamSpoke(null), false, "no flow")
check(m.pamSpoke({isResponseRequired: false, inputPrompt: "", supplementaryMessage: "", failed: false}), false, "silent flow")
check(m.pamSpoke({isResponseRequired: true}), true, "a prompt")
check(m.pamSpoke({inputPrompt: "Password: "}), true, "a prompt text")
check(m.pamSpoke({supplementaryMessage: "Please touch the FIDO authenticator."}), true, "the cue")
check(m.pamSpoke({failed: true}), true, "a failure")
check(m.inputGuardMs(), 400, "every appearance of a request's card is guarded")
const queue = '{"entries":[{"seq":1,"kind":"polkit","state":"turn","label":"a","requester":"r"},{"seq":2,"kind":"ssh","state":"waiting","label":"root@h","requester":"claude (pid 1)"},{"seq":3,"kind":"pkexec","state":"waiting","label":"pkexec x","requester":""}]}'
check(m.nextLine(m.queueEntries(queue)), "Next: root@h (claude (pid 1)) · +1 more", "queue line")
check(m.nextLine(m.queueEntries("garbage")), "", "no queue line")
check(m.previewState({mode: "password", queue: [{state: "waiting", label: "root@h", requester: "x"}]}).queue, "Next: root@h (x)", "preview queue line")
checkDeep(m.cardMessages({queue: "Next: root@h (x)"}), [{text: "Next: root@h (x)", level: "muted"}], "queue line under the card")

// spec v2.4/v2.6: [polkit] auth-order
check(m.authOrderSetting(" Key-First "), "key-first", "setting, trimmed, any case")
check(m.authOrderSetting("finger-first"), "finger-first", "finger first")
check(m.authOrderSetting("fingerprint-first"), "", "anything else: leave the file alone")
check(m.authOrderSetting(undefined), "", "unset")
const pr = (t) => { const p = m.authProbe(t); return p.order + "/" + p.orderReady }
check(pr('{"order": "key-first", "orderReady": true}'), "key-first/true", "probe")
check(pr('{"order": null, "orderReady": false}'), "/false", "no pair")
check(pr("Traceback"), "/false", "a failure: nothing to do")
const ready = m.authProbe('{"order": "finger-first", "orderReady": true}')
const step = (o) => m.nextAuthStep(Object.assign({settings: {order: "key-first"}, probe: ready, active: false, attempted: {}}, o))
check(step({}).kind, "run", "a mismatch the helper would apply: run it")
check(JSON.stringify(step({}).command), JSON.stringify(["/usr/bin/pkexec", "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply", "--order", "key-first"]), "absolute paths, one word")
check(step({}).key + "=" + step({}).value, "order=key-first", "the attempt it records")
check(step({probe: m.authProbe('{"order": "key-first", "orderReady": true}')}).kind, "", "already in that order")
check(step({probe: m.authProbe('{"order": "finger-first", "orderReady": false}')}).kind, "", "the helper would refuse, or no action: never pkexec")
check(step({settings: {order: ""}}).kind, "", "unset: nothing")
check(step({active: true}).kind, "", "never while a polkit request is active")
check(step({attempted: {order: "key-first"}}).kind, "", "once per value: no retry loop")
check(step({attempted: {order: "finger-first"}}).kind, "run", "a changed setting is tried again")
check(JSON.stringify(step({settings: {order: "rm -rf"}})), JSON.stringify({kind: ""}), "never anything but the two words")
const run = step({})
check(m.authStepNotice(run, 0).summary, "Security key first for polkit", "success")
check(m.authStepNotice(run, 0).urgency, "normal", "success is normal")
check(m.authStepNotice(run, 126).urgency, "critical", "a failure is critical")
check(m.authStepNotice(run, 126).body.indexOf("/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --order key-first exited 126") === 0, true, "a failure names the real command")
check(m.authStepNotice(run, -1).body.indexOf("could not be started") !== -1, true, "a failed start")
// spec v2.5/v2.6: the polkit PIN
const askpass = require("../ssh-askpass/plugin/AskpassModel.js")
for (const n of [-1, 0, 1, 2, 3, 4, 8, 99]) for (const k of [0, 1, 2])
  check(JSON.stringify(m.pinTriesNote(n, k)), JSON.stringify(askpass.pinNote(n, k)), "the SSH card's wording: " + n + "/" + k)
check(m.pinTriesNote(3, 1).level, "warn", "warn at 3")
check(m.pinTriesNote(1, 1).level, "critical", "critical at 1")
check(m.companionMessage('{"state":"turn","pinRetries":3}').pinRetries, 3, "tries parsed")
check(m.companionMessage('{"state":"turn","pinRetries":"3"}').pinRetries, -1, "only a number")
check(m.companionMessage('{"state":"turn"}').pinRetries, -1, "none: unknown")
check(JSON.stringify(m.cardMessages({pin: {text: "Only 3 PIN tries left", level: "warn"}, queue: "Next: x"})),
      JSON.stringify([{text: "Only 3 PIN tries left", level: "warn"}, {text: "Next: x", level: "muted"}]), "tries, then the queue")
check(m.cardMessages({pin: {text: "Last PIN attempt — another mistake blocks the key", level: "critical"}})[0].level, "error", "last try is an error")
check(m.cardMessages({pin: {text: "", level: "none"}}).length, 0, "no tries: no line")
check(m.pinAnswerFailed({pinSubmitted: true, responseRequired: true, prompt: "Password: "}), true, "PIN, then the password prompt")
check(m.pinAnswerFailed({pinSubmitted: true, failed: true}), true, "PIN, then a failure")
check(m.pinAnswerFailed({pinSubmitted: true, message: "Place your finger on the fingerprint reader"}), true, "review m5: key first, then the reader")
check(m.pinAnswerFailed({pinSubmitted: true, message: "Please touch the FIDO authenticator."}), false, "the touch after a right PIN")
check(m.pinAnswerFailed({pinSubmitted: true, responseRequired: true, prompt: "Please enter the PIN: "}), false, "another PIN prompt")
check(m.pinAnswerFailed({pinSubmitted: false, failed: true}), false, "no PIN answer")
check(m.pinSetting(" Required "), "required", "pin setting")
check(m.pinSetting("on"), "", "anything else: leave the file alone")
const probe = (o) => m.authProbe(JSON.stringify(Object.assign({order: null, orderReady: false, pin: "off", pinOnReady: true,
  pinOffReady: true, keyPin: "set", keyPlug: "boot:3:7"}, o)))
check(JSON.stringify(m.authProbe("Traceback")), JSON.stringify({order: "", orderReady: false, pin: "", pinOnReady: false,
  pinOffReady: false, keyPin: "unknown", keyPlug: ""}), "a failed probe: nothing to do")
const pin = (o) => m.nextAuthStep(Object.assign({settings: {pin: "required"}, probe: probe({}), active: false, attempted: {}, applied: {}}, o))
check(pin({}).kind + " " + pin({}).command.join(" "), "run /usr/bin/pkexec /usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --pin required",
      "review ruling 3: a FIDO2-only file (no order): the PIN applies on its own")
check(pin({probe: probe({keyPin: "unknown"})}).kind, "run", "no reading of the key: apply (PAM still falls back to the password)")
check(pin({probe: probe({pinOnReady: false})}).kind, "", "the helper would refuse, or no action: never pkexec")
check(pin({active: true}).kind, "", "never while a polkit request is active")
check(pin({attempted: {pin: "required"}}).kind, "", "once per value: no retry loop")
check(pin({probe: probe({pin: "required"})}).kind, "", "already so")
check(pin({probe: probe({pin: ""})}).kind, "", "no pam_u2f line")
const refused = pin({probe: probe({keyPin: "unset"})})
check(refused.kind + " " + refused.key + " " + refused.value, "notify pinRefused boot:3:7|unset", "the key has no PIN: refuse, say why")
check(refused.notice.summary, "Polkit PIN not turned on: your security key has no PIN", "the refusal")
check(pin({probe: probe({keyPin: "unset"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "", "said once per plug and reading")
check(pin({probe: probe({keyPin: "unset", keyPlug: "boot:3:8"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "notify", "review m4: another plug: said again")
check(pin({probe: probe({keyPin: "set"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "run", "review m4: a PIN set since: applied")
check(m.pinRefusalPending({settings: {pin: "required"}, probe: probe({keyPin: "unset"})}), true, "a refusal keeps the plugin checking")
check(m.pinRefusalPending({settings: {pin: "required"}, probe: probe({})}), false, "nothing pending")
const drift = pin({applied: {pin: "required"}})
check(drift.kind + " " + drift.notice.urgency, "notify critical", "review B1: turned off since this shell turned it on: a critical notice")
check(drift.notice.summary, "The polkit PIN was turned off outside your settings", "the drift notice")
check(pin({applied: {pin: "required"}, attempted: {pinDrift: "notified"}}).kind, "", "said once, never re-applied silently")
const off = pin({settings: {pin: "off"}, probe: probe({pin: "required"})})
check(off.kind, "notify", "ruling 1: off weakens: the plugin never runs it")
check(off.notice.body.indexOf("pkexec-queued /usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off") !== -1, true, "it says how an administrator does (the user's pkexec-queued rule)")
check(JSON.stringify(off).indexOf("--pin") === -1 && JSON.stringify(off).indexOf("command") === -1, true, "no command at all")
check(pin({settings: {pin: "off"}, probe: probe({pin: "required"}), attempted: {pinOff: "notified"}}).kind, "", "said once")
check(pin({settings: {pin: "off"}, probe: probe({pin: "required", pinOffReady: false})}).notice.body.indexOf("install.py install --system") !== -1, true, "no helper: say so")
// ruling 3: each setting on its own
const both = {settings: {order: "key-first", pin: "required"}, probe: probe({order: "finger-first", orderReady: true}), active: false, applied: {}}
check(m.nextAuthStep(Object.assign({attempted: {}}, both)).key, "order", "the order first")
check(m.nextAuthStep(Object.assign({attempted: {order: "key-first"}}, both)).key, "pin", "then the PIN, without waiting for anything")
check(m.nextAuthStep(Object.assign({attempted: {}}, both, {probe: probe({order: "key-first", orderReady: true})})).key, "pin", "an order already right never blocks the PIN (review M2)")
check(m.nextAuthStep(Object.assign({attempted: {}}, both, {probe: probe({order: "finger-first", orderReady: false})})).key, "pin", "an order the helper would refuse never blocks the PIN")
check(m.nextAuthStep(Object.assign({attempted: {}}, both, {settings: {order: "key-first", pin: "off"}, probe: probe({order: "finger-first", orderReady: true, pin: "required"})})).key, "order", "the PIN never blocks the order")
check(m.authStepNotice(pin({}), 0).summary, "Security key PIN on for polkit", "success")
// the PIN setting changed: no false drift alarm after off -> required
check(JSON.stringify(m.forgetPin({pin: "required", pinDrift: "notified", order: "key-first", pinRefused: "x"})),
      JSON.stringify({order: "key-first", pinRefused: "x"}), "forgetPin drops only pin and pinDrift")
check(m.forgetPin(null) !== null, true, "forgetPin of nothing")
check(pin({applied: m.forgetPin({pin: "required"})}).kind, "run", "after off -> required: applied again, no drift")
check(pin({applied: m.forgetPin({pin: "required"}), attempted: m.forgetPin({pin: "required", pinDrift: "notified"})}).kind, "run", "attempts forgotten too")
// Final review 2 M-6: every plugin notice is an omarchy-action (shown in Do Not Disturb), from one path.
checkDeep(m.notifyCommand("critical", "S", "B"),
  ["/usr/share/omarchy/bin/omarchy-notification-send", "--app-name", "omarchy-action", "-u", "critical", "S", "B"],
  "a notice: the notifier by absolute path, as omarchy-action, urgency, summary, body")
checkDeep(m.notifyCommand("low", "S", "B", ["-t", "30000"]),
  ["/usr/share/omarchy/bin/omarchy-notification-send", "--app-name", "omarchy-action", "-u", "low", "-t", "30000", "S", "B"],
  "extra options go before the text")
check(m.NOTIFY, "/usr/share/omarchy/bin/omarchy-notification-send", "the Python side's notifier (settings.TOOLS)")

// Live fix 1: the card takes down its request's waiting notice when it appears.
check(m.companionMessage('{"state":"waiting","token":"auth-0b1c"}').token, "auth-0b1c", "token parsed")
check(m.companionMessage('{"state":"waiting"}').token, "", "no token: empty")
for (const bad of ["auth-0B1C", "auth-0b1", "auth-0b1c5", "auth-0b1;", "xauth-0b1c", "auth-0b1c\n", "-auth-0b1c", "auth-", 7, null, ["auth-0b1c"]])
  check(m.companionMessage(JSON.stringify({state: "turn", token: bad})).token, "", "bad token ignored: " + JSON.stringify(bad))
check(m.validNoticeToken("auth-09af"), true, "valid token")
check(m.validNoticeToken("auth-09ag"), false, "alphabet is hex")
const dis = (o) => m.dismissNoticeOnShow(Object.assign({token: "auth-0b1c", active: true, previewing: false, closing: false,
  dismissed: ""}, o))
check(dis({}), true, "token + active + not previewing: dismiss")
check(dis({token: ""}), false, "empty token: no")
check(dis({token: "auth-zzzz"}), false, "invalid token: no")
check(dis({previewing: true}), false, "preview: no")
check(dis({active: false}), false, "no active request: no")
check(dis({closing: true}), false, "closing: no")
check(dis({dismissed: "auth-0b1c"}), false, "already dismissed for this token: no")
// The binding loop: a card that has appeared ignores a later "waiting" instead of reading a latch
// inside dialogVisible.
check(m.companionStateAfter("turn", "waiting", true), "turn", "appeared: waiting ignored")
check(m.companionStateAfter("starting", "waiting", true), "starting", "appeared via hold-back: stays shown (starting, not holding)")
check(m.companionStateAfter("starting", "waiting", false), "waiting", "not appeared: waiting hides")
check(m.companionStateAfter("waiting", "waiting", true), "turn", "appeared while waiting: no longer waiting")
check(m.companionStateAfter("waiting", "turn", true), "turn", "appeared: turn accepted")
check(vis({holding: false, companion: m.companionStateAfter("starting", "waiting", true)}), true, "never vanishes once appeared")

// A prompt with no requesting process titles the operation, not the word pkexec.
check(m.displayTitle("Authentication is required to manage system service or unit files."),
  "Manage system service or unit files", "systemd unit files")
check(m.displayTitle("Authentication is needed to run `/usr/bin/true' as the super user"),
  "Authorize running '/usr/bin/true'", "pkexec run form")
check(m.displayTitle("Authentication is required to run '/bin/true' as user ntw"),
  "Authorize running '/bin/true'", "pkexec run form, required")
check(m.displayTitle("Privileges are required to switch power profiles."),
  "Switch power profiles", "privileges prefix")
check(m.displayTitle("System policy prevents reloading NetworkManager"),
  "Reloading NetworkManager", "system policy prefix")
check(m.displayTitle("To modify an AppArmor security profile, you need to authenticate."),
  "Modify an AppArmor security profile", "authenticate suffix")
check(m.displayTitle("Install software"), "Install software", "already an operation")
check(m.displayTitle("Authentication is required to install software. <b>literal action</b>"),
  "Install software. <b>literal action</b>", "markup stays literal")
check(m.displayTitle("Authentication is required to\nmanage files."), "Manage files", "newlines collapse")
check(m.displayTitle("Authentication is required to manage\u2028system\u2029files\u0085now."),
  "Manage system files now", "Unicode line separators collapse")
check(m.displayTitle(""), "Authorize", "empty action")
check(m.displayTitle("   "), "Authorize", "blank action")
check(m.displayTitle("Authorize local action"), "Authorize", "placeholder action")
check(m.displayTitle("Authentication is required to."), "Authorize", "prefix with no operation")
const longOperation = "Authentication is required to " + "word ".repeat(40)
const shortened = m.displayTitle(longOperation)
check(shortened.length <= 121, true, "long operation stays one heading")
check(shortened.endsWith("…"), true, "long operation marks the cut")
check(shortened.includes(" word"), true, "long operation keeps a whole word")
check(m.presentation({context: {action: "Authentication is required to manage system service or unit files."}, mode: "key", messages: []}).title,
  "Manage system service or unit files", "presentation title is the operation")
check(m.presentation({context: {action: "Authorize a command"}, mode: "pin", messages: []}).promptLabel,
  "Local authorization security-key PIN", "PIN prompt names local authorization")
// The standard card shows what the remote card shows: who, where, the command and the time left.
{
  const action = "Authentication is needed to run `/usr/bin/true APPROVE-1' as the super user"
  const shown = m.presentation({context: {action}, mode: "key", messages: [], host: "omarchy-main", secondsLeft: 25})
  check(shown.status, "Touch your security key · 25 s", "touch prompt counts down")
  check(shown.subtitle, "as root on omarchy-main", "subtitle names the user and the host")
  check(shown.command, "/usr/bin/true APPROVE-1", "command on the face, from polkit's message")
  const rows = shown.details.map(d => d.text)
  for (const row of ["Host: omarchy-main", "User: root", "Command: /usr/bin/true APPROVE-1"])
    check(rows.includes(row), true, "details row " + row)
  // A requester's own label never reaches the face: only polkit's message does.
  const linked = m.presentation({context: {action}, mode: "key", messages: [], host: "h",
                                 process: {command: "/usr/bin/apt update", runAs: "root"}})
  check(linked.command, "/usr/bin/true APPROVE-1", "a linked pkexec label cannot change the command")
  check(m.runCommand("Authentication is needed to run `/usr/bin/id' as user Alice (alice)").runAs, "Alice (alice)", "another user")
  check(m.runCommand("Authentication is required to mount the disk").command, "", "not a pkexec message")
  for (const mode of ["password", "waiting", "fingerprint", "pin"])
    check(m.presentation({context: {action}, mode, messages: [], secondsLeft: 25}).status.includes(" s"), false,
          "no countdown in " + mode + ": only a touch prompt expires")
  check(m.presentation({context: {action}, mode: "key", messages: [], submitted: true, secondsLeft: 25}).status.includes("25 s"),
        true, "the next touch counts down after submission")
  check(m.presentation({context: {}, mode: "key", failed: true, secondsLeft: 24, messages: []}).status,
        "Touch your security key · 24 s", "the touch retry counts down after a failed response")
  const bare = m.presentation({context: {}, mode: "key", messages: []})
  check(bare.subtitle, "Authorize local action", "without a pkexec message or host: polkit's message")
  check(bare.command, "", "no command invented")
  check(bare.status, "Touch your security key", "no countdown without a deadline")
  // Every invisible or blank character is shown, so two commands never look alike.
  const sneaky = m.runCommand("Authentication is needed to run `rm -rf /‮evil​­͏ㅤ⠀️\u{E0041}x' as the super user")
  check(m.shownText(sneaky.command, 512), "rm -rf /\\u{202e}evil\\u{200b}\\u{ad}\\u{34f}\\u{3164}\\u{2800}\\u{fe0f}\\u{e0041}x",
        "bidi, zero-width, soft hyphen, joiner, Hangul and Braille blanks, selectors and tags shown")
  const hostile = m.presentation({context: {action: "Authentication is needed to run `/tmp/‮fdp.exe' as the super user"},
                                  mode: "key", messages: []})
  check(hostile.title.includes("\u202e") || hostile.subtitle.includes("\u202e")
        || hostile.details.some(d => d.text.includes("\u202e")), false, "no raw bidi mark anywhere on the card")
  check(hostile.details[0].text, "Requested action: Authentication is needed to run `/tmp/\\u{202e}fdp.exe' as the super user",
        "the requested action row is escaped")
  check(m.shownText("a\nb\tc", 10), "a b c", "control characters flattened")
  check(m.shownText("x".repeat(600), 512), "x".repeat(512) + "… 88 more characters", "long text cut with a count")
  check(m.shownText(42, 10), "", "non-text is empty")
  check(m.secondsLeft(100.2, 50), 51, "seconds left round up")
  check(m.secondsLeft(100, 150), 0, "past the deadline is 0")
  check(m.secondsLeft(0, 50), 0, "no deadline is 0")
  check(m.KEY_TOUCH_S, 30, "a touch prompt waits 30 s")
  check(m.expiresNow("key", 100, 100), true, "a touch prompt expires at its deadline")
  check(m.expiresNow("key", 100, 99.9), false, "not before it")
  for (const mode of ["password", "pin", "waiting", "fingerprint"])
    check(m.expiresNow(mode, 100, 200), false, mode + " never expires")
  check(m.expiresNow("key", 0, 200), false, "no deadline, no expiry")
  check(m.companionMessage(JSON.stringify({state: "turn", host: "omarchy-‮main"})).host, "omarchy-\\u{202e}main", "host cleaned")

  // Omarchy 4.6: drive unlock, expectedLabel, requester parsing, udisks format label
  check(m.promptProgram("Authentication is needed to run `/usr/bin/pacman -S foo' as the super user"), "/usr/bin/pacman -S foo", "promptProgram extracts command")
  check(m.promptProgram("Authentication is required to format /dev/sdb1"), "", "promptProgram empty for non-pkexec")
  check(m.singleLine("a\n  b\tc"), "a b c", "singleLine collapses whitespace")
  check(m.expectedLabel("Authentication is needed to run `/usr/bin/pacman -S foo' as the super user",
        {program: "/usr/bin/pacman -S foo", label: "Install Foo", until: 2000}, 1000), "Install Foo", "expectedLabel matches exact program")
  check(m.expectedLabel("Authentication is needed to run `/usr/bin/pacman -S foo' as the super user",
        {program: "pacman -S foo", label: "Install Foo", until: 2000}, 1000), "Install Foo", "expectedLabel matches basename")
  check(m.expectedLabel("Authentication is needed to run `/usr/bin/pacman -S foo' as the super user",
        {program: "/usr/bin/pacman -S foo", label: "Install Foo", until: 500}, 1000), "", "expectedLabel ignores expired")
  const req = m.parseRequester("claude\tClaude\t1\n")
  check(req && req.mark, "claude", "parseRequester parses mark")
  check(req && req.name, "Claude", "parseRequester parses name")
  check(req && req.light, true, "parseRequester parses light flag")
  check(m.parseRequester("BAD!\tClaude\t0"), null, "parseRequester rejects invalid mark")
  check(m.parseRequester(""), null, "parseRequester rejects empty")
  check(m.authorizationLabel("Authentication is needed to run `/usr/bin/true' as the super user", "Claude"),
        "Authorize Claude to run '/usr/bin/true'", "authorizationLabel includes agent name")
  check(m.authorizationLabel("Authentication is required to format /dev/sdb1"),
        "Authorize formatting of /dev/sdb1", "authorizationLabel formats udisks format prompt")
  check(m.cardVisible({previewing: false, closing: false, driveActive: true, active: false}), true, "cardVisible true for active drive unlock")
  const drivePres = m.presentation({driveDevice: "/dev/sdb1", driveLabel: "Backup · 1T", submitted: false, failed: false})
  check(drivePres.title, "Unlock Backup · 1T", "drive presentation title")
  check(drivePres.promptLabel, "Drive passphrase", "drive presentation promptLabel")
  check(drivePres.submitLabel, "Unlock", "drive presentation submitLabel")
  check(drivePres.showInput, true, "drive presentation shows input")
  const expPres = m.presentation({context: {action: "Authentication is needed to run `/usr/bin/true' as the super user"},
        mode: "password", expectedLabel: "Install Foo", agentName: "Claude", messages: []})
  check(expPres.title, "Install Foo", "expectedLabel overrides default title")
  const agentPres = m.presentation({context: {action: "Authentication is needed to run `/usr/bin/true' as the super user"},
        mode: "password", agentName: "Claude", messages: []})
  check(agentPres.title, "Authorize Claude to run '/usr/bin/true'", "agentName enriches pkexec title")
}
console.log(passed + " model tests pass")
