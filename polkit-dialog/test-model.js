// Unit tests for PolkitModel.js security key additions: `node test-model.js`.
const assert = require("assert")
const fs = require("fs")
const m = require("./PolkitModel.js")

let passed = 0
function check(actual, expected, name) {
  assert.strictEqual(actual, expected, name)
  passed++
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

// Prompts and messages (pam_u2f 1.4.0 strings)
check(m.promptLooksSecurityKeyPin("Please enter the PIN: "), true, "pam_u2f PIN prompt")
check(m.promptLooksSecurityKeyPin("Password: "), false, "password prompt")
check(m.promptLooksSecurityKeyPin(""), false, "empty prompt")
check(m.messageLooksSecurityKey("Please touch the FIDO authenticator."), true, "pam_u2f cue")
check(m.messageLooksSecurityKey("Place your finger on the reader"), false, "fingerprint message")

// security-key-icon
check(m.glyphFromSetting("U+F43D"), String.fromCodePoint(0xF43D), "code point")
check(m.glyphFromSetting("u+f43d"), "u+f43d", "lowercase u+ taken literally")
check(m.glyphFromSetting("", "U+F0306"), String.fromCodePoint(0xF0306), "empty uses fallback")
check(m.glyphFromSetting(undefined, "U+F43D"), String.fromCodePoint(0xF43D), "missing uses fallback")
check(m.glyphFromSetting("\u{F084}", "U+F43D"), "\u{F084}", "pasted glyph")
check(m.glyphFromSetting("U+110000", "U+F43D"), "", "out of range")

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

// security-key-icon-blink
check(m.securityKeyBlink(undefined, 1), false, "default, one device")
check(m.securityKeyBlink(undefined, 2), true, "default, two devices")
check(m.securityKeyBlink("multiple", 0), false, "multiple, count unknown")
check(m.securityKeyBlink("Always", 1), true, "always, any case")
check(m.securityKeyBlink("never", 3), false, "never")
check(m.securityKeyBlink("none", 3), false, "none")
check(m.securityKeyBlink("bogus", 2), true, "unknown value uses default")

console.log(passed + " model tests pass")
