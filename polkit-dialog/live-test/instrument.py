#!/usr/bin/env python3
"""Add temporary state logging to a live copy of the security key PolkitAgent.qml.

Usage: instrument.py ~/.config/omarchy/plugins/ntw.polkit/PolkitAgent.qml

Every line it adds logs "[fido-test] <ISO time> <event> {state}" to the shell log. The state holds
PAM's prompt and info text, the dialog's mode flags, the device count, the three settings and which
item has keyboard focus. It never logs what is typed: passwordInput.text is not read.

Refuses to touch the repository copy, or a file that is already instrumented. The test ends by
removing the clone, so nothing here needs undoing.
"""

import os
import sys

MARKER = "FIDO-TEST INSTRUMENTATION"

LOG_FUNCTION = '''
  // FIDO-TEST INSTRUMENTATION: temporary, live test clone only. Never logs typed text.
  function fidoTestLog(event) {
    // A logging error must never break the dialog function that called it.
    try {
    console.log("[fido-test] " + new Date().toISOString() + " " + event + " " + JSON.stringify({
      message: currentMessage,
      prompt: currentPrompt,
      supplementary: currentSupplementary,
      responseRequired: responseRequired,
      responseVisible: responseVisible,
      failed: failed,
      submitted: submitted,
      pinSubmitted: pinSubmitted,
      errorFlash: errorFlash,
      closing: closing,
      dialogVisible: dialogVisible,
      keyConfigured: securityKeyConfigured,
      cueConfigured: securityKeyCueConfigured,
      cueSeen: securityKeyCueSeen,
      devicesCounted: securityKeyDevicesCounted,
      evidence: securityKeyEvidence,
      pending: securityKeyPending,
      cardShown: cardShown,
      pendingRevealed: pendingRevealed,
      revealInterval: pendingRevealTimer.interval,
      keyMode: securityKeyMode,
      fingerprintMode: fingerprintMode,
      waitingMode: waitingMode,
      pinRequested: pinRequested,
      hint: securityKeyHint,
      statusText: statusText,
      showStatusText: showStatusText,
      orphanSeen: securityKeyOrphanSeen,
      otherHolder: securityKeyOtherHolder,
      inUseBy: securityKeyInUseBy,
      passwordNote: passwordNote,
      blockedWhileLocked: blockedWhileLocked.length,
      waitingGlyph: securityKeyWaitingGlyph,
      blink: blinkSecurityKeyIcon,
      deviceCount: securityKeyDeviceCount,
      focus: keyCatcher.activeFocus ? "keyCatcher" : (passwordInput.activeFocus ? "passwordInput" : "other"),
      settings: {
        icon: Color.shellValues["polkit.security-key-icon"] || "",
        hint: Color.shellValues["polkit.security-key-hint"] || "",
        blink: Color.shellValues["polkit.security-key-icon-blink"] || ""
      }
    }))
    } catch (e) {
      console.warn("[fido-test] log failed in " + event + ": " + e)
    }
  }
  onDialogVisibleChanged: fidoTestLog("dialogVisible")
  onResponseRequiredChanged: fidoTestLog("responseRequired")
  onCurrentPromptChanged: fidoTestLog("prompt")
  onCurrentSupplementaryChanged: fidoTestLog("supplementary")
  onFailedChanged: fidoTestLog("failed")
  onSubmittedChanged: fidoTestLog("submitted")
  onErrorFlashChanged: fidoTestLog("errorFlash")
  onSecurityKeyModeChanged: fidoTestLog("keyMode")
  onSecurityKeyPendingChanged: fidoTestLog("pending")
  onCardShownChanged: fidoTestLog("cardShown")
  onSecurityKeyCueSeenChanged: fidoTestLog("cueSeen")
  onSecurityKeyConfiguredChanged: fidoTestLog("keyConfigured")
  onSecurityKeyDeviceCountChanged: fidoTestLog("deviceCount")
  onStatusTextChanged: fidoTestLog("statusText")
  onSecurityKeyOrphanSeenChanged: fidoTestLog("orphanSeen")
  onSecurityKeyOtherHolderChanged: fidoTestLog("otherHolder")
  onSecurityKeyInUseByChanged: fidoTestLog("inUseBy")
  onPasswordNoteChanged: fidoTestLog("passwordNote")
  onBlockedWhileLockedChanged: fidoTestLog("blockedWhileLocked")
  onBlinkSecurityKeyIconChanged: fidoTestLog("blink")
'''

# (anchor that must appear exactly once, text to insert, where)
EDITS = [
    ("  onWaitingModeChanged: Qt.callLater(refocus)\n",
     "  onWaitingModeChanged: {\n"
     "    Qt.callLater(refocus)\n"
     "    fidoTestLog(\"waitingMode\")\n"
     "    Qt.callLater(function() { fidoTestLog(\"focusAfterModeChange\") })\n"
     "  }\n",
     "replace"),
    ("  onSecurityKeyDevicesCountedChanged: if (pendingRevealTimer.running) pendingRevealTimer.restart()\n",
     "  onSecurityKeyDevicesCountedChanged: {\n"
     "    if (pendingRevealTimer.running) pendingRevealTimer.restart()\n"
     "    fidoTestLog(\"devicesCounted\")\n"
     "  }\n",
     "replace"),
    ("  function refocus() {\n", LOG_FUNCTION + "\n", "before"),
    ("  function beginFlow() {\n", "    fidoTestLog(\"beginFlow\")\n", "after"),
    ("  function submitResponse() {\n", "    fidoTestLog(\"submitResponse\")\n", "after"),
    ("  function cancelRequest(lockedCancel) {\n", "    fidoTestLog(\"cancelRequest\")\n", "after"),
    ("  function triggerFailureFeedback() {\n", "    fidoTestLog(\"failureFeedback\")\n", "after"),
    ("    function onAuthenticationSucceeded() {\n", "      root.fidoTestLog(\"authenticationSucceeded\")\n", "after"),
    ("    function onAuthenticationRequestCancelled() {\n", "      root.fidoTestLog(\"authenticationRequestCancelled\")\n", "after"),
    ("    function onAuthenticationFailed() {\n", "      root.fidoTestLog(\"authenticationFailed\")\n", "after"),
]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = os.path.realpath(sys.argv[1])
    repo_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
    if os.path.commonpath([path, repo_dir]) == repo_dir:
        sys.exit(f"instrument.py: refusing to edit the repository copy: {path}")
    text = open(path).read()
    if MARKER in text:
        sys.exit(f"instrument.py: already instrumented: {path}")
    for anchor, insert, where in EDITS:
        count = text.count(anchor)
        if count != 1:
            sys.exit(f"instrument.py: anchor found {count} times, expected 1: {anchor.strip()}")
        if where == "replace":
            text = text.replace(anchor, insert)
        elif where == "before":
            text = text.replace(anchor, insert + anchor)
        else:
            text = text.replace(anchor, anchor + insert)
    if "passwordInput.text" in LOG_FUNCTION:
        sys.exit("instrument.py: log function must not read typed text")
    with open(path, "w") as f:
        f.write(text)
    print(f"instrumented {path}")


if __name__ == "__main__":
    main()
