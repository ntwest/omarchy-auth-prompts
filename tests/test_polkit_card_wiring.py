"""The polkit card's QML wiring that the safety rules rest on (plan review F-4): QML runs only in
the live shell, so these read PolkitAgent.qml and pin what each handler must call."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

DIALOG = Path(__file__).resolve().parent.parent / "polkit-dialog"
QML = (DIALOG / "PolkitAgent.qml").read_text()
# The request's companion process and the [polkit] settings applier, split out of the card.
COMPANION = (DIALOG / "Companion.qml").read_text()
AUTH_SETTINGS = (DIALOG / "AuthSettings.qml").read_text()


def body(name: str, text: str = QML) -> str:
    """The text of a QML/JS function or handler, up to the next one."""
    m = re.search(rf"function {name}\(|{name}:\s*\{{", text)
    assert m is not None, name
    rest = text[m.end() :]
    nxt = re.search(r"\n\s*(function \w+\(|on\w+:\s*[\{\w])", rest)
    return rest[: nxt.start()] if nxt else rest


@pytest.mark.parametrize(
    "handler",
    [
        "onIsResponseRequiredChanged",
        "onInputPromptChanged",
        "onResponseVisibleChanged",
        "onSupplementaryMessageChanged",
        "onSupplementaryIsErrorChanged",
        "onFailedChanged",
        "onAuthenticationFailed",
    ],
)
def test_every_pam_conversation_signal_shows_the_card(handler: str) -> None:
    assert "root.pamEvent()" in body(handler)


def test_a_flow_that_already_spoke_shows_the_card_when_it_begins() -> None:
    begin = body("beginFlow")
    assert "PolkitModel.pamSpoke(polkitAgent.flow)" in begin
    assert begin.index("startCompanion(") < begin.index("PolkitModel.pamSpoke(")


def test_the_companions_bio_words_the_key_hint() -> None:
    """Spec v2.2: `bio` from the companion (never from the key) picks the hint; a new request or a
    preview starts without it."""
    said = body("companionSaid")
    assert "companionBio = msg.bio" in said
    assert said.index('String(flow.cookie || "") !== cookie) return') < said.index(
        "companionBio = msg.bio"
    )
    assert "companionBio = false" in body("resetSnapshot")
    assert "companionBio = st.bio" in body("preview")
    assert (
        'SecurityKey.securityKeyHint(Commons.Color.shellValues["polkit.security-key-hint"], securityKeyDeviceCount, '
        "companionBio)"
    ) in QML


def test_one_companion_per_cookie_and_flows_active_at_load() -> None:
    start = body("startCompanion")
    assert "if (companions[cookie]) return companions[cookie]" in start
    assert (
        "Component.onCompleted: if (polkitAgent.isActive && polkitAgent.flow) beginFlow()"
        in QML
    )


def test_the_cookie_travels_on_stdin_and_the_start_line_goes_first() -> None:
    assert 'command: [InstallPaths.authTurn, "polkit-session"]' in COMPANION
    write_start = body("writeStart", COMPANION)
    assert write_start.index("proc.write(startLine)") < write_start.index("pending[i]")
    assert "if (startWritten) proc.write(word" in body("send", COMPANION)


def test_hidden_means_no_window_and_the_lock_check_runs_while_active() -> None:
    assert "visible: root.dialogVisible" in QML
    assert "running: polkitAgent.isActive && !root.closing && !root.previewing" in QML
    assert "if (previewing || closing || !polkitAgent.isActive) return" in body(
        "blockWhileLocked"
    )


def test_the_input_guard_blocks_keys_and_submit() -> None:
    assert "if (previewing || inputGuard) return" in body("submitResponse")
    assert "inputGuard: root.inputGuard" in QML


def test_a_wrong_password_tells_the_companion() -> None:
    assert 'c.send("restart")' in body("onAuthenticationFailed")


def test_every_appearance_of_a_requests_card_is_guarded() -> None:
    """Rereview N3: the first show (and the brief show before a hide) takes the keyboard too."""
    assert "armInputGuard()" in body("beginFlow")
    assert "armInputGuard()" in body("onDialogVisibleChanged")
    assert "inputGuard: root.inputGuard" in QML


def test_the_companion_hears_cancel_before_the_flow_is_cancelled() -> None:
    """The flow can complete synchronously inside cancelAuthenticationRequest (its companion then
    only sees EOF), so the word goes first."""
    cancel = body("cancelRequest")
    assert cancel.index('c.send("cancel")') < cancel.index(
        "flow.cancelAuthenticationRequest()"
    )


def test_a_companion_that_never_started_is_cleaned_up_and_state_resets() -> None:
    assert "onRunningChanged" in COMPANION
    assert "!running && !companion.startWritten" in COMPANION
    assert "onProcessEnded: function(cookie) { root.companionExited(cookie) }" in QML
    reset = body("resetSnapshot")
    assert 'companionState = ""' in reset
    assert "pamSeen = false" in reset


def test_a_new_request_holds_its_window_back_while_the_companion_confirms() -> None:
    """Spec v2.3: up to 1 s without a window from beginFlow; the input guard is armed there too
    and again when the window appears (onDialogVisibleChanged)."""
    begin = body("beginFlow")
    assert "holdingBack = true" in begin
    assert "holdBackTimer.restart()" in begin
    assert begin.index("holdingBack = true") < begin.index("startCompanion(")
    assert (
        "companion: companionState, holding: holdingBack, lockHeld: lockHeld})" in QML
    )
    assert "interval: PolkitModel.holdBackMs()" in QML
    assert "onTriggered: root.holdingBack = false" in QML
    assert "armInputGuard()" in body("onDialogVisibleChanged")


def test_a_companion_that_exits_before_confirming_shows_the_card() -> None:
    assert 'companionState === "starting"' in body("companionExited")


def test_a_card_that_appeared_stays_until_the_request_ends() -> None:
    """Controller ruling on v2.3: a companion's "waiting" after the card appeared never hides it; the
    flag is set whenever the window appears, reset only when a new request begins, and never by
    what the companion says."""
    # No binding loop: dialogVisible does not read the latch that its own change signal sets.
    binding = QML[
        QML.index("readonly property bool dialogVisible") : QML.index(
            "// We show one method at a time"
        )
    ]
    assert "cardAppeared" not in binding
    shown = body("onDialogVisibleChanged")
    assert shown.index("cardAppeared = true") < shown.index("armInputGuard()")
    begin = body("beginFlow")
    assert begin.index("cardAppeared = false") < begin.index("startCompanion(")
    assert begin.index("if (dialogVisible) {") > begin.index("pamEvent()")
    said = body("companionSaid")
    assert (
        "PolkitModel.companionStateAfter(companionState, msg.state, cardAppeared)"
        in said
    )
    assert "cardAppeared =" not in said
    assert "cardAppeared" not in body("cancelFromCompanion")


def test_the_card_dismisses_its_requests_waiting_notice_when_it_appears() -> None:
    """Live fix 1: any show of the card for the active request takes the companion's toast down
    (by its validated token, never in a preview); the companion's own later dismiss gets `none`."""
    assert "dismissWaitingNotice()" in body("onDialogVisibleChanged")
    begin = body("beginFlow")
    assert begin.index("if (dialogVisible) {") < begin.index("dismissWaitingNotice()")
    assert "dismissWaitingNotice()" in body(
        "companionSaid"
    )  # a token learned after the show
    fn = body("dismissWaitingNotice")
    assert "PolkitModel.dismissNoticeOnShow(" in fn
    assert "previewing: previewing" in fn
    assert (
        'command: ["omarchy-shell", "notifications", "dismiss", root.dismissedToken]'
        in QML
    )
    for fn_name in ("resetSnapshot", "beginFlow"):
        assert 'companionToken = ""' in body(fn_name)
        assert 'dismissedToken = ""' in body(fn_name)
    # a dismiss asked for while one still runs is retried when it exits, not dropped
    assert "dismissWaitingNoticeProc.running" in fn
    assert "dismissAgain = true" in fn


def test_the_card_tells_its_companion_when_it_is_up() -> None:
    """Live fix 1, round 1: `shown` on stdin, at every show point, so the companion posts no toast
    after the card is up (the card's own dismiss stays as the backstop)."""
    assert 'c.send("shown")' in body("tellCompanionShown")
    assert "tellCompanionShown()" in body("onDialogVisibleChanged")
    begin = body("beginFlow")
    assert begin.index("if (dialogVisible) {") < begin.index("tellCompanionShown()")


def test_the_hold_back_starts_when_a_request_becomes_active_and_ends_with_it() -> None:
    """Final review 2 M-1: Quickshell may signal isActiveChanged before flowChanged, so dialogVisible is
    judged before beginFlow runs. The hold-back is set when a request ends and again (with its timer)
    when one becomes active, and cardAppeared is cleared at the end, so the new request's window is
    never up from the previous request's state."""
    assert "property bool holdingBack: true" in QML
    active = body("onIsActiveChanged")
    on, off = active.split("else", 1)
    assert on.index("root.holdingBack = true") < on.index("holdBackTimer.restart()")
    assert on.index("holdBackTimer.restart()") < on.index("root.syncFromFlow()")
    assert "root.cardAppeared = false" in off
    assert "root.holdingBack = true" in off


# ---- locked hold (docs/plans/2026-12-02-locked-host-seat-approval.md) --------------------------------


def test_the_poll_and_the_first_reading_both_go_through_lock_step() -> None:
    poll = QML[QML.index("id: sessionLockProc") : QML.index("id: sessionLockTimer")]
    assert "root.lockStep(state)" in poll
    assert "blockWhileLocked()" not in poll
    assert "lockStep(lockState)" in body("companionLockRead")
    assert "if (previewing || closing || !polkitAgent.isActive) return" in body(
        "lockStep"
    )


def test_lock_step_is_thin_wiring_for_the_pure_transition() -> None:
    """The decision lives in PolkitModel.lockTransition (tested in test-model.js); the card passes the
    inputs, stores the next hold, sends the words it returns and cancels when told."""
    step = body("lockStep")
    assert (
        "PolkitModel.lockTransition(lockHold, {lock: lockState, approvePam: approvePamFirst,"
        in step
    )
    assert "cue: securityKeyCueConfigured" in step
    assert (
        'companion: c ? companionState : "none"' in step
    )  # no companion counts as `turn`
    assert "pamSeen: pamSeen," in step
    assert "cardAppeared: cardAppeared" in step
    assert (
        "holdMs: PolkitModel.lockedHoldMs(), provisionalMs: PolkitModel.provisionalHoldMs()"
        in step
    )
    assert "flowCompleted: !!(flow && flow.isCompleted)" in step
    assert "lockHold = r.hold" in step
    assert "c.send(r.words[i])" in step
    assert (
        step.index("lockHold = r.hold")
        < step.index("c.send(r.words[i])")
        < step.index("if (r.cancel) blockWhileLocked()")
    )
    for decision in (
        "lockedAction(",
        "Date.now() - lockHold",
        '=== "cancel"',
        '=== "hold"',
    ):
        assert decision not in step  # no decision logic left in QML


def test_a_completed_flow_is_never_blocked() -> None:
    assert "polkitAgent.flow.isCompleted) return" in body("blockWhileLocked")


def test_a_provisional_hold_is_rechecked_at_its_bound_between_polls() -> None:
    assert "provisionalHoldTimer.restart()" in body("beginFlow")
    timer = QML[QML.index("id: provisionalHoldTimer") :]
    timer = timer[: timer.index("\n  }")]
    assert "interval: PolkitModel.provisionalHoldMs()" in timer
    assert "root.lockStep(" in timer
    assert 'root.lastLockState !== ""' in timer  # no reading yet: do nothing


def test_a_held_request_is_hidden_and_cancelled_by_turn_pam_or_a_dead_companion() -> (
    None
):
    assert "lockHeld: lockHeld})" in QML
    assert "readonly property bool lockHeld: lockHold.held && !closing" in QML
    assert 'lockStep("locked")' in body("companionSaid")
    assert 'lockStep("locked")' in body("pamEvent")
    exited = body("companionExited")
    assert exited.index('companionState = "none"') < exited.index('lockStep("locked")')


def test_the_hold_belongs_to_one_request() -> None:
    for fn in ("resetSnapshot", "beginFlow"):
        assert "lockHold = PolkitModel.noLockHold()" in body(fn)
        assert 'lastLockState = ""' in body(fn)


def test_the_pam_file_is_checked_for_a_leading_approve_pam() -> None:
    assert "approvePamFirst = PolkitModel.approvePamFirstFromPamConfig(raw)" in body(
        "loadPamConfig"
    )
    assert "root.approvePamFirst = false" in body("onLoadFailed")


def test_the_companion_starts_only_after_the_first_lock_reading_and_the_line_carries_it() -> (
    None
):
    """On today's targets may_hide is False, so a companion that started before the reading would say
    `turn` on its first tick: the start line is written after the reading (or its timeout)."""
    assert "message: String(flow.message" in body("startCompanion")
    start = body("startWith", COMPANION)
    assert "PolkitModel.companionStartLine(cookie, message, actionId, locked)" in start
    assert start.index("lockKnown = true") < start.index("writeStart()")
    assert "!lockKnown" in body("writeStart", COMPANION)
    assert "lockProbe.running = true" in COMPANION
    probe = COMPANION[COMPANION.index("id: lockProbe") : COMPANION.index("id: proc")]
    assert 'command: ["omarchy-hyprland-session-locked"]' in probe
    assert 'companion.startWith(lockState === "locked")' in probe
    assert "companion.lockRead(companion.cookie, lockState)" in probe
    assert (
        "onLockRead: function(cookie, lockState) { root.companionLockRead(cookie, lockState) }"
        in QML
    )
    # timeout: start held and assume the hold; only a later reading releases it (unknown counts as
    # unlocked only once a reading exists: the probe's own `unknown` starts the line with false)
    assert "companion.startWith(true)" in probe
    assert "companion.lockAssumed(companion.cookie)" in probe
    assert "onLockAssumed: function(cookie) { root.assumeLockHold(cookie) }" in QML
    assert "companion.startWith(false)" not in probe
    assert "interval: PolkitModel.lockProbeMs()" in probe


def test_the_provisional_hold_is_under_the_companions_claim_wait() -> None:
    from authprompts.base import settings

    model = (
        Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js"
    ).read_text()
    m = re.search(r"^var PROVISIONAL_HOLD_MS = (\d+)", model, re.MULTILINE)
    assert m is not None
    # PAM starts before the card's request clock does, so the real margin is smaller than this one
    assert settings.seconds("claim_wait") - int(m.group(1)) / 1000 >= 0.5


def test_the_cards_hold_matches_the_settings_default() -> None:
    from authprompts.base import settings

    model = (
        Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitModel.js"
    ).read_text()
    m = re.search(r"^var LOCKED_HOLD_MS = (\d+)", model, re.MULTILINE)
    assert m is not None
    assert int(m.group(1)) / 1000 == settings.TIMINGS["locked_hold"][0]


def test_each_request_and_each_touch_prompt_gets_its_own_touch_deadline() -> None:
    """Review 2 December: a deadline must never carry over from an earlier request or an earlier
    phase. It is set again whenever the card's mode changes and whenever a request begins or ends."""
    assert re.search(r"onPresentationModeChanged:\s*armKeyDeadline\(\)", QML)
    arm = body("armKeyDeadline")
    assert 'presentationMode === "key" ? nowUnix + PolkitModel.KEY_TOUCH_S : 0' in arm
    for name in ("resetSnapshot", "beginFlow"):
        assert "armKeyDeadline()" in body(name), name


def test_only_an_unanswered_touch_prompt_on_screen_is_cancelled() -> None:
    timer = QML[QML.index("id: countdownTimer") :]
    timer = timer[: timer.index("\n  }\n")]
    assert (
        "running: root.dialogVisible && !root.closing && !root.previewing && root.keyDeadline > 0"
        in timer
    )
    assert (
        "PolkitModel.expiresNow(root.presentationMode, root.keyDeadline, root.nowUnix)) root.cancelRequest()"
        in timer
    )
