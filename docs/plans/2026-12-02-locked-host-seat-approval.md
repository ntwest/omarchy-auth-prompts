---
kind: plan
status: active
owner: ntw
created: 2026-12-02
last_verified: 2026-12-02
---

# Let a seat approve a request on a locked host

A `pkexec` on a laptop whose screen is locked can never be approved from a seat today. The local
polkit card cancels every request it sees while the screen is locked, in the same second it
arrives, so `approve-pam` loses the race it was built to run. This plan keeps the card's lock
protection and lets the seat's race finish first.

> This plan changes the card and its companion only. It installs nothing. The owner approves the
> design before the branch is merged or installed.

**Goal.** On a locked host whose `polkit-1` stack starts with `approve-pam`, a request waits
hidden while `approve-pam` races the seats. A seat touch approves it. If no seat approves, the
request is cancelled exactly as today, and `pam_u2f` never asks the local key while the screen is
locked.

**Ownership.** This repository owns the card (`polkit-dialog/PolkitAgent.qml`,
`polkit-dialog/PolkitModel.js`) and its companion (`authprompts/polkit/polkit_session.py`). remote-approval owns
`approve-pam` and the seat choice; it already sends a locked host's desktop request to every
connected seat (its `docs/architecture.md`, "seat-locator" step 5, which records that this
repository's card blocks the path). The root waiter (`lib/pam_waiter.py`) is unchanged.

## What happened on 2 December

On 1 December at 21:44 EST, three labelled checks on Legion (`APPROVE-RELEASE-03a7039-legion`,
`-2`, `-3`) ended "Request dismissed". On the third, Legion's tab had chosen main as its seat;
`approve-pam` logged `seat main (this pane's choice)` and `racing main`, and main's seat logged
`asking the key` at 21:44:36. In the same second Legion's card logged `request cancelled while the
session is locked` and polkit dismissed the request. Main's card was left asking for a touch on a
request that no longer existed.

## Complexity budget

| Item | Budget | Planned | Over by | Reason |
| --- | --- | --- | --- | --- |
| New modules or packages | 0 | 0 | 0 | |
| New external services or daemons | 0 | 0 | 0 | |
| New protocols or wire formats | 0 | 0 | 0 | |
| New abstraction layers or wrappers around a framework | 0 | 0 | 0 | |
| New lines, estimated | 250 | 200 | 0 | |

## Library search

not needed: the change adjusts the existing card, companion and model code only

## Why the lock protection stays

The card cancels on lock because `pam_u2f` starts as soon as PAM reaches it, and a touch at the
lock screen would approve a request nobody can see. That was shown on 2026-09-16: `/usr/bin/true`
ran as root 7.5 s before unlock. `pam_u2f` must still never run while the screen is locked.

Two things already keep `pam_u2f` back, and the design uses both:

1. The root waiter (`auth-turn-pam`, right above `pam_u2f`) waits while the companion's entry
   says `waiting`, and skips `pam_u2f` once the entry is marked cancelled.
2. The companion writes `turn` only after `Session.settle` has read stdin, so a word the card has
   already sent wins over a free key.

The waiter itself fails open: any error, a vanished entry or its alarm (entry deadline + 15 s)
lets `pam_u2f` run. So the card's cancel stays the last word; the hold only delays it.

## The design

### Card

Before anything else, the card takes its first lock reading for the request and only then writes the
companion's start line, which carries `"locked": true|false` (unknown counts as `false`, as it always
did). The reading is a one-shot `omarchy-hyprland-session-locked` run started with the companion
object; if it has not answered after 800 ms (`PolkitModel.lockProbeMs`, under the 2 s the companion
waits for a start line) the line is written with `false`. The companion process starts at once, so
its start-up overlaps the reading. Words the card sends before the line wait behind it.

While a request is active the card polls the lock every 500 ms, as now. On `locked`:

- **Hold** when all of these are true: the `polkit-1` file the card already reads starts with an
  `approve-pam` line in exactly the strict shape of `is_approve_pam_line` in `lib/pam_edit.py` (on
  branch cards-hide-again, 4bb1de8): `auth [success=done default=ignore] pam_exec.so`, optionally
  `quiet` and `quiet_log`, then exactly `/usr/local/lib/remote-approval/approve-pam` with no argument;
  `stdout`, `expose_authtok`, `seteuid`, `log=` and `type=` are refused; `quiet` is not required) and
  its `pam_u2f` line has `cue`; the companion has not said `turn`; no PAM conversation event has arrived for
  this request; the hold for this request has not expired. The card stays hidden, sends `locked`
  to the companion once, and starts a hold clock.
- **Cancel as today** otherwise (this includes a card that has already appeared: it is never hidden
  again), and also: when the hold clock passes `locked_hold` seconds
  (default 30: `approve-pam`'s 25 s challenge plus 5 s); when the companion says `turn` while the
  screen is locked; or when a PAM conversation event arrives while the screen is locked. A PAM
  event while held means PAM has gone past `approve-pam` and a module that talks to the user is
  running.

On `unlocked` during a hold, the card sends `unlocked` and carries on as if the lock had never
been seen: the normal show rules apply.

A request that a seat approves during the hold ends with no card and no "blocked" notice. A
request cancelled after a hold gets the usual "Privileged request blocked" notice after unlock.

The decision is a pure function in `PolkitModel.js`, `lockedAction(...)`, returning `"hold"`,
`"cancel"` or `"none"`, tested in `polkit-dialog/test-model.js`. `PolkitAgent.qml` only wires it.

### Companion

**Why the start line needs the reading.** On every target today `system_checks.may_hide` is False:
the `approve-pam` lines (`[success=done ...]`, `[success=die ...]`) sit above `auth-turn-pam`, so the
analysis sees a talking module first (`talker_first`), and the running Quickshell is not in
`PATCHED_QUICKSHELL`. The companion therefore takes the `not may_hide` branch on its first tick and
says `turn` within milliseconds, before the card's first lock reading (an asynchronous process) could
come back and before any `locked` word could reach it. The card would then see `turn` and cancel every
time, so the hold would never happen. A start line with `"locked": true` makes the companion start
held; the `locked` word is kept for a lock that begins later. This plan leaves `may_hide`,
`PATCHED_QUICKSHELL` and the talker rule in `pam_edit` (root-installed) as they are: a held
companion never promotes, whatever `may_hide` says (every promotion goes through `go`,
`_claim(state="turn")` or the ready path, and each of them stops at `Session.settle`).

A start line with `"locked": true` acts like a `locked` word heard first. Two new stdin words:

- `locked`: the companion stops promoting. It never writes `turn` while locked, through `go`,
  `_claim(state="turn")` or the ready path; it stays or becomes `waiting`. It posts no waiting
  notification while locked, and dismisses one already posted.
- `unlocked`: back to the normal rules on the next tick.

`settle` handles both words out of order like `cancel`, so a `locked` already on stdin wins over a
promotion. If the companion is already in its turn when `locked` arrives, nothing changes: the card
sees `turn` and cancels.

The entry's deadline (`polkit_limit`, 60 s) stays above `locked_hold`, so the waiter's alarm cannot
fire during a hold.

## Steps

1. `PolkitModel.lockedAction` and its tests in `test-model.js`.
2. Companion `locked` / `unlocked` words and the start line's `locked` field, with their tests in
   `tests/test_polkit_session.py`: a held session never writes `turn` (also with `may_hide` False and
   a companion started locked), posts no notice, and promotes after `unlocked`; `locked` waiting on
   stdin wins over a ready promotion; `locked` after the turn changes nothing.
3. `PolkitAgent.qml` wiring (first lock reading before the start line, `lockStep`), the
   `locked_hold` setting in `authprompts/base/settings.py` with the card's copy `PolkitModel.LOCKED_HOLD_MS`
   (the card has no settings path; a test keeps them equal), and the wiring test in
   `tests/test_polkit_card_wiring.py`.
4. Docs: `docs/architecture/local-authentication.md` (the lock section), `docs/open-items.md`, and
   a note for remote-approval's `docs/architecture.md` step 5 once this is installed.
5. Owner review, then install on main, Legion and Asus. Live check on a locked Legion with main
   as its seat: `pkexec-queued /usr/bin/true APPROVE-LOCKED-legion` approved by a touch on main;
   then the same with the seat card cancelled, which must end with the blocked notice after unlock
   and no `pam_u2f` line in Legion's journal before unlock.

## Risks

- **A hold that is not yet protected.** The root waiter holds `pam_u2f` back only once the companion
  has claimed the request's helper. Until the companion says `waiting` the hold is provisional: the
  card cancels it if `waiting` has not come 1 s after the request began
  (`PolkitModel.PROVISIONAL_HOLD_MS`, kept at least 0.5 s under `claim_wait`, 2 s, by a test, because PAM starts before the card's request clock). Without that bound a
  fast `approve-pam` step-aside would let the waiter's `none` verdict run `pam_u2f` under the lock at
  `claim_wait`. The companion says `waiting` during a hold only once a helper is claimed. Once a hold
  has seen `waiting`, any other companion state cancels at once: `turn`, death, exit, or a return to
  `starting`.
- **Without `quiet`, a failed seat ends the hold at once.** The hold does not require `quiet` on the
  `approve-pam` line, and main's live line 1 has none, so the hold engages there today. A seat approval
  exits 0 and pam_exec sends nothing, so the hold works as designed. A failed or stepped-aside
  `approve-pam` makes pam_exec print its failure message, which reaches the card as a PAM conversation
  event; the card cancels the hold. That is intended: the hold only has to outlive a seat that is
  still racing, and a cancel there is the safe outcome. Requiring `quiet` would only switch the hold
  off on main, Legion and Asus.
- **No `cue`, no hold.** The tripwire for a key that starts anyway is the PAM conversation event, and
  only `cue` makes `pam_u2f` send one before the key blinks. Without `cue` on the `pam_u2f` line the
  card cancels as today.
- **An unreadable lock state.** During a hold a transient `unknown` reading counts as `locked`; only
  a real `unlocked` ends it. If the first reading never comes (800 ms), the companion is started held
  and the card assumes the hold; the first reading that arrives decides, and `unknown` then releases it,
  as `unknown` always allowed a request.
- **A seat that never answers.** The request waits up to `locked_hold` hidden, then cancels. The
  owner at the lock screen sees nothing for that time, as today they see nothing at all.
- **A slow first lock reading.** The companion's start waits for the reading, up to 800 ms. The
  card's own hold-back is 1 s, so the window stays hidden meanwhile. A reading that fails or times out
  counts as unlocked, as before.
- **A companion that dies during a hold.** The waiter then sees the companion gone and runs
  `pam_u2f`. The card's next poll still sees `locked` and cancels, because the hold rules require a
  live companion that has not said `turn`; a dead companion counts as `turn`. The exposure is the
  same as today's: the time between `pam_u2f` starting and the card's cancel.
