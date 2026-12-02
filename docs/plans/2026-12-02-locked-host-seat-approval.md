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
`polkit-dialog/PolkitModel.js`) and its companion (`lib/polkit_session.py`). remote-approval owns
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
|---|---|---|---|---|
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

While a request is active the card polls the lock every 500 ms, as now. On `locked`:

- **Hold** when all of these are true: the `polkit-1` file the card already reads starts with an
  `approve-pam` line; the companion has not said `turn`; no PAM conversation event has arrived for
  this request; the hold for this request has not expired. The card stays hidden, sends `locked`
  to the companion once, and starts a hold clock.
- **Cancel as today** otherwise, and also: when the hold clock passes `locked_hold` seconds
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

Two new stdin words:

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
2. Companion `locked` / `unlocked` words and their tests in `tests/test_polkit_session.py`: a
   held session never writes `turn`, posts no notice, and promotes after `unlocked`; `locked`
   waiting on stdin wins over a ready promotion; `locked` after the turn changes nothing.
3. `PolkitAgent.qml` wiring, the `locked_hold` setting next to the other card settings, and the
   wiring test in `tests/test_polkit_card_wiring.py`.
4. Docs: `docs/architecture/local-authentication.md` (the lock section), `docs/open-items.md`, and
   a note for remote-approval's `docs/architecture.md` step 5 once this is installed.
5. Owner review, then install on main, Legion and Asus. Live check on a locked Legion with main
   as its seat: `pkexec-queued /usr/bin/true APPROVE-LOCKED-legion` approved by a touch on main;
   then the same with the seat card cancelled, which must end with the blocked notice after unlock
   and no `pam_u2f` line in Legion's journal before unlock.

## Risks

- **A seat that never answers.** The request waits up to `locked_hold` hidden, then cancels. The
  owner at the lock screen sees nothing for that time, as today they see nothing at all.
- **A companion that dies during a hold.** The waiter then sees the companion gone and runs
  `pam_u2f`. The card's next poll still sees `locked` and cancels, because the hold rules require a
  live companion that has not said `turn`; a dead companion counts as `turn`. The exposure is the
  same as today's: the time between `pam_u2f` starting and the card's cancel.
