---
kind: archive
status: retired
created_at: "2026-11-25T15:17:34Z"
owner: "ntw"
branch: "master"
scope: "seat-key-service"
worktree: "/mnt/work/projects/omarchy-auth-prompts"
base_commit: "7571ca8af7c38328c2b6bc00b7f8e1cc5ced6a73"
handoff_reason: "user_requested"
host: "claude-code"
created: "2026-11-25"
last_verified: "2026-11-28"
---

# The seat key service runs on main for the Legion. Two reviewed changes wait to be installed.

> **Retired — superseded by `docs/handoff/2026-11-28-150611-seat-key-service-next-steps.md`.**

## Goal

Finish the live rollout of the seat key service. Main signs Legion logins through it already. Install
the last two changes, finish the test list on main, switch the other hosts one at a time, then do the
same on the Legion. The plan is
`docs/superpowers/plans/2026-11-24-seat-key-service.md` and the spec is
`docs/superpowers/specs/2026-11-24-seat-key-service-design.md`.

## Where things are

- The ledger is the record: `.superpowers/sdd/2026-11-24-seat-key-service/progress.md`. It has every
  ruling (R1 to R20), every live finding (L1 to L6), and the deferred minors. Read it first.
- remote-approval: branch `feat/seat-key-service` in
  `/mnt/work/worktrees/remote-approval/seat-key-service`, head `a42d55d`.
- auth-cards: branch `feat/pin-mode` in `/mnt/work/worktrees/auth-cards/pin-mode`, head `6afc30a`.
- Neither branch is merged or pushed. Merge auth-cards first: card-client's contract test reads
  auth-cards' examples. Until then, run the remote-approval gate with
  `AUTH_CARDS_PROTOCOL=/mnt/work/worktrees/auth-cards/pin-mode/protocol/examples just check-all`.
- Spec commits this session on master: `8c282c9` (the PIN protects a stolen key, not against the
  owner's own software), `f013333` (card-pin checked by name and parent), `7571ca8` (PIN checked
  before the touch).

## Done this session

- Task 4: the live probe on all three YubiKeys. PIN keys hide from a no-PIN probe, so each PIN key
  names a touch key on the same YubiKey with `found_by`.
- The YubiKeys are renamed `ntw-nfc-a` (was 0407, serial REDACTED-NFC-A), `ntw-nano-a` (was 0408,
  REDACTED-NANO-A) and `ntw-nano-c` (was 0406, REDACTED-NANO-C). Key files were copied to the new names in
  `~/.ssh`. The old files and the old `yk-has-cred` blocks stay for hosts not yet switched.
- Main is switched over for the Legion only. The config is `~/.config/remote-approval/seat.toml`, and
  the backup is `~/.ssh/config.bak-seat-key-service-20261125`. The Legion's `yk-has-cred` blocks are
  removed from `~/.ssh/config`.
- Passed live on main against the Legion: a touch login, a root PIN login, a wrong PIN then the right
  one (the check happens before any touch), Escape during the touch, two keys plugged (only the
  first-listed key blinked), and killing the service mid-login (the key stopped blinking and the
  login failed cleanly).
- Fixed from live findings, each reviewed:
  - Concurrent local logins queue instead of being refused.
  - card-pin is accepted by its name and parent, because its program path can't be read.
  - The PIN is checked before the touch.
  - The lock icon shows on the PIN card.
  - `[[security_key]]` blocks with `on` (name, maker, model, serial) are shown on the card.
  - The card shows the caller's ssh command line, cleaned and capped, for verified callers only.
  - The cards have their old colours back: ssh blue, remote approval purple, and a solid red
    `#b91c1c` box with a warning icon on root logins only.

## Not done

1. **The scoped re-review of the colour change's fix rounds 1 and 2 is still pending.** The ranges
   are `e8c178a..a42d55d` (remote-approval) and `acc06d1..6afc30a` (auth-cards). The brief and the
   report are `.superpowers/sdd/2026-11-24-seat-key-service/task-10e-brief.md` and
   `task-10e-report.md`. The screenshots are in `/mnt/scratch/omarchy-auth-prompts/seat-key-service/looks/`.
2. **The installed build is older than the branch heads.** Main runs remote-approval `0d4ea7e` and
   auth-cards `1318689`. Before installing the heads, rewrite `seat.toml`: the per-key `name` field
   was removed. Use `[[security_key]]` blocks and `on = "<name>"`, as in
   `/mnt/work/worktrees/remote-approval/seat-key-service/examples/seat.toml`. Then install with
   `target/release/remote-approval-install install --role seat --cards-plugin /mnt/work/worktrees/auth-cards/pin-mode/plugin`
   and run `doctor --role seat`. Restart the shell for the plugin change (see Setup & warnings).
3. **Live tests still to run on main:**
   - the retry after the kill test, which is a normal touch login;
   - a remote approval from the Legion. The Legion's target probably trusts only `ntw-nfc-a`'s
     approval key, so check the Legion's trusted list first.
   - once installed: the new colours, the key name on the card, and the command line on the card.
4. **L5 and L6 from the ledger, not yet fixed:**
   - **L5:** a background reconnect, herdr-ssh-keeper using BatchMode, pops a string of cards.
     After the owner's Escape, the same ssh connection asks with the next key and gets a new card.
     Proposed fix: after a Cancel, refuse later requests on that agent connection without a card.
   - **L6 (suspected):** the probe cache is keyed by hidraw path, so a replug onto the same path may
     reuse a stale result. Check it in `crates/seat-agent-proxy/src/keyops.rs`.
5. **Then the rest of Task 10:**
   - Switch the Asus and the basement on main one host at a time. The basement's root keys are
     `id_ed25519_sk_root-basement_ntw-nfc-a` and `_ntw-nano-c`, which were the old `yk2` and `yk1`.
   - Do the same list on the Legion (step 7).
   - Record findings in `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md` and
     mark the spec `Status: built` (step 8).
   - Update the YubiKey names and serials in
     `/mnt/work/projects/machine-configuration-omarchy-main/hardware/hardware-inventory.md`.
6. Before finishing: send the owner the full rulings list and the deferred minors, both from the
   ledger, then run finishing-a-development-branch. Delete the SDD workspace only after the plan is
   complete.

## Retired with this handoff

These four handoffs were about the old system, which the seat key service replaces and the spec
freezes until it retires. The owner asked to clean them up. What each left open:

- `unified-ssh-touch` (2026-11-14): the root seat service install decision and one attended
  diagnostics test.
- `seat-key-choice` (2026-11-15): the five-second admission change had two `test_seat_supervisor`
  failures (`124` instead of `3`), never explained, and was never installed.
- `touch-only-root-approval` (2026-11-19): the proof branch `plan/approval-verification` needed its
  gates run. It is now merged into master.
- `touch-only-rollout` (2026-11-22): two live approval paths failed on the old system (touch approval
  and the borrowed SSH refusal), not diagnosed.

## Setup & warnings

- **Restart herdr's reconnect helper when testing ends:** `systemctl --user start herdr-ssh-keeper`.
  It is stopped, by agreement, so it doesn't pop cards during tests.
- Hyprland crashed at 08:33 (a Hyprland 0.56.2 floating-layout bug when a Chromium window opened) and
  runs in safe mode. Logging out and back in gives a normal session.
- Restart the shell as `env -u HYPRLAND_INSTANCE_SIGNATURE omarchy-restart-shell`, then confirm a
  new `quickshell` pid. A stale signature killed the shell without relaunching it this session.
- Follow the security-keys skill. Never run a libfido2 tool while a `pkexec` may be waiting. Check
  `pgrep -a pkexec` and `auth-turn list` before each hardware step.
- Put the test instruction in the ssh command, for example `echo PRESS-ESCAPE-DO-NOT-TOUCH`, and say
  it in chat. Never print or echo a PIN.
- Unplugged keys produce a harmless `sign_and_send_pubkey: signing failed … agent refused operation`
  line from ssh.

## Resume steps

1. Use `docgraph:pickup-handoff` for scope `seat-key-service`. Read the ledger and the security-keys
   skill.
2. Dispatch the pending scoped re-review (Not done 1). Fix anything it finds.
3. Rewrite `seat.toml` for `[[security_key]]` and `on`. Build, install, run doctor, and restart the
   shell as above.
4. With the owner at the seat, run the remaining live tests (Not done 3). Then fix L5 and check L6.
5. Continue with Not done 5 and 6.
