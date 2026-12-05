---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-12-05
---

# Current authentication delivery state

## December 2–5: post-retirement merges and `omarchy-main` state

`master` is at `9156d53` (3 commits ahead of `origin/master` `cd78670`). Since the 1 December
legacy retirement, six feature and fix tracks merged to `master`:

- **`authprompts/` package (`1fc1b5f`, 2 Dec):** split user-side `lib/` into `authprompts`
  subpackages (`lib-base`, `lib-turns`, `lib-ssh`, `lib-polkit`, `lib-cli`) with `may_import`
  charters; root-half files stayed in place.
- **`cards-hide-again` (`a742591`, 2 Dec):** added Quickshell `0.3.2.r7` builds to
  `PATCHED_QUICKSHELL` and exempted the strict `quiet` `approve-pam` PAM lines so polkit cards hide
  behind the waiter again.
- **`locked-seat-hold` (`10f1a23`, 2 Dec):** holds a polkit request hidden for up to 30 seconds on a
  locked screen when `approve-pam` leads the stack so a remote seat can approve it.
- **`card-fixes` (`96dc7c7`, 3 Dec):** fixed the Asus self-cancel (`b610bf4`), added the 30 s touch
  countdown, host, run-as user and escaped command to the local polkit card, and split
  `SecurityKey.js`, `Companion.qml` and `AuthSettings.qml` out of `PolkitAgent.qml`.
- **`fix/local-card-visibility` (`cd78670`, 3 Dec):** shows the polkit action and key countdown on
  the compact local card.
- **`fix/asus-waiter` (`08392f3`, `ab7e197`, `9156d53`, 3 Dec):** supports checked `system-auth` PAM
  fallback (unblocking Asus's root half), rechecks `system-auth` on PAM settings changes, and rearms
  the touch countdown when PAM requests another touch.

## Installed versions (as of 2026-12-05)

- **`omarchy-main`:** user release `cd78670-card-6057deb3dc02` (card from fixed `auth-cards`
  `72ecf73` export `~/.local/share/auth-cards/72ecf73/plugin`), root half from `10f1a23`,
  `remote-approval` target `3a039c8` with `quiet`.
- **Legion:** user release `10f1a23-card-6057deb3dc02`, root half from `10f1a23`, `remote-approval`
  target `3a039c8` with `quiet`.
- **Asus:** card rolled back to `5b8b864`, no root half yet (now unblocked by `08392f3`–`ab7e197`),
  `remote-approval` target `3a039c8`.
- **Basement:** headless target only; user release `10f1a23` with no card, September
  `fido-wait-free` / `fido-contention-watch` waiter still active, `remote-approval` target not yet
  updated to `3a039c8`.
- **Enrolled keys:** all three named keys (`ntw-nfc-a` / 0406, `ntw-nano-a` / 0407, `ntw-nano-c` /
  0408) remain active. Main, Legion and Asus are approval seats; basement is a target only. See the
  [0408 enrollment record](../proof/2026-11-14-yubikey-0408-enrollment.md) for historical enrollment
  details.

## November 29–December 1: legacy broker retirement

The four live targets retired the legacy broker on November 29. On December 1, user release
`5b8b864` removed the broker, seat signer, `yk-has-cred` and `yk-ssh` from all four machines, all
seat SSH routes moved to the `remote-approval` seat key service, and commit `9955e36` removed the
legacy broker, seat signer, patched OpenSSH, QEMU lab and their tests from the source tree. Their
architecture docs moved to `docs/_archive/retired-privilege-20261201/`.

Isolated main-to-Legion Herdr attach and keeper reconnect checks passed with system OpenSSH, and
machine-configuration merged the keeper change (`12a99a8`).

- [Retirement plan and trace](../plans/2026-11-29-legacy-privilege-retirement.md)
- [Remaining retirement work](intent-map.md#legacy-privilege-retirement)

## Historical pre-retirement records

Pre-retirement broker state (including the November 16 five-second window checkpoint on `7838fd7`,
prior `1343a9f` rollout checks, and the November 21 touch-only incident) is preserved in the
archives and proof logs:

- [Archived November 15 handoff](../_archive/handoff/2026-11-15-231052-seat-key-choice-five-second-window-gx-yolo.md)
- [Archived deployment architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md)
- [Archived November 21 touch-only rollout fix plan](../_archive/retired-privilege-20261201/plans/2026-11-21-touch-only-rollout-fixes.md)
- [November 13–14 rollout proof](../proof/2026-11-13-unified-ssh-touch-rollout.md)
- [November 7 cancellation acceptance proof](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md)

## Known limits and operating constraints

- When an agent runs under Herdr, its processes descend from an SSH login, not the desktop session.
  `pkexec` then finds no graphical agent and exits 127. Running it through
  `systemd-run --user --wait --pipe` puts it in the desktop session.
- Herdr retries an unreachable saved machine about every 2 minutes 11 seconds. With `c9bcbf4` those
  retries no longer hold the queue on main. The retry pause itself belongs to Herdr.
- Manual installation, shell restart and PAM changes are separate operations. The owner rejected
  upgrader and reinstall tools on 2026-11-04.
- Do not restart the shell while a host is locked or while a `pkexec` is in flight, and warn the
  owner before any `remote-approval` seat reinstall because it closes SSH connections.

## Next work

- Roll out `9156d53` (user + `--system`) across main, Legion, Asus (with checked `system-auth`
  fallback) and basement (with card, September waiter replacement, and `remote-approval` `3a039c8`).
- Run the locked-host live checks in step 5 of
  [2026-12-02-locked-host-seat-approval.md](../plans/2026-12-02-locked-host-seat-approval.md).
- Complete step 6 of the retirement plan (monitoring, lifting `hold:update` on main, final release
  matrix).
- Prune dead delegated-card code in `ssh-askpass` and `authprompts/turns`, and accept the 48
  allowed `authprompts/` sprawl edges into the baseline.

Follow the [roadmap](../../plans/README.md), [open items](../open-items.md), and the
[intent map](intent-map.md) for detailed tracking.
