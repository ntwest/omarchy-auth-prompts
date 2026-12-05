---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-12-05
---

# Remaining authentication work

Post-retirement rollout, monitoring and cleanup are the active tracks. The
[roadmap](../../plans/README.md) sets the order and [open items](../open-items.md) tracks host
state and evidence. Plans whose work is built were retired on 2026-11-14; their open items moved
here, and the [decision log](decisions.md#2026-11-14--retired-built-specs-and-plans) names each
one. Legacy broker items retired on 2026-12-01 are archived under
`docs/_archive/retired-privilege-20261201/`.

## Legacy privilege retirement

- Done on December 1: the Asus shell routes and knowledge owner Git moved to the seat key service,
  release `5b8b864` stopped shipping the retired helpers on all four machines, and commit `9955e36`
  removed their source, labs and tests.
- Open: step 6 — monitoring in `machine-configuration` for a returning legacy unit, target trust or
  PAM drift, and a missing seat socket; lifting `hold:update` on main via a passing `rollout test`;
  and recording the final four-host release matrix. Basement remains a headless target.

[Legacy privilege retirement plan and trace](../plans/2026-11-29-legacy-privilege-retirement.md)

## Active rollout, verification and cleanup

| Need | State | Source |
| --- | --- | --- |
| Four-host rollout of `9156d53` | `omarchy-main` is at `cd78670-card-6057deb3dc02` (root `10f1a23`), Legion at `10f1a23-card-6057deb3dc02`, Asus card at `5b8b864` with no root half yet (unblocked by `08392f3`–`ab7e197`), basement at `10f1a23` with no card and September waiter still active. `master` is 3 commits ahead of `origin/master`. | [Open items](../open-items.md), [Current state](current-state.md) |
| Locked-host seat approval live check | Merged on `master` (`10f1a23`). Step 5 live checks on a locked host and the `remote-approval` `docs/architecture.md` note remain open. | [Locked-host plan](../plans/2026-12-02-locked-host-seat-approval.md) |
| Dead delegated-card prune | Legacy broker jobs are gone, leaving unreachable delegated-card code in `ssh-askpass` and `authprompts/turns`. | [ssh-askpass/README.md](../../ssh-askpass/README.md), [Open items](../open-items.md) |
| Sprawl baseline for `authprompts/` | Package split merged (`1fc1b5f`). 48 allowed cross-module imports need owner acceptance into the sprawl baseline. | [lib package plan](../plans/2026-12-01-lib-package.md) |
| 30 s touch-timeout notice | Low-priority polish: no "timed out" notice when the 30 s touch limit cancels a local polkit request. | [Open items](../open-items.md) |

## Deferred

- **Onward root execution:** the output relay for a requester distinct from the target is not built.
- **Upgrader and reinstall tools:** the owner chose manual deployment on 2026-11-04.
- **Desktop connection opener:** a requested opener for SSH connections from the desktop or Herdr is
  not built. Herdr's own reconnect behavior belongs to Herdr.
- **Older worktrees:** `auth-plugin-spec` still holds the companion spec (left off `master` on
  2026-11-25 pending rewrite), `unlock-ux-plan` holds the screen draft without the review note, and
  `build-scratch` holds uncommitted scratch work.

## Separate product tracks

| Track | Open work | Source |
| --- | --- | --- |
| SSH key mesh | Step 3 is open: main `--keys`, and the basement-to-main, laptop-to-main and laptop-to-basement keys. 0407's handle still has to be fetched on the laptop. Main's basement `Match host` lines need the new keys. Step 5, retiring the old keys, is also open. | [Mesh plan](../../plans/ssh-mesh-design.md) |
| Profiles and recovery | Choose a retry-gating option and decide whether key-only polkit stacks should exist. Decide how the key manager writes them, and run the key-only live test. | [Key-only investigation](../../plans/key-only-failures.md), [key manager](../../plans/key-manager.md), [PAM proposal](../proposals/omarchy-pam-profiles.md) |
| Lock screen | The 25 October file is a draft on `master`. It is not authority to build. When the track opens, the work is the key and PIN flow, password fallback, a shared card, and queue participation. | [Lock-screen request](../../plans/lock-screen.md), [25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md) |
| Boot unlock (M4) | Phases 1A to 5. Only phase 0 is done; no boot code exists. The 25 October draft is on `master` and is not folded into the M4 documents. | [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md), [M4 plan](../plans/2026-10-10-m4-boot-unlock.md), [LUKS overview](../../plans/luks.md), [25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md) |
| Manual USB reset | Check the physical voltage cutoff, and whether a reset recovers a wedged applet. | [Local authentication architecture](../architecture/local-authentication.md) |
| Upstream and distribution | Decide whether to send the Quickshell report; upstream PR #800 and issue #1016 now exist. Recheck the lock-asymmetry draft against current versions and try the second key. Prototype the interrupted `pam-u2f` wait. Send the locked-and-remote report. Decide whether to finish the root-owned dialog patch and pacman hook. | [Quickshell report](../../handoffs/quickshell-polkit-queue-upstream-report.md), [lock asymmetry](../../plans/upstream-lock-asymmetry.md), [pam-u2f](../../plans/pam-u2f.md), [locked and remote](../../plans/security-locked-and-remote.md) |
| Any FIDO2 key | Identify keys by credential, not YubiKey model or serial. Phase 1 is in source and unit tests (`seat_key_choice` is off). Phases 2 and 3 (touch-to-choose, silent login probe dropping YubiKey serial) are not built. The design stays a draft; physical tests with a U2F-only key and a second USB-A key remain open. | [Vendor-neutral key identification design](../specs/2026-11-14-vendor-neutral-key-identification-design.md) |
| Contention watch | Decide whether `fido-contention-watch` should be ported to main (it is being retired from basement). Investigate the third-helper anomaly seen during the Quickshell patch work. | [Device contention](../../plans/device-contention.md) |

The wording for a key timeout and for a second key's PIN needs a confirmed requirement before it
blocks delivery.

## Needs owner decision

- **Rollout, push, and `hold:update`:** when to push `9156d53`, run the four-host rollout, and run
  `rollout test` on main to resume nightly updates.
- **Asus to basement root route:** decide whether Asus's seat should have a `root-basement` route at
  all.
- **`desktop-ssh` installer:** when to run `install-desktop-ssh.sh` on each host to remove the old
  PATH helper and dangling `~/.local/bin/ssh` link.
- **`remote-approval` plans and specs in this repo:** whether to move the 22–24 November
  `remote-approval` plans and specs to `remote-approval` with link stubs here (links from sister
  repos change too).
- **Main's seat card link:** repoint `remote-approval-install`'s `--cards-plugin` on main from the
  live `/mnt/work/projects/auth-cards/plugin` checkout to a clean worktree or fixed export.
- **Unreviewed specs:** the [unified SSH touch design](../specs/2026-11-13-unified-ssh-touch-design.md),
  the [seat-signing design](../../plans/ssh-seat-signing-design.md) and the
  [reuse design](../../plans/ssh-seat-signing-reuse-design.md) have no review record; decide
  whether to retire them after the legacy broker removal.
- **Older policy choices:** what to do with the private lock-screen finding; remote-session PAM
  policy; the final profile and PIN policy; restoring `system-auth`; and the second-key PIN
  placeholder.

## Documentation governance

The [Agent Practice Docs configuration](../../agent-practice-docs.toml) indexes root Markdown and
documents under `docs/` outside the archive. Root-level `plans/` and `machines/` remain available by
direct link. Run `just docs-check` to verify the index with the touched-document metadata rule
active.

Checked 2026-12-05 after refreshing `docs/open-items.md`, `plans/README.md`,
`docs/context/current-state.md`, and `docs/context/intent-map.md`.
