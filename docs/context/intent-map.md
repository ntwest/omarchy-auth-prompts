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
| Local card check on the laptops | Release `323aa3d` runs on all four machines (5 December). A labelled local `pkexec` card on Legion's and Asus's own screens has not been checked. | [Current state](current-state.md) |
| Locked-host seat approval live check | Merged on `master` (`10f1a23`). Step 5 live checks on a locked host and the `remote-approval` `docs/architecture.md` note remain open. | [Locked-host plan](../plans/2026-12-02-locked-host-seat-approval.md) |
| Dead delegated-card prune | Legacy broker jobs are gone, leaving unreachable delegated-card code in `ssh-askpass` and `authprompts/turns`. | [ssh-askpass/README.md](../../ssh-askpass/README.md), [Open items](../open-items.md) |
| Sprawl baseline for `authprompts/` | Package split merged (`1fc1b5f`). 48 allowed cross-module imports need owner acceptance into the sprawl baseline. | [lib package plan](../_archive/plans/2026-12-01-lib-package.md) |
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
| Boot unlock (M4) | Phases 1A to 5. Only phase 0 is done; no boot code exists. The 25 October draft adds a 10-second USB-first stage and three PIN policies that the M4 design lacks; fold them in when the track opens. Main's USB key is enrolled but main has not been reboot-tested with the rebuilt image (machine-configuration owns that check). The LUKS rules stand for any boot work: no `rd.luks.*`, never wipe slot 0 or the password slot, never `--wipe-slot=fido2`. Planned shape: [boot unlock](../architecture/boot-unlock.md). | [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md), [M4 plan](../plans/2026-10-10-m4-boot-unlock.md), [LUKS overview](../../plans/luks.md), [25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md) |
| Manual USB reset | Check the physical voltage cutoff, and whether a reset recovers a wedged applet. | [Local authentication architecture](../architecture/local-authentication.md) |
| Upstream and distribution | Decide whether to send the Quickshell report; upstream PR #800 and issue #1016 now exist. Recheck the lock-asymmetry draft against current versions and try the second key. Prototype the interrupted `pam-u2f` wait, and propose `pamu2fcfg --device=PATH`. Send, or decide not to send, the locked-and-remote report to Omarchy; offer the Quickshell queue-until-unlock idea; test `systemd-run --user pkexec` over SSH while locked. Decide whether to finish the root-owned dialog patch and pacman hook. | [Quickshell report](../../handoffs/quickshell-polkit-queue-upstream-report.md), [lock asymmetry](../../plans/upstream-lock-asymmetry.md), [pam-u2f](../../plans/pam-u2f.md), [locked and remote](../../plans/security-locked-and-remote.md) |
| Any FIDO2 key | Identify keys by credential, not YubiKey model or serial. Phase 1 was built in the broker removed in `9955e36`, so nothing of it remains here. Touch-to-choose with two keys plugged in, a silent login probe without opening a key, and dropping YubiKey serials are not built; remote-approval's seat key lists now cover key choice for seats. The superseded design is archived. | [Vendor-neutral key identification design](../_archive/retired-privilege-20261201/specs/2026-11-14-vendor-neutral-key-identification-design.md) |
| Contention watch | `fido-contention-watch` runs nowhere since 5 December. Decide whether to port it to the user release or drop it. Investigate the third-helper anomaly seen during the Quickshell patch work. | [Device contention](../../plans/device-contention.md) |

The wording for a key timeout and for a second key's PIN needs a confirmed requirement before it
blocks delivery.

## Needs owner decision

- **`hold:update`:** run `rollout test` on main to resume nightly updates (retirement plan step 6).
- **Asus to basement root route:** decide whether Asus's seat should have a `root-basement` route at
  all.
- **`desktop-ssh` installer:** when to run `install-desktop-ssh.sh` on each host to remove the old
  PATH helper and dangling `~/.local/bin/ssh` link.
- **Main's seat card link:** repoint `remote-approval-install`'s `--cards-plugin` on main from the
  live `/mnt/work/projects/auth-cards/plugin` checkout to a clean worktree or fixed export.
- **PIN once per boot:** whether a successful disk PIN also satisfies that boot's first screen-key PIN (the 25 October draft's middle policy).
- **Companion packaging spec:** abandoned because it assumed the removed seat signer; decide whether to delete the `auth-plugin-spec` and `unlock-ux-plan` worktrees and branches.
- **Older policy choices:** what to do with the private lock-screen finding; remote-session PAM
  policy; the final profile and PIN policy; restoring `system-auth`; and the second-key PIN
  placeholder.

## Documentation governance

The [Agent Practice Docs configuration](../../agent-practice-docs.toml) indexes root Markdown and
documents under `docs/` outside the archive. Root-level `plans/` and `machines/` remain available by
direct link. Run `just docs-check` to verify the index with the touched-document metadata rule
active.

Checked 2026-12-05 after the architecture migration: broker-era specs, plans, proofs and pictures
moved to `docs/_archive/retired-privilege-20261201/`, and implemented plans promoted into
`docs/architecture/`.
