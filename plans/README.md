---
kind: plan
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-12-05
---

# Authentication delivery roadmap

The legacy privilege broker and seat signer are retired (`9955e36`, 1 December 2026). Cross-host
privilege approval and SSH seat signing now live in `remote-approval`, while `auth-cards` owns the
shared card UI and this repository owns the local turn queue, SSH askpass/gate, polkit dialog,
and PAM waiter. Current `master` is `9156d53` (3 commits ahead of `origin/master` `cd78670`).

Architecture docs own built behavior: [local authentication](../docs/architecture/local-authentication.md),
the [authentication UI](../docs/architecture/authentication-ui.md),
[three repositories](../docs/architecture/three-repositories.md), and the
[architecture overview](../docs/architecture.md). Historical broker docs live in
`docs/_archive/retired-privilege-20261201/` ([ordinary SSH](../docs/_archive/retired-privilege-20261201/architecture/ordinary-ssh.md),
[remote privilege](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege.md),
[seat signing](../docs/_archive/retired-privilege-20261201/architecture/seat-signing.md),
[deployment](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md)).
The [current state](../docs/context/current-state.md) is the short operational summary.
[Open items](../docs/open-items.md) and the [intent map](../docs/context/intent-map.md) track
remaining work and owner decisions.

## What is built and installed

- **Main (`omarchy-main`):** user release `cd78670-card-6057deb3dc02` (from fixed `auth-cards`
  `72ecf73` export), root half from `10f1a23`, `remote-approval` target `3a039c8` with `quiet`.
- **Legion:** user release `10f1a23-card-6057deb3dc02`, root half from `10f1a23`, `remote-approval`
  target `3a039c8` with `quiet`.
- **Asus:** card rolled back to `5b8b864`, no root half yet (unblocked by `08392f3`–`ab7e197` on
  `master`), `remote-approval` target `3a039c8`.
- **Basement:** headless target only; user release `10f1a23` without a card, September waiter still
  active, `remote-approval` target not yet updated to `3a039c8`.

| Area | State on `master` (`9156d53`) | Open |
| --- | --- | --- |
| Local queue, SSH gate and polkit | `authprompts/` package (`1fc1b5f`), card hiding with `approve-pam` (`a742591`), locked-host hold (`10f1a23`), local card details and 30 s countdown (`96dc7c7`, `cd78670`), checked `system-auth` PAM fallback and touch-countdown rearm (`08392f3`–`9156d53`). | Roll out `9156d53` across all four hosts; run locked-host live checks; accept 48 sprawl `edges` baseline entries. |
| Legacy retirement | Steps 1–5 complete: broker, seat signer, patched OpenSSH and QEMU lab removed from live hosts and source (`9955e36`). | Step 6: monitoring, lifting `hold:update`, and final release matrix. |
| Delegated-card remnants | Legacy broker jobs are gone, leaving unreachable delegated-card code in `ssh-askpass` and `authprompts/turns`. | Prune dead delegated-card code and tests. |
| Remote approval and seat keys | Owned by `remote-approval` (`3a039c8`) with `auth-cards` (`72ecf73`). | Update basement target to `3a039c8`; move `remote-approval` plans/specs out of this repo after owner approval. |

## 1. Roll out `9156d53` across all four hosts

Install user and `--system` releases when the owner is at a machine (each shell restart and root
dialog requires an interactive touch):

- **Main and Legion:** update to `9156d53` (user + `--system` where root-half files changed) and
  verify the compact local card, countdown rearm, and clean `install.py install --system --check`.
- **Asus:** install `9156d53` user release (includes the self-cancel fix `b610bf4`) and `--system`
  root half (unblocked by checked `system-auth` PAM fallback in `08392f3`–`ab7e197`).
- **Basement:** install `9156d53` with `--auth-card` from main's `72ecf73` export, replace the
  September `fido-wait-free` / `fido-contention-watch` waiter over `ssh -tt` from main, and install
  `remote-approval` `3a039c8` `--role target` with `quiet`.
- **Locked-host live check:** run the two live checks in step 5 of the
  [locked-host seat approval plan](../docs/plans/2026-12-02-locked-host-seat-approval.md) and note
  the behavior in `remote-approval`'s `docs/architecture.md`.

## 2. Close retirement Step 6 (monitoring and final matrix)

Finish step 6 of the [retirement plan](../docs/plans/2026-11-29-legacy-privilege-retirement.md):

- Add monitoring in `machine-configuration` for a returning retired unit, target trust or PAM
  drift, and a missing seat socket.
- Run a passing `rollout test` on main to lift `hold:update` and resume nightly updates.
- Record the final four-host release matrix after item 1 completes.
- Owner decisions: whether Asus needs a `root-basement` route, and when to run
  `install-desktop-ssh.sh` on each host.

## 3. Clean up dead delegated-card code and sprawl baseline

- Remove unreachable delegated-card code and tests from `ssh-askpass` and `authprompts/turns`.
- Accept the 48 allowed cross-module `authprompts/` imports into the sprawl baseline (owner step).
- Optional polish: add a "timed out" notice when the 30 s touch limit cancels a local polkit
  request.

## Separate and deferred tracks

These do not block the rollout and cleanup work above.

- **Boot unlock (M4):** only phase 0 is done and no boot code exists. See the [LUKS overview](luks.md),
  the [M4 design](../docs/specs/2026-10-09-m4-boot-unlock-design.md) and the
  [M4 plan](../docs/plans/2026-10-10-m4-boot-unlock.md). The
  [25 October draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md) adds a 10-second USB-first
  stage and three key policies; it remains a draft on `master` and is not folded into the M4 docs.
- **Lock screen:** the [lock-screen request](lock-screen.md) is a proposal with no design. The
  [25 October screen and boot draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md) remains a
  draft; see the [18 November replan](2026-11-18-leftover-tracks.md).
- **Vendor-neutral key identification (phases 2–3):** phase 1 (membership replaces equality) is in
  source and unit tests, with `seat_key_choice` off; phases 2 and 3 (touch-to-choose and silent
  login probe) are not built. See the
  [vendor-neutral key identification design](../docs/specs/2026-11-14-vendor-neutral-key-identification-design.md).
- **PAM profiles and key management:** decide retry gating and key-only polkit stacks in the
  [key-only investigation](key-only-failures.md). Settle the [key-manager](key-manager.md) questions
  and the [PAM profile proposal](../docs/proposals/omarchy-pam-profiles.md).
- **SSH key mesh:** finish steps 3 and 5 of the [mesh plan](ssh-mesh-design.md).
- **Manual USB reset proof:** check the physical voltage cutoff and whether a reset recovers a
  wedged applet (see [local authentication](../docs/architecture/local-authentication.md)).
- **Upstream reports:** the [Quickshell report](../handoffs/quickshell-polkit-queue-upstream-report.md),
  the [lock-asymmetry draft](upstream-lock-asymmetry.md), the [pam-u2f ideas](pam-u2f.md) and the
  [locked and remote report](security-locked-and-remote.md) are unsent.
- **Handoff pictures and companion packaging:** the [handoff pictures](../docs/diagrams/README.md)
  are on `master`. The companion spec on `auth-plugin-spec` stayed off `master` pending rewrite.
- **Onward root execution and caller behavior:** onward root execution is deferred; reconnect and
  retry policy belongs to callers such as Herdr.

## Evidence

Historical proof records keep exact versions and results: the
[November 13–14 rollout](../docs/proof/2026-11-13-unified-ssh-touch-rollout.md), the
[November 7 cancellation acceptance](../docs/proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md),
and the [November 1 software-seat proof](../docs/_archive/retired-privilege-20261201/research/2026-11-01-direct-queued-software-seat-proof.md).
The [decision log](../docs/context/decisions.md) records why plans were retired. The
[November 6 roadmap](../docs/_archive/roadmap/2026-11-06-authentication-roadmap.md) is archived,
and the [retirement plan](../docs/plans/2026-11-29-legacy-privilege-retirement.md) holds the
broker retirement evidence.
