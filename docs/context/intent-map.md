---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-30
---

# Remaining authentication work

The legacy privilege retirement is the active authentication track. The [roadmap](../../plans/README.md) sets the order. Plans whose work is built were retired on 2026-11-14; their open items moved here, and the [decision log](decisions.md#2026-11-14--retired-built-specs-and-plans) names each one.

## Legacy privilege retirement

- Keep `yk-has-cred` in the release while the Asus shell routes and knowledge owner Git depend on it. Close each route by proving migration or explicitly retaining it as a compatibility route. Any route that retains a dependency keeps the helper installed.
- On Asus, confirm the intended user and key role on cold shell logins and again on reuse. Resolve the ordinary localhost identity list, the bare main address, and both basement shell aliases. Prove the configured main and Legion routes separately. The two already migrated restricted basement Git aliases have their own acceptance.
- For knowledge owner Git, authorize the exact owner destination for the three named touch keys in the seat login policies. Check the pinned host and owner authorization on a fresh read-only Git connection, then verify reuse of the dedicated 48-hour owner socket. Keep machine sync on its own identity and check the proposal-review fallback.
- Carry the main-to-Legion Herdr and keeper evidence forward from machine configuration `12a99a8`. The Herdr pane-choice collision remains open and needs a session-and-pane regression check. Preserve the rollback archives, local polkit fallback, and unrelated frozen work. Basement remains a headless target. Coordinate live key touch separately.

[Legacy privilege retirement plan and trace](../plans/2026-11-29-legacy-privilege-retirement.md)

## Ordinary SSH acceptance

This table records the November 16 state before the broker retirement. Use the retirement plan for current acceptance.

| Need | State | Source |
| --- | --- | --- |
| Asus as the approving seat | Untested. Legion passed on 2026-11-14 with key 0406. Main to basement and Legion to basement now pass. Main's user release and the other three hosts remain at their last recorded release `1343a9f`. Main's root seat was updated on 2026-11-16. | Unified SSH touch plan; [rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) |
| Asus as target | Three main-to-Asus checks on 2026-11-15 returned unknown, exit 69, before a card opened. Probes took 2,316 ms, 2,293 ms and 2,267 ms. Pending begins were retired at 2,003 ms, 2,036 ms and 2,042 ms. The 2,267 ms check is request `ecb68fc341bbf282cfeaa0374dd54378` at 22:47 UTC. A fourth check on 2026-11-16, label `APPROVE-five-second-20261116-1`, admitted a 2,306 ms probe, opened a card, and was cancelled one second later. It ended unknown, exit 69, request `6c426880fd84b3eecc7873e818f3b773`. None was replayed. | [Current state](current-state.md); [protocol architecture](../architecture/remote-privilege.md#a-begin-stays-open-for-five-seconds) |
| Key 0406 | Passed on 2026-11-14: Legion approved a root command on basement, and main on basement and Legion, with 0406 (`55f9658`, `af82215`, `9122e4b`, `74efb15`). Other routes with 0406 are untested. | [Rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) |
| Cold login then root | Untested: a fresh hardware-key SSH login followed by a root command. | Unified SSH touch plan |
| Two queued requests | The unit test passes; the live queue is untested. | Post-PIN cancellation plan |
| Disconnect, expiry, locked seat | Untested. | Post-PIN cancellation plan |
| Missing approval popup | Reported on 2026-11-07; never reproduced, cause unproved. | [Cancellation acceptance](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) |
| Cause of the November 13 failures | Unproved. The November 14 passes do not show which fault they removed. | [Rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) |

## Machine and UI checks

- The request to install root `9122e4b` and user `74efb15` is finished. Main's root seat was replaced on 2026-11-16 with the five-second window. Main's user release, and the last recorded root and user release on Legion, basement and Asus, remain `1343a9f`. Key choice is off.
- Open a fresh local password dialog on Legion. This came from the November 4 simplification plan.
- Inspect the card on basement and Asus. The `1343a9f` rollout reloaded all four desktops. Each health check returned `ok`. That check is not a visual inspection of the card.

## Failures, recovery and release

- Recover status from a replacement process. Status recovery has only run from the original process.
- Clean up a stale requester.
- Controller loss, original-requester loss, crash and reboot, and concurrent lifecycle handoffs.
- Integrated rollback, and the onboarding order for a fresh machine.
- A disposable-VM proof of the interactive scope: process tree, terminal hangup and resize, and sibling isolation. `privilege/lab/interactive_scope_suite.cpp` has the cases, but no pass on current source is recorded.
- Three code findings from the [November 3 work review](../research/2026-11-03-remote-privilege-work-review.md) remain:
  - `privilege/packaging/install-root.py` creates its staging lock with `O_EXCL`, so a crash leaves the lock behind.
  - `lib/privilege_cli_runtime.py` closes routes one at a time.
  - `privilege/lab/upgrade-pair-enrollment.py` captures stderr.

## Deferred

- **Onward root execution:** the output relay for a requester distinct from the target is not built. Only the purpose code and controller role exist. A target-local root request over ordinary SSH does not need it.
- **Upgrader and reinstall tools:** the owner chose manual deployment on 2026-11-04. The existing upgrade source stays; deleting it is deferred.
- **Desktop connection opener:** a requested opener for SSH connections from the desktop or herdr is not built. Herdr's own reconnect behavior belongs to herdr.
- **Older worktrees:** `auth-plugin-spec` still holds the companion spec. The 25 November 2026 review left that spec off master. `unlock-ux-plan` still holds the screen draft without the review note. `remote-auth-bridge` is not a current worktree.

## Separate product tracks

| Track | Open work | Source |
| --- | --- | --- |
| Delegated SSH signing | Every case in the final section of the runbook. | [Live runbook](../../plans/ssh-seat-signing-live-validation.md) |
| SSH key mesh | Step 3 is open: main `--keys`, and the basement-to-main, laptop-to-main and laptop-to-basement keys. 0407's handle still has to be fetched on the laptop. Main's basement `Match host` lines need the new keys. Step 5, retiring the old keys, is also open. | [Mesh plan](../../plans/ssh-mesh-design.md) |
| Profiles and recovery | Choose a retry-gating option and decide whether key-only polkit stacks should exist. Decide how the key manager writes them, and run the key-only live test. | [Key-only investigation](../../plans/key-only-failures.md), [key manager](../../plans/key-manager.md), [PAM proposal](../proposals/omarchy-pam-profiles.md) |
| Lock screen | The 25 October file is a draft on master. It is not authority to build. The track stays closed until ordinary SSH approval. When it opens, the work is the key and PIN flow, password fallback, a shared card, and queue participation. | [Lock-screen request](../../plans/lock-screen.md), [25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md) |
| Boot unlock (M4) | Phases 1A to 5. Only phase 0 is done; no boot code exists. The 25 October draft is on master, is not folded into the M4 documents, and waits behind ordinary SSH approval. | [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md), [M4 plan](../plans/2026-10-10-m4-boot-unlock.md), [LUKS overview](../../plans/luks.md), [25 October draft](../plans/2026-10-25-screen-and-boot-unlock.md) |
| Manual USB reset | Check the physical voltage cutoff, and whether a reset recovers a wedged applet. | [Local authentication architecture](../architecture/local-authentication.md) |
| Upstream and distribution | Decide whether to send the Quickshell report; upstream PR #800 and issue #1016 now exist. Recheck the lock-asymmetry draft against current versions and try the second key. Prototype the interrupted pam-u2f wait. Send the locked-and-remote report. Decide whether to finish the root-owned dialog patch and pacman hook. | [Quickshell report](../../handoffs/quickshell-polkit-queue-upstream-report.md), [lock asymmetry](../../plans/upstream-lock-asymmetry.md), [pam-u2f](../../plans/pam-u2f.md), [locked and remote](../../plans/security-locked-and-remote.md) |
| Any FIDO2 key | Identify keys by credential, not YubiKey model or serial. Phase 1 is in source and unit tests. In Phase 1, the seat tries the route's handles. In Phase 1, membership replaces equality. Phase 1 is not installed. `seat_key_choice` is off. Phases 2 and 3 are not built. They are touch-to-choose, and the silent login probe that drops the YubiKey serial. The design stays a draft. A 2026-11-14 review covered the previous draft. It does not cover the current text. Physical tests with a U2F-only key and a second USB-A key remain open. | [Vendor-neutral key identification design](../specs/2026-11-14-vendor-neutral-key-identification-design.md) |
| Contention watch | Decide whether `fido-contention-watch` should be ported to main. Investigate the third-helper anomaly seen during the Quickshell patch work. | [Device contention](../../plans/device-contention.md) |

The wording for a key timeout and for a second key's PIN needs a confirmed requirement before it blocks delivery.

## Needs owner decision

- **Unreviewed specs:** the [unified SSH touch design](../specs/2026-11-13-unified-ssh-touch-design.md), the [seat-signing design](../../plans/ssh-seat-signing-design.md) and the [reuse design](../../plans/ssh-seat-signing-reuse-design.md) are built but have no review record. They cannot retire until one exists. Their code reviews do not count as a review of the spec.
- **`lib/privilege_entry_runtime.py`:** it ships with 21 tests, but `privilege-seat run` does not use it. Keep it or remove it.
- **Seat selection:** ordinary SSH selects the root-enrolled source seat and its configured key. A selected remote request refuses on setup failure and never falls back. Any other behavior needs an explicit policy decision.
- **Older policy choices:** what to do with the private lock-screen finding. Also remote-session PAM policy, the final profile and PIN policy, restoring `system-auth`, and the second-key PIN placeholder.

## Documentation governance

The [Agent Practice Docs configuration](../../agent-practice-docs.toml) keeps the existing discovery scope. It indexes root Markdown and documents under `docs/` outside the archive. Root-level `plans/` and `machines/` remain available by direct link. Run `just docs-check` to check the index with the touched-document metadata rule active.

The 2026-11-14 check reported 13 stale warnings and no errors before that cleanup.

The 2026-11-16 check, before this update, reported 4 stale warnings and no errors.

Index health reported no field conflicts and no abandonment candidates.
