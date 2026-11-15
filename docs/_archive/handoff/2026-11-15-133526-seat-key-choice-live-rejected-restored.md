---
kind: archive
status: retired
created_at: "2026-11-15T13:35:26Z"
owner: "ntw"
branch: "fix/seat-approval-cancellation-20261115"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "7a97e2ecebf38e9a09b6ab5a144f3d5131e66656"
supersedes: "2026-11-15-005443-key-choice-phase-1-tasks-1-13-done.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-15"
last_verified: "2026-11-15"
---

# Seat key choice: live acceptance failed; previous runtime restored

> **Retired — superseded by `docs/handoff/2026-11-15-144301-seat-key-choice-installed-final-checks-pending.md`.**

## Goal

Finish installing Phase 1 seat key choice after its merge. Keep the per-route
`seat_key_choice` flag off until compatibility and physical checks pass.

## Done

- Task 14 and merge checks passed. Local master is merge commit `7a97e2e`, with
  feature parent `629511b` and first parent `3153323`. Nothing was pushed.
- The owner authorized installation with “go” and confirmed presence at main's
  screen. Root and user release `7a97e2e` were installed on basement, Legion and
  main. Asus stayed unchanged for the planned compatibility check.
- All three installations passed file hashes, loaded broker checks and enrollment
  preservation. The two graphical seats restarted and answered shell health checks.
- Live approval then failed. The release was rejected and all three machines were
  restored to user release `b98bb3b` and the previous root runtime. Installed-file
  drift is empty. Main's recovery script verified the old loaded hashes. Main's
  broker and seat, Legion's broker and seat, and basement's broker are active.
  Legion and basement also match the old loaded hashes. Both graphical shells answer `ok`.
- All three enrolled keys remain intact. Policy generations remain main 4,
  Legion 3, basement 2 and Asus 2. Key choice was never enabled.

## Not done

- No source fix is justified yet. The same guard exists in `b98bb3b`; it is not
  proved that key-choice source changes caused this failure.
- The owner reported that the purple card asked for a touch but touching did
  nothing. A text question is pending: did the owner enter a PIN first, or did
  the card go straight to touch? No more live key prompts were promised until
  the cancellation is understood.
- A corrected release, live acceptance, Asus compatibility and feature enablement
  remain pending. Do not describe `7a97e2e` as ready to install.

## Failed approaches

- Main-to-basement approval opened its card at 08:08:42 EST. At 08:08:44 the seat
  logged stages 19, 18 and 13 with error 4, meaning cancellation before hardware
  signing. The card had shown about 111 seconds remaining.
- The command ended with an unknown outcome. A later read-only status query also
  returned unknown. Do not replay it or reset any outcome or counter. Its request
  ID is recorded in the rollout result and status log.
- The original capsule rollback omitted lifecycle quiesce. Main restored old files
  but could not rebind from enabled mode, leaving services stopped and masked.
- Corrected direct rollback restored basement and Legion. Main needed a separate
  cold recovery: acquire both rollout locks, verify old bytes and stopped units,
  securely close mode to maintenance, prove native readiness with zero committed
  jobs, quiesce, then rebind. That recovery succeeded without changing generation 4.
- The frozen capsules still contain the deficient original rollback. Never execute
  that copy again. The corrected top-level scripts are separate recovery evidence.
- C++ investigation and independent review found no actionable source defect.
  The focused controller and admission-socket tests passed, 2/2. No patch was made.

## Decisions

- Preserve cancellation guards until a test reproduces the failure. Do not weaken
  them to make a touch succeed.
- Trace root pending removal or the admission peer's disappearance. The relevant
  paths are explicit cancellation, deadline pruning and hardware-task destruction.
  A direct deadline error is `expired`; pruning can remove the pending entry first.
- For local root maintenance from this SSH-backed agent, use the desktop user
  manager to launch `pkexec-queued`. Plain agent-session pkexec cannot find the
  desktop polkit agent. Do not overlap a key login and polkit authentication.

## Current state

- The worktree is on `fix/seat-approval-cancellation-20261115`, anchored at
  `7a97e2e`. Only this handoff changes source-control state; no production patch exists.
- Main's checkout has three pre-existing SSH edits. Preserve them. Their binary
  diff SHA-256 is `84bfd719b827882740f150e11dcbad1000275c34fb28faf3f56c56ab1e1ed143`.
- Root backups on the three updated hosts remain under
  `/var/lib/omarchy-privilege-staging/manual-rollout-7a97e2e/`.
- Shared fact `auth-seat-key-choice-phase1-proof` records the rejection and recovery.
  No authentication request remained pending after restoration.

## Pointers

- `docs/plans/2026-11-14-key-choice-phase-1.md`
- `.superpowers/sdd/2026-11-14-key-choice-phase-1/progress.md`
- `privilege/native/root_seat_admission_controller.cpp`
- `privilege/native/seat_admission_socket.cpp`
- `lib/privilege_root_seat_controller.py`
- `lib/privilege_seat_admission_channel.py`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/rollout-result.json`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/failed-acceptance-services.log`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/failed-request-status.log`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/cold-recover-main-2.log`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/recover-main.sh`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-7a97e2e/capsule-main/expected-installed.sha256`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-cancellation-fix-20261115/cpp-investigation.md`
- `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-merge-20261115/SHA256SUMS`

## Resume steps

1. Read the owner's PIN-flow reply if available. Keep the restored runtime while
   gathering evidence. Check screen presence before any remotely launched dialog.
2. Trace cancellation and admission-peer lifetime with bounded diagnostics that
   never log a PIN. Any fresh harmless check must be a separate request, never a
   replay of the unknown command. Explain why another key prompt is needed.
3. Reproduce the cause in software before changing approval behavior. Use the
   native project's declared C++ gate and scoped tests, then the required broader
   checks and review before merging a fix. Previous merge checks need not be
   repeated without a source change or a new concern.
4. Build a new release from a clean commit. Prepare and review usable rollback
   scripts before another installation. Preserve main's existing SSH edits, keep
   the flag off, and retain Asus for the compatibility check.
