---
kind: archive
status: retired
created_at: "2026-11-15T18:42:29Z"
owner: "ntw"
branch: "fix/seat-approval-cancellation-20261115"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "1343a9fdb42612b3ee435f499890a9b04ea3b158"
supersedes: "2026-11-15-144301-seat-key-choice-installed-final-checks-pending.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-15"
last_verified: "2026-11-15"
---

# Detailed cancellation logs installed; fresh two-key check passed

> **Retired — superseded by `docs/handoff/2026-11-15-193431-seat-key-choice-all-hosts-installed.md`.**

## Goal

Use the new logs to explain intermittent cancellation before PIN acceptance.
Keep key choice off until compatibility and physical checks pass.

## Done

- Main's root runtime is `1343a9f`; its user release remains `4a0d814`.
  Legion and basement remain on root and user `4a0d814`; Asus remains `b98bb3b`.
- The logging patch records shell timing, admission operations, connection loss,
  explicit cancellation, expiry and helper exits. Python and inbox-controller
  logs reach the journal despite discarded stderr. It records no PIN, credential,
  message contents or request identifiers. Authentication rules did not change.
- Native format, strict build, 205 tidy inputs and 93 tests passed. The full
  application run passed 4,860 Python tests, JavaScript, shell and 21 Qt checks,
  with 192 skips and five existing warnings. After the logger-error review fix,
  lint, types and 311 scoped tests passed; focused review had no findings.
- Installation verified 42 root files and loaded broker/seat hashes. Generation 4,
  enrollment and disabled flags were preserved. User drift is empty.
- Both updated-target checks passed at 18:00:53 and 18:01:14 UTC. A fresh Legion
  check with two devices connected passed at 18:41 UTC and produced the new logs.

## Not done

The earlier cancellation remains unexplained. No cancellation failure has yet been
captured with the new logging. Asus compatibility, installation and physical V4 cases remain pending.

The passing check logged `controller_exit_failure` after `session_completed`.
This records the existing controller process exit behavior. The independently
captured command exit was 0.

## Failed approaches

An earlier two-key check lost its approval context two seconds after opening.
The owner's PIN reply arrived after cancellation; touching could not approve it.
That request ended unknown and was not replayed. Similar cancellation occurred
on the restored baseline, so two keys as the cause is unproved.

## Decisions

Keep all guards, timeouts and cleanup behavior. Preserve unknown outcomes and
counters. A successful fresh check is evidence of operation, not a claimed fix.

## Current state

Local master includes `1343a9f`; source was not pushed. Its three pre-existing SSH
edits retain diff hash `84bfd719b827882740f150e11dcbad1000275c34fb28faf3f56c56ab1e1ed143`.
Evidence is under `/mnt/scratch/omarchy-auth-prompts/seat-detailed-logging-20261115/`.
The corrected root rollback on main is
`/var/lib/omarchy-privilege-staging/manual-rollout-1343a9f/rollback.sh`.
It restores the previous `4a0d814` root runtime; no user rollback is needed.

## Pointers

- `docs/context/current-state.md`
- `docs/plans/2026-11-14-key-choice-phase-1.md`
- `docs/_archive/handoff/2026-11-15-144301-seat-key-choice-installed-final-checks-pending.md`
- `lib/privilege_safe_logging.py`
- `privilege/native/seat_admission_socket.cpp`

## Resume steps

1. Read the latest evidence and shared fact before another key operation.
2. If the owner requests another check, confirm presence and use a fresh label.
   Read `omarchy-privilege-seat.service` journal events for the cancellation source.
3. Preserve uncertain requests. Complete Asus compatibility and planned physical
   cases before enabling a route. No reboot is authorized.
