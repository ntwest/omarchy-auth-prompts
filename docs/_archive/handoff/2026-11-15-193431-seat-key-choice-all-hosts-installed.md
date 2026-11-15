---
kind: archive
status: retired
created_at: "2026-11-15T19:34:31Z"
owner: "ntw"
branch: "fix/seat-approval-cancellation-20261115"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "0cd45941aec1c81d407c096b537ad0b44b32d43d"
supersedes: "2026-11-15-184229-seat-key-choice-diagnostics-installed.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-15"
last_verified: "2026-11-15"
---

# All hosts installed; Asus admission latency remains

> **Retired — superseded by `docs/handoff/2026-11-15-231052-seat-key-choice-five-second-window-gx-yolo.md`.**

## Goal

The owner requested the diagnostic release on every machine. Installation is
complete; resolve the Asus route's admission latency before claiming acceptance.

## Done

- All four machines run root and user release `1343a9f`. All user drift is empty.
  Each desktop reloaded and answered `ok`; the owner unlocked Legion and Asus first.
- Root files and active service hashes match the candidate. Three enrolled keys,
  generations main 4, Legion 3, basement 2 and Asus 2, and disabled flags are preserved.
- Asus's previous diagnostic seat binary matched its saved record. Its exact bytes
  are retained in rollback. Root rollback on each host is under
  `/var/lib/omarchy-privilege-staging/manual-rollout-1343a9f/`.

## Not done

Main-to-Asus approval is not accepted. Two fresh checks returned unknown, exit 69,
before any card opened. Target probes took 2,316 and 2,293 ms; main retired pending
begins at 2,003 and 2,036 ms under the existing two-second limit. The warm check
also exceeded it, so startup latency alone is not established.

The earlier post-card cancellation remains unexplained. It is distinct from this
pre-card expiry. Asus as an approval seat, physical V4 cases and the old-seat
compatibility negative gate remain unproved.

## Failed approaches

- Asus's first user activation refused a live older `ssh-gate`. That process exited;
  the later activation succeeded without killing it.
- A direct Asus admin login used `-F /dev/null`, bypassing turn registration and
  producing an unverified-prompt banner. Its saved server host key was still checked.
  Subsequent commands reused the connection with public-key authentication disabled.
- The two uncertain requests were not replayed or reset:
  `524e6d66ab28cbd9b10d625073108d9e` and `f093c203c705b60acbb1fa4aa3e449d5`.

## Decisions

The owner's all-host request superseded the Asus hold. Keep key choice off and
retain old runtime backups. Authentication limits and cancellation guards are unchanged.

## Current state

Code remains `1343a9f`; source was not pushed. Main's three pre-existing SSH
edits remain unchanged.
Evidence is under `/mnt/scratch/omarchy-auth-prompts/seat-detailed-all-hosts-1343a9f/`.
The prior logging gate and successful two-key check remain in
`/mnt/scratch/omarchy-auth-prompts/seat-detailed-logging-20261115/`.

## Pointers

- `docs/context/current-state.md`
- `docs/architecture/remote-privilege-deployment.md`
- `docs/plans/2026-11-14-key-choice-phase-1.md`
- `docs/_archive/handoff/2026-11-15-184229-seat-key-choice-diagnostics-installed.md`
- `privilege/native/root_seat_admission_controller.cpp`

## Resume steps

1. Read the rollout JSON and journal before changing code. Distinguish pre-card
   begin expiry from the earlier post-card cancellation.
2. Investigate probe latency and the admission-window contract. Preserve uncertain
   requests and use fresh labels for any owner-present test.
3. Follow the security-keys procedure for new SSH logins. Complete compatibility
   and physical V4 checks before enabling a route. No reboot is authorized.
