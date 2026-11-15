---
kind: archive
status: retired
created_at: "2026-11-15T14:43:01Z"
owner: "ntw"
branch: "fix/seat-approval-cancellation-20261115"
scope: "seat-key-choice"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice"
base_commit: "4a0d8147b454822ff32d16a73ed046e7c488b160"
supersedes: "2026-11-15-133526-seat-key-choice-live-rejected-restored.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-15"
last_verified: "2026-11-15"
---

# Seat key choice installed on three hosts; final live checks pending

> **Retired — superseded by `docs/handoff/2026-11-15-184229-seat-key-choice-diagnostics-installed.md`.**

## Goal

Finish the authorized Phase 1 installation with `seat_key_choice` off. Keep Asus
on the old runtime until its compatibility check. Physical key-choice tests come
before enabling a route.

## Done

- Local master and this worktree reached `4a0d814`. Source was not pushed. The
  diagnostic change logs only reply type, process start and exit status. It changes
  no approval behavior and logs no PIN, frame or request identity.
- Lint, type checks, 4,855 Python tests, JavaScript, shell and 21 Qt checks passed.
  There were 192 skips and five existing warnings. Code review had no actionable
  findings. Root bytes are unchanged from the reviewed `7a97e2e` candidate.
- Root and user release `4a0d814` are installed on main, Legion and basement.
  File and loaded-binary hashes match; user drift is empty. Both graphical shells
  answer `ok`. All three enrolled keys and policy generations are preserved:
  main 4, Legion 3, basement 2, Asus 2. Key choice was never enabled.
- A fresh approval passed with diagnostic user code and baseline root code at
  14:09:17 UTC. Main's new seat service then approved a command on basement's old
  target runtime at 14:15:39 UTC. Both commands exited 0; PIN reply delivery exited 0.
- After the target updates, paired routes opened and closed on basement and Legion
  without submitting commands. The preparation path is currently available.

## Not done

- Final live checks against both fully updated targets await the owner at main.
  The last traced card expired without a PIN reply. A screen-presence question is
  pending; do not keep opening unattended cards.
- Asus compatibility, its installation and physical V4 checks remain pending.
  The earlier stalled-touch cause is unproved; the logging is not a claimed fix.

## Failed approaches

- The earlier `7a97e2e` attempt was rolled back after an unknown approval outcome.
  A baseline retry also returned unknown after the owner entered a PIN and touched.
  The prior handoff records that failure and the successful cold recovery.
- Some later requests were refused before a card opened. A target trace located
  this at source-control acquisition. Paired-route checks subsequently passed;
  the cause of the earlier refusals is not proved.
- The read-only executable inspector refuses `/usr/bin/python3`, a symlink, and
  accepts `/usr/bin/python3.14`. This does not explain the separate acquisition refusal.
- Unknown requests were not replayed and no outcome or counter was reset.

## Decisions

- Preserve cancellation guards. Keep the feature off until compatibility and
  physical checks pass. Use fresh, separately labelled harmless checks.
- Current rollout capsules contain the corrected rollback, which runs lifecycle
  quiesce before replacement. The old `7a97e2e` capsules contain a deficient rollback;
  those are historical evidence, not recovery scripts for the current rollout.

## Current state

- The worktree is clean at the code commit before this handoff. Main's checkout
  retains its three pre-existing SSH edits, binary diff SHA-256
  `84bfd719b827882740f150e11dcbad1000275c34fb28faf3f56c56ab1e1ed143`.
- Evidence and exact current hashes are in
  `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-rollout-4a0d814/rollout-result.json`.
  The same directory holds capsules, install logs, loaded-hash checks and route checks.
- Root backups and the corrected rollback are on each updated host under
  `/var/lib/omarchy-privilege-staging/manual-rollout-4a0d814/`.
- The clean baseline user recovery checkout is
  `/mnt/scratch/omarchy-auth-prompts/seat-key-choice-cancellation-fix-20261115/baseline-source-b98bb3b`.
  Default user rollback could select the rejected intermediate release, so recovery
  preparation retained this direct baseline source instead.

## Pointers

- `docs/context/current-state.md`
- `docs/plans/2026-11-14-key-choice-phase-1.md`
- `docs/_archive/handoff/2026-11-15-133526-seat-key-choice-live-rejected-restored.md`
- `ssh-askpass/privilege-plugin/shell.qml`
- `lib/privilege_ssh_client.py`
- `lib/privilege_ssh_session.py`

## Resume steps

1. Read the owner's screen-presence answer. The prior retry confirmed PIN entry
   followed by touch; the last traced card received no PIN. Keep these distinct.
2. With the owner ready, run one fresh harmless approval to each fully updated
   target and capture exit status and reply-helper diagnostics. Do not replay an
   unknown request. Preparation can be checked without submitting a command.
3. If preparation refuses again, inspect source acquisition and existing route
   state before any retry. Preserve unknown outcomes and ownership boundaries.
4. Complete Asus compatibility and the planned physical V4 cases before enabling
   any route. No reboot is authorized. Root commands still use `pkexec-queued`;
   launch it through the desktop user manager from this SSH-backed agent session.
