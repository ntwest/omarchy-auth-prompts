---
kind: archive
status: retired
created_at: "2026-11-14T03:46:35Z"
owner: "ntw"
branch: "fix/unify-ordinary-ssh-touch"
scope: "unified-ssh-touch"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/unify-ordinary-ssh-touch"
base_commit: "d83d4ced09324c2131ce1b90aed50bc3260e231e"
handoff_reason: "agent_switch"
host: "codex"
created: "2026-11-14"
last_verified: "2026-11-14"
---

> **Retired — superseded by `docs/handoff/2026-11-14-042039-unified-ssh-card-diagnostics.md`.**

## Goal

Finish ordinary touch-only SSH with remote root approval on the same persistent connection. The user approved implementation and installation on all four machines. The software is installed, but the remote approval card still does not appear. Do not call the task complete.

The user requested a fresh `cl-yolo` session to finish and is going to bed. Continue software investigation, fixes and checks unattended. Do not open further physical approval dialogs or start a fresh hardware-key SSH login tonight. Stage any change needing physical approval for the owner's return. Never supply a PIN or approve for the owner.

## Done

- Ordinary SSH now uses configured login identity and connection sharing instead of forcing the PIN-required root signing identity. A unique reverse forwarding carries session control. Root requests borrow the actual ordinary master, with bounded transport records and no SSH authentication during root execution.
- User release `cf2c66b` and the final root payload are installed on main, Legion, basement and Asus. All user manifests showed no drift. All 42 root artifact hashes and loaded service hashes verified. Main, Legion and Asus are seats; basement is target only.
- Policy generations are main 4, Legion 3, basement 2 and Asus 2. The final root installation synchronized remote target floors. Main and Asus each raised two inbox entries.
- Configuration commit `56b3b2b` is merged and installed on all four machines. Desktop SSH chooses the installed integration. The Bash initializer selects a directory containing only the SSH launcher before the noninteractive early return. Existing shells need a new shell.
- Fixed the borrowed lifetime at 600 seconds. Fixed intermediate runtime directory creation, which otherwise produced a 0755 `m` directory rejected by native validation. Fixed cleanup after proved-refused route opens, retaining uncertain outcomes.
- Fixed native socket identity verification. OpenSSH binds a temporary path and publishes a hard link; the kernel retains the temporary name. The verifier now uses Linux socket diagnostics to match filesystem inode and mount device, and requires the actual master to hold the listener. PID/start, UID, executable digest, fixed no-authentication control check and other enrollment checks remain.
- Actual borrowed-master native record/process validation passed against the surviving main-to-basement master.
- Commit `d83d4ce` adds bounded diagnostic output to `run_ssh_root`; it previously discarded the interactive response diagnostic. It preserves exit status even when stderr is closed. This commit is reviewed and tested but NOT installed.
- A runtime permission defect was proved on basement: its `pkexec.lock` was mode 0644, while `acquire_authentication_turn_lock` requires 0600. An operator chmod to 0600, preserving its inode, moved the test past target readiness into main's admission/signing path.
- A read-only root probe on main proved the native desktop lookup and both lock probes succeed. Its final state is unlocked. The owner approved that diagnostic; it exited zero. There is no outstanding physical approval request at handoff.

## Not yet done

1. Find why the signed card handoff fails. After correcting the target lock mode, main logged `seat-hardware stage=13 error=4 exit=0`. Stage 13 is `RootSeatAdmissionController::claim_pin`; error 4 is cancelled. No card was observed.
2. Fix persistent lock creation in `bin/pkexec-queued`. Its local path opens the lock under the caller's ordinary umask, creating 0644. Do not replace a live lock inode. Preserve the command's original umask. Add regression coverage for creation under umask 022 and legacy mode repair. No source Bash fix has been made yet.
3. Check and correct the same runtime lock metadata on the other machines without replacing lock files. Main was last observed at 0644. Basement is now 0600. Legion and Asus were not checked for this defect.
4. Install the diagnostic commit and final fixes from a clean committed tree. Root components remain from `cf2c66b`; a user-only diagnostic update does not require replacing root binaries.
5. Prove a normal SSH root command with a visible card, a signed result and unchanged master PID. Physical completion must wait until the owner is available. Do not replay an uncertain request.
6. Finish and commit the session-owned draft docs, run docgraph, and update shared facts after verification. The facts about the earlier ordinary-SSH conflict and broken basement approval still describe old checkpoints.

## Failed approaches

- The first root test used `/usr/bin/env` to carry its approval marker. Basement's reviewed mappings allow Bash, sh, id, printf, sleep and true, but exclude env. That test waited and returned 74. Its requester submission remains; status recovery reported unknown. It was not replayed.
- A separate Bash test failed promptly with 74 and no diagnostic. Authenticated detached status proved it did not start. Its empty log was caused by the diagnostic-output omission fixed in `d83d4ce`.
- An in-process diagnostic around the installed helper reported `readiness`, exposing the target's 0644 lock. The temporary wrapper changed no installed module. Initial probe attempts failed Python quoting/import/session-hint checks before a root request existed. Do not repeat those construction attempts.
- After correcting that lock, another ordinary SSH test reached main's root signing path but returned 69 without showing the card. Main's journal recorded the claim-PIN cancellation.
- Do not infer that no turn was attached from a post-exit empty `auth-turn` list. Earlier diagnostics sampled after exit, and one remote listing incorrectly ran as root rather than the ordinary user.
- Native full-gate evidence was initially lost by an agent's background wrapper. A concurrent build then briefly lost an archive during linking. Serialized, foreground runs exposed and fixed strict lint findings. Only the final logged exit-zero native run is accepted evidence.
- Parallel Python tests intermittently failed `test_batch_mode_without_tty_queues_with_askpass`; that case passed immediately alone. The final complete run with one worker passed. Do not call the failed parallel run green.

## Key decisions

- Keep normal login credentials separate from root authorization. Do not force the root signing identity back into SSH or disable ordinary master reuse.
- Preserve root enrollment, both enrolled keys, PAM, signing checks, command binding, outcome stores and counters. No policy weakening, fabricated settlement, automatic command retry or history reset.
- No source push was authorized. Preserve unrelated edits in the main checkouts.
- UI/config testing must use `gui-sandbox` under the latest shared instructions. Do not start a test GUI copy in the owner's real session or inject keys there. Production acceptance is separate and requires the owner later.
- Do not restart/reboot machines. Any reboot needs a fresh explicit owner approval.

## Current state

The working branch is at `d83d4ce`; the main checkout is at `cf2c66b`. Only diagnostic Python source/test changes are in the newer commit. The main checkout still has unrelated dirty touch-only SSH configs; preserve them.

The worktree has session-owned, uncommitted changes in the deployment architecture, current-state doc, unified SSH plan/design, four machine notes, and a new rollout proof. They honestly report blocked live acceptance. The proof needs the latest lock-mode and root-probe findings added. Substantive review found no remaining issues in the prior draft. The readability editor proposed paragraph splits; those have not been applied. Do not discard these drafts.

The config repository is at `56b3b2b`. Its unrelated dirty hardware inventory and agent files were preserved. Do not sweep them into commits.

All normal SSH masters were preserved. Their last verified PIDs on main were basement 2706027, Legion 3728008 and Asus 2727155. The source uses the normal user sockets under the user's `.ssh` directory. Existing root control sockets also remain for the three remote machines. Recheck a socket with a sterile mux check before using it. Never initiate authentication as a fallback.

For remote administration, use the installed system SSH with `-F /dev/null`, the explicit existing socket via `-S`, `-oProxyCommand=/usr/bin/false`, `-oBatchMode=yes`, and `-oPubkeyAuthentication=no`. The remote control paths use host components `office-tower-omarchy`, `omarchy-legion-laptop`, and `omarchy-asus-l203m`. Their root socket names use the root account; user socket names use the ordinary account. On each remote machine the source clone is under `/tmp/auth-rollout-e943195/source` (the rollout files are copied to `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-rollout-e943195/` on main) and are at `cf2c66b`.

Each machine retains final root backups and `rollback.sh` under `/var/lib/omarchy-privilege-staging/manual-rollout-cf2c66b/`. Earlier backups remain. The candidate and transfer files remain in the worktree's `.privilege-build/rollout-cf2c66b/` and remote `/tmp/auth-rollout-cf2c66b/` (still on each remote machine). Exact hashes are in the draft proof and expected-hash files in `/tmp`.

The main root diagnostic resolved the real session, runtime, Wayland display, compositor instance and Omarchy path. Both sanitized helper probes passed. A second compositor used by another agent's GUI sandbox was correctly excluded by the existing user-unit binding and subsequently exited. Do not stop other agents' sandboxes.

Two remaining hypotheses need evidence, not blind fixes. The native admission-opening lifetime, QML verifier timeout and verifier context timeout are all 2 seconds. A reviewer identified an unordered timing budget that can retire a request before the card opens. Separately, inbox child environments omit explicit Wayland display selection, while the shell helper may recover the newest display. A nested compositor could affect that recovery. Neither hypothesis is proved as this failure's cause.

## Pointers

- `docs/proof/2026-11-13-unified-ssh-touch-rollout.md`
- `docs/specs/2026-11-13-unified-ssh-touch-design.md`
- `docs/plans/2026-11-13-unified-ssh-touch.md`
- `lib/privilege_root_seat_controller.py`
- `lib/privilege_root_seat_session.py`
- `lib/privilege_inbox_approval_entry.py`
- `lib/privilege_popup_adapter.py`
- `lib/privilege_seat_admission_channel.py`
- `lib/privilege_scoped_relay.py`
- `bin/pkexec-queued`
- `tests/test-pkexec-queued.sh`
- `ssh-askpass/privilege-plugin/shell.qml`
- `ssh-askpass/privilege-plugin/TransportModel.js`
- `privilege/native/root_seat_admission_controller.cpp`
- `privilege/native/seat_popup_service.cpp`
- `privilege/native/seat_context_socket.cpp`
- `privilege/native/seat_lock_source.cpp`
- `privilege/native/seat_inbox_runtime.cpp`
- `/tmp/seat-lock-root-diagnostic.log`
- `/tmp/seat-lock-active-session-probe.cpp`
- `/tmp/unified-ssh-native-final-gate-fix.log`
- `/tmp/unified-ssh-entry-diagnostic-full-serial-worker.log`
- `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-root-main-cf2c66b.log`
- `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-basement-cf2c66b-4.log`
- `/mnt/scratch/omarchy-auth-prompts/rollout-evidence-2026-11/auth-ordinary-root-basement-cf2c66b-diag3.log`

## Resume steps

1. Use `docgraph:pickup-handoff` for scope `unified-ssh-touch` in this worktree. Read project guidance and the security-keys skill. Inspect current status and confirm no authentication request is active before any control work.
2. Read the latest proof and diagnostic logs. Separate installed `cf2c66b` from reviewed but uninstalled `d83d4ce`. Do not repeat the full rollout or old failed root commands.
3. Finish the lock-mode source fix and its regression tests. Preserve lock inode and normal umask. Use the Bash and Python gates appropriate to the changes, with one build/test owner at a time.
4. Trace actual signed envelope delivery and verifier/context timing. Capture bounded stage/exit/timing data, not PINs or request capabilities. Check whether native or QML opening deadlines cancel before context acknowledgement. Follow GUI sandbox rules for GUI experiments.
5. Finish software fixes and reviews, then build clean versioned artifacts. Keep installed root/user versions distinct. Do not install modified modules by hand. Stage main root changes for physical approval after the owner wakes.
6. When the owner is available, verify a visible production card before asking them to approve it. Test supported reviewed commands; put the instruction in the command. Recover and settle every result before any new request. Finish docs/facts and report the exact acceptance limits.

## Setup & warnings

- Current pause is safe: the authentication queue, local `pkexec` process check and seat route list were empty when the handoff began. All known exec sessions have ended. Recheck rather than relying on old PIDs.
- Root test identifiers and authoritative outcomes are retained in the draft proof. The additional instrumented test had authenticated `not started`; the last test returned 69 after the claim-PIN cancellation. Preserve all records.
- The root desktop diagnostic session `8956` completed with exit zero. The earlier main installation session `51543` also completed with exit zero. Neither needs another approval.
- `make gate` passed for the diagnostic source. The final full `make test` with one worker exited zero: 4,712 Python tests passed, 191 skipped, five existing fork warnings, plus JavaScript/shell/20 Qt checks. It took 450.79 seconds. The native final gate exited zero with 199 tidy inputs and 92 tests. Do not rerun broad checks without a new change or unresolved concern.
- A clean release tree is needed for installation because the worktree's docs are dirty. Commit only explicit owned source paths and use a clean clone/detached worktree or the existing clean remote clone for a committed artifact. Do not stash or revert the drafts to make the tree clean.
- Root metadata and payload operations have already been reviewed and installed. The current failure is card presentation, not missing deployment. Do not claim that an installed manifest or `inbox ready` proves a card appeared.
- The handoff starts a fresh Claude session with permissions bypass explicitly requested by the owner. This does not authorize bypassing hardware approval, signing checks or outcome protections.
