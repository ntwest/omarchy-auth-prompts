---
kind: plan
status: partial
owner: ntw
created: 2026-11-04
last_verified: 2026-11-06
---

# Remote privilege simplification implementation plan

The built process is now owned by the [protocol architecture](../architecture/remote-privilege.md) and [deployment architecture](../architecture/remote-privilege-deployment.md). This plan remains partial solely because its fresh Legion local password-dialog check is unverified. Use the [roadmap](../../plans/README.md) for delivery order; do not restart completed tasks or upgrader work.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task after owner review. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Approve and run a real root command on the laptop from main, then repeat it after a normal service restart without reenrollment or policy-counter repair.

**Architecture:** Keep the existing native Broker, checked SSH transport, command-specific approval, and retained command outcomes. Separate service stop/start from policy replacement. Reuse current enrollment and keys; keep policy-image replacement and upgrade coordination outside ordinary operation.

**Tech Stack:** Existing C++ services, Python CLI and packaging, systemd, Quickshell, and physical security keys. No new daemon, protocol, installer, or lab environment.

**Spec:** The owner's November 4 request to simplify the process, the constraints below, and the existing [remote privilege architecture](../architecture/remote-privilege.md). The implementation and bounded live results below now establish this operational change. The earlier [reinstall plan](2026-11-03-supervised-feature-reinstall.md) is historical input, not an instruction to create its rejected reinstall tool.

The owner approved implementation and manual deployment on November 4. The results below record that delivery.

## Agent Index

- Read when: implementing the owner's requested simplification of remote privilege operation.
- Scope: main approves commands on the laptop; preserve existing enrollment and personal keys.
- Acceptance: repeated physical-key approvals, correct output and exit status, normal restart, and usable ordinary polkit prompts.
- Status: implemented and manually deployed; the main-seat/laptop-target route with key 0407 passed bounded live acceptance.

## Global Constraints

- Work in the existing `ssh-seat-signing-design` worktree. Preserve unrelated dirty files. Never access `privilege/native/build/`; use `.privilege-build/native` for builds.
- No upgrader, reinstall tool, new coordinator, paired VM project, automatic reboot, or hardware-key reenrollment.
- Retain requester, target, command, key, expiry, root-policy, and live-process checks. SSH access alone must never grant root authority.
- Retain real execution records and output ownership. A lost connection must never trigger automatic command resubmission or a false claim that nothing ran.
- Do not reset security counters, invent receipts, bypass activation checks, or delete identities to repair a service restart.
- Keep ordinary local authentication usable. Preserve personal SSH keys, unrelated SSH masters, and unrelated PAM configuration.
- Serialize live root and key operations. Announce password or PIN prompts. Never probe hardware keys during a pending authentication.
- Keep the current reviewed policy image and its validation during this work. Removing measured-policy protection is a separate design change, not a shortcut.

## Recommended change and its limits

Routine operation has three actions: start the service, use the route, and stop the service. The supported restart command is `lifecycle.py restart`, not direct management of its internal systemd units.

That command must retain enrollment, policy bytes, and persistent security counters. It must invalidate process-bound approvals and require a fresh approval afterward.

Policy replacement remains an explicit administrative operation. Existing disable/recovery behavior can still restore ordinary authentication when needed. It must not serve as a restart helper.

This first change removes that dependency. It does not erase every counter or rewrite the native authorization model.

The alternative is to remove policy measurement and redesign authorization around a smaller broker. That is a larger security change with no demonstrated implementation advantage for getting this route working. Do not begin that rewrite here.

## Review Focus

- Restart with a pending approval: reject the old approval and accept a newly approved request. Task 1 tests this.
- Restart with a committed command: refuse replacement without killing or duplicating it. Task 1 tests this.
- Closing one command scope and opening another: discard old scope state and accept the new scope. Task 2 tests this.
- An empty inbox or idle relay: keep the valid controller available without accepting foreign callers. Task 2 tests this.
- A bad policy image or failed activation: preserve ordinary authentication and report the concrete failure. Tasks 1 and 3 test this.

## Task 1: Separate restart from policy transitions

**Files:** Modify `privilege/packaging/lifecycle.py`; test in `tests/test_privilege_lifecycle_executor.py` and `tests/test_privilege_lifecycle_recovery.py`. Inspect `privilege/native/reactivation_quiesce_main.cpp` and the existing broker/seat systemd units. Change native code only if the existing quiescer cannot supply the required result.

**Interfaces:** Add `Lifecycle.restart(self) -> int` and expose CLI operation `restart`. Return the actual active committed-job count when restart is refused; return zero only after successful activation. Reuse existing `quiesce_for_reactivation()`, activation validation, and acknowledgement interfaces. Do not call `maintenance()` or `_enter_native_maintenance()` from this operation.

- [x] Add `test_restart_preserves_policy_and_enrollment`: assert unchanged persistent epoch, root-policy bytes, enrollment, and persistent service keys before and after restart. Require fresh runtime process identities and reject stale process-bound authority.
- [x] Add `test_restart_refuses_committed_jobs`: a positive actual job count prevents service replacement and preserves command ownership. The refusal must report that requests were closed during the attempt; do not claim the service remains open.
- [x] Add `test_restart_rejects_old_approval` and `test_restart_failure_keeps_admission_closed`: old process-bound authority cannot survive; a failed activation cannot admit commands. Ordinary authentication must remain available.
- [x] Run those tests first and confirm the missing restart operation causes failure. Implement the operation using existing native settlement and verified activation at the unchanged policy epoch. Allow the current enabled installation as the restart entry state; do not merely route through validation that requires maintenance first.
- [x] Keep explicit policy maintenance and disable/recovery semantics separate. Remove any restart call sites that invoke policy maintenance. In `omarchy-privilege-broker.service` and `omarchy-privilege-seat.service`, retain closed admission at startup and the broker's `KillMode=process`. Test that a directly started broker cannot admit commands without activation. Document direct unit stop/restart as unsupported administration; this task does not attempt to prevent root from stopping an internal unit.
- [x] Run the affected lifecycle tests, project-required Python checks, and focused review. If unchanged-epoch activation requires a protocol redesign, stop and revise this plan before expanding implementation.

**Deliverable:** One explicit, tested restart operation. No direct backend calls or manual policy-record edits are required to use it.

## Task 2: Finish one request path and its cleanup

**Files:** Existing changes in `privilege/native/broker.cpp`, `privilege/native/broker_server.cpp`, and `privilege/native/seat_inbox_relay_main.cpp`; tests in `tests/native/privilege/broker_test.cpp` and `tests/native/privilege/broker_server_test.cpp`. Read `lib/privilege_interactive_runtime.py` and `lib/privilege_cli_runtime.py` for integration.

**Interfaces:** Keep existing CLI and wire formats. Preserve the distinction between an authorized empty queue and a denied caller. Closing an interactive scope must release its cached origin authorization before another scope uses that route.

- [x] Check the current source changes and build evidence before editing. Discovery reconnects, retained inbox sockets, and authorized-empty-queue handling already have fixes; retain their regression tests rather than rewriting those components.
- [x] Add a regression for two successive scopes on one route. Assert that closing the first scope removes its cached origin lease, the second scope receives fresh valid state, and the first scope's credentials remain rejected.
- [x] Validate the pending `revoke_interactive_internal()` origin-lease cleanup against that regression. Treat it as a suspected fix until the test and real first request establish the cause; do not weaken preflight authorization on a refusal.
- [x] Run strict build, formatting, lint, and the affected native tests in `.privilege-build/native`. Review the focused diff once. If Python changes become necessary, test the exact failing dispatch behavior and run the required Python checks.

**Deliverable:** Repeated requests work without stale scope state; idle waiting does not kill a valid controller.

## Task 3: Verify the authentication boundary and deploy manually

**Files:** Existing `privilege/packaging/prepare-policy.py` correction and `tests/test_privilege_prepare_policy.py`; deployment record under private `.privilege-build/manual-reinstall-20261103/`. No installer code.

**Interfaces:** Consume reviewed artifacts from Tasks 1 and 2. Record exact installed hashes and each machine's actual state. Use the Task 1 restart operation instead of inline Python backend calls or maintenance-counter changes.

- [x] Verify the policy-preparation regression preserves the copied actions directory's mode and group. Check readability in the built image, not just the staging tree. Retain the existing permissions fix.
- [x] Inspect both installed machines read-only before writing. Earlier context records predate repairs; do not infer the current route or machine roles from the old plan. Confirm main is the approval seat and the laptop is the command target.
- [x] Record a working local authentication check before deployment. Keep one authenticated administrative recovery channel open. Install only changed, reviewed files through a supervised manual phase; preserve the previous artifact hashes and copies.
- [x] Restart through Task 1. Verify unchanged enrollment, identities, policy epoch, and policy bytes, plus successful activation. Check that polkit still lists its expected actions and that an ordinary password request works.
- [x] If deployment fails, leave remote command admission closed and restore the prior reviewed artifacts when compatible. If ordinary authentication is affected, use the existing recovery channel to restore it first. Do not repair counters or initiate another fresh enrollment.

**Deliverable:** Both participants run the intended artifacts, and ordinary local authentication still works.

## Task 4: Prove the user process and document it

**Files:** Update `docs/architecture/remote-privilege.md` and the relevant authored context after acceptance. Record results and artifact hashes in the private deployment record. Do not migrate unproved behavior into architecture as completed work.

**Interfaces:** Use the ordinary installed CLI, selected key `0407`, main approval screen, and laptop target. Diagnostic wrappers and administrative root SSH are not acceptance substitutes.

- [x] Open the existing enrolled route with `privilege-seat open --on laptop --key 0407 --ttl 300s`. Run `privilege-seat run --on laptop -- /usr/bin/id -u`; approve through the actual PIN/touch prompt on main. Require output `0` and exit status zero.
- [x] Run a second fresh command on the same route and require a fresh correct approval. Run `/usr/bin/bash -c 'exit 1'` and require exit status one. Cancel a separate pending request and verify it never executes.
- [x] Close and reopen the route, then approve another command. Restart the service through Task 1, explicitly reopen the route, and repeat the command without reenrollment or counter edits.
- [x] While a harmless committed command is running, attempt the controlled restart. Require refusal until the command finishes; verify its original output and status remain attached to its original caller.
- [ ] Close the feature route and confirm ordinary local authentication on both participants. The route is closed and main passed; the laptop desktop password check remains open. Record every failed attempt as failed; never automatically retry an uncertain command.
- [x] Write the short operating procedure: how to start/restart, open, run, close, inspect a concrete failure, and disable for recovery. State that policy replacement is a separate operation. Remove upgrade machinery from the documented normal path; defer wholesale source deletion.

**Done means:** Real physical-key approvals work repeatedly, output and exit status are correct, restart needs no policy repair, and ordinary authentication remains usable. Until then, report the exact failing step rather than adding another installation subsystem.

## November 4 execution results

Normal installed CLI calls established repeated physical-key approvals. They used no diagnostic wrappers or root SSH as execution substitutes. `id -u` returned `0` with exit zero. `/usr/bin/bash -c 'exit 1'` returned one. Cancelling the separate printf request produced no output; native outcome `d875a03f75374ef62db8534cd04aef9b` records cancellation.

Close/reopen worked. The final busy test observed the real root sleep and returned `{"active_committed_jobs":1,"restarted":false}` with restart exit one. It preserved the original sleep caller through exit zero. Idle restart then succeeded on both machines. A newly opened route ran `id -u` successfully afterward. The test route is closed.

Main's ordinary password request passed before deployment and after the final restart. Polkit enumerates 301 actions on main and 295 on the laptop. A fresh ordinary local password dialog on the laptop remains untested. The accepted scope does not include other physical-key routes, onward, crash/reboot, or full rollback acceptance.

The final Python project gate passed. The most recent full suite passed 4,384 tests with 171 skips, plus JavaScript and shell checks. After the final restart-helper correction, all 71 affected lifecycle tests passed. Strict native build, formatting, clang-tidy, and all 92 native tests passed. Focused reviews found no remaining actionable findings.

Earlier failures remain failures. The first busy-restart attempt preserved the root child but lost the caller's scope. A later attempt refused the unlisted helper flag before reaching the native check. Both were corrected and retested. The `/usr/bin/sh` symlink inspection refused before execution; it was not weakened. No uncertain command was replayed.

Both machines run user release `20261104-privilege-c26b1cc701be`, manifest SHA256 `6927d12af719d5d95aaafe088160df20a9f64eeb1132690011fe0df155604a94`. Installed native and root helper SHA256 values are:

| Artifact | SHA256 |
| --- | --- |
| Broker | `c9fc995888797a62a86541821c9f1137eef2c5c38d1c35b34c79f2e23d7ac88b` |
| Reactivation quiescer | `5d79374090cbc1e81d8270ca468718a3f6002dd7cdabf42dd8d77157dbbe513c` |
| Lifecycle helper | `2e023a58a7a567579b3f0f1889418e6038d5852815a425594437c1347a83473b` |
| Seat service | `14775f661f540a591d718719016aaf3e782e0f148a958dd0aa9430ea151f1ae9` |
| Inbox controller | `85e06900aa1e4ca72055815d7845b9bc12f3e27c347e4c56b6e372bda59bbf6f` |
| Inbox relay | `1f6c13811cf7aeabe6a426a7b4b69777ce440c0a5fc6b36de5ffe9aa69ed5124` |

Each machine's policy, public enrollment, epoch file, and policy image still match the recorded pre-change hashes. Epoch remains 1. Root backups are under `/var/lib/omarchy-privilege-staging/simplification-20261104/`; the worktree execution ledger is `.superpowers/sdd/2026-11-04-remote-privilege-simplification/progress.md`. The architecture now owns the normal operating procedure. Upgrade source deletion and the broader acceptance matrix are deferred.
