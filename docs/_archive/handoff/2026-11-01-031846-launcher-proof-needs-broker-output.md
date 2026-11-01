---
kind: archive
status: retired
created_at: "2026-11-01T03:18:46Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "a874dd029786bd5656c461ba3b4d9b50c2e889b1"
supersedes: "2026-10-31-203512-activation-prerequisites-integrated.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-01"
last_verified: "2026-11-01"
---

> **Retired — superseded by `docs/handoff/2026-11-01-100130-native-direct-execution-next.md`.**


# Launcher guest proof needs Broker-owned output binding

Launcher authentication-ledger hooks are committed, but successful guest settlement remains unproved. The latest guest signs successfully, then fails while duplicating an unbound stdout descriptor. Continue through the verified Broker/original-requester path before claiming execution or settlement acceptance.

## Agent Index

- Goal: Complete ordinary-SSH command approval with the original requester retaining output and a separate checked seat controller.
- State: Hooks and guarded guest probe committed; four acceptance attempts and one diagnostic guest remain failed evidence.
- Next: Compose Broker-owned queued preparation and output binding with real Launcher/polkit execution.
- Safety: No host-root, live services, physical FIDO or live SSH changed. Preserve failed evidence and unknown outcomes; never replay completed requests.

## Goal

Continue unfinished Task F in the existing delivery and native integration plans. The command requester remains the stdout/stderr recipient. Main's separate controller stays outside S2. A checked SSH transport does not approve a command.

## Done

- Integrated activation prerequisites, master cleanup correction and connection notices. Five earlier lifecycle guests passed on their exact frozen source; their evidence remains separate.
- Committed production authentication-ledger hooks at `3fb0689`. Prepared precedes challenge exposure; authenticating precedes polkit registration; only confirmed receipts or verified identity refusals settle. Terminal-child cleanup retries failed settlement without replaying committed work.
- Committed the guarded guest probe and its fixture tests at `a874dd0`. It uses production enrollment and initial activation, a signable software key and bounded nonsecret diagnostics.
- Preserved exclusive outcome-store ownership. The component fixture fences an empty production broker, stops it, verifies its lock is gone, then creates a real status-only replacement listener. No production dispatch is available in that phase.
- Fixed fixture runtime directories, selected key, provider path and signer scratch parent. The latest guest signs successfully. No successful settlement or Finished0 evidence exists.
- Completed guarded cleanup of four master-merged worktrees after preserving authored ignored records. The prior handoff records the exact cleanup; dirty or unmerged work was retained.

## Not Done

- Real Launcher/polkit prepared-to-authenticating-to-settled acceptance remains unfinished. Only Broker can bind retained output writers through verified queued preparation. Do not expose a setter, invent writers or weaken that boundary for the probe.
- The complete PRAQ/PIRO/PTXQ/PIPB original-owner chain, production controller/inbox/freshness and ordinary CLI dispatch remain unfinished. The CLI still defaults to `UnsupportedTransport`.
- Concurrent handoffs, internal success-reply ordering, crash/reboot and live committed-job conservation remain acceptance work. Fresh onboarding must automate recovery-policy staging before capture.
- Onward roles/grants/output, physical seat/key/target acceptance, release restaging and rollout remain separate. Do not introduce a Main-to-Basement SSH shortcut.
- M4 boot implementation, key-manager/profile decisions and upstream report disposition remain separate roadmap work.

## Failed approaches

The first guest could not open the outcome store while the production broker held its lifetime exclusive lock. The revised component fixture respects that lock. Stopping the broker alone was insufficient because scope checks require its listener; the status-only replacement supplies a real private listener witness.

Later guests exposed fixture signing prerequisites. One diagnostic guest confirmed the scratch parent was absent and the signer exited 1 with zero signature bytes. After the secure directory fix, the signer exits 0 and produces 245 signature bytes. The latest acceptance guest then fails at `stdout_duplicate errno=9`, followed by `held_pair_start` denial. It does not publish accepted snapshots or a fence.

All four failed acceptance cases and the separate diagnostic case are sealed. Never relabel a prepared diagnostic or a false JSON report as successful execution. No further guest is currently released; each future attempt needs an explicit coordinator release after source freeze and checks.

## Decisions

Keep Broker's private output-binding authority intact. Read the ownership audit and compose the genuine original-requester path rather than extending disposable compatibility to bypass output ownership. The component experiment is not production dispatch, controller or hardware proof.

Software keys remain guest-only fixtures. Actual proof guests use no networking, USB or host shares. The cached preparation remains valid while the dispatcher hash stays unchanged. Preserve the earlier explicitly authorized preparation and all failed attempts.

## Current state

Worktree and branch are recorded above. Source HEAD is `a874dd0`. The pre-existing untracked `privilege/native/build/` remains untouched. The primary checkout retains the owner's unrelated edits and staged documentation mirrors; do not sweep them into coordinator commits.

Read the current progress ledger and exact manifests before resuming. Older entries in the scratch checkpoint are superseded by its final entries. No QEMU remains after the latest attempt. No push, live installation or physical authentication occurred.

## Verification

The final native gate passed strict lint across 156 inputs and all 75 tests. The final project gate passed Ruff and basedpyright. The full serial repository run passed 3,343 Python tests with 171 skips, plus JavaScript and shell checks. Six parent-directory regressions added after collection passed in the final 121-test helper run; the combined final focused set passed 243 tests. Focused C++, Bash and Python reviews have no unresolved findings.

The latest failed guest is sealed in `launcher-acceptance-20261101T031602928864386`: 295 files verify, with inventory digest `11a2d81ff13163facbd8f880fb7393b50ae32c3b3607f56f3b6d402a55f08ace`. Six production activation/handoff checks passed, but all accepted native/fence checks remain false and job scope remains unverified. Source/native and prepared-image hashes passed after the run.

The separate diagnostic archive contains 296 verified files. Earlier lifecycle positives remain valid only for runtime closure `001b200be6e988821da8af26833905c3a50b963493c62664125777bcc9742e14` and candidate `0d29c5f27c3f5003078c24e063b0a4ddb2842eed6407c3a9d02dd0e87f905b9c`. They contained no committed jobs and do not validate the later hooks.

## Pointers

- `docs/plans/2026-10-29-remote-privilege-parallel-delivery.md`
- `docs/plans/2026-10-29-privilege-native-integration.md`
- `plans/README.md`
- `docs/architecture.md`
- `.superpowers/sdd/2026-10-29-remote-privilege-parallel-delivery/progress.md`
- `.privilege-build/resume-20261031/compact-next.txt`
- `.privilege-build/resume-20261031/original-owner-chain-next.txt`
- `.privilege-build/resume-20261031/launcher-output-ownership-audit.txt`
- `.privilege-build/resume-20261031/launcher-guest-acceptance-report.txt`
- `.privilege-build/resume-20261031/launcher-guest-diagnostic-report.txt`
- `.privilege-build/resume-20261031/launcher-scratch-acceptance-source.sha256`
- `.privilege-build/resume-20261031/launcher-acceptance-20261101T031602928864386/evidence.sha256`
- `.privilege-build/resume-20261031/launcher-diagnostic-native-all.log`
- `.privilege-build/resume-20261031/launcher-scratch-final-gate.log`
- `.privilege-build/resume-20261031/launcher-scratch-repository-tests.log`
- `.privilege-build/resume-20261031/activation-final-five/case-summary.json`

## Resume steps

1. Read this handoff, the latest ledger entries, the ownership audit and the two guest reports. Check branch status and exact manifests. Do not redo accepted hooks, activation repairs or cleanup.
2. Establish the genuine Broker-owned output path. Reconcile the existing original-owner handlers and missing concrete Python callers. Use a target-role fixture; the existing laptop/laptop/main seat-only topology is insufficient.
3. Write the smallest implementation/proof plan with file ownership, negative cases and exact acceptance boundaries. Keep the production broker as sole store owner when exercising its dispatch.
4. Implement and review that path, then release one fresh guest attempt. Inspect actual snapshot bytes, output-recipient binding, trusted markers and truthful outcome before claiming success.
5. Complete controller/CLI and remaining lifecycle/physical acceptance before any separately reviewed rollout. Preserve dirty alternatives and archived proof artifacts.
