---
kind: plan
status: retired
owner: ntw
created: 2026-11-03
last_verified: 2026-11-03
---

# Supervised feature reinstall implementation plan

Historical plan, retired as superseded by the owner's manual-deployment decision. Do not execute this checklist. The [operating architecture](../architecture/remote-privilege.md) and [current roadmap](../../plans/README.md) are authoritative. This retained plan records old requirements and evidence; its full implementation was not accepted.


> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task after owner approval. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Get remote privilege approval running on main and the laptop through a fresh, supervised reinstall and the actual user command path.

**Architecture:** Reuse the existing built feature and initial-enrollment installer. Add one fixed-scope tool for teardown and production enrollment preparation, archive the old feature installation, and create fresh service identities on both machines. Keep ordinary SSH keys, ordinary SSH connections, and the base authentication-prompt installation.

**Tech Stack:** Existing Python installer, native Broker and lifecycle tools, systemd, Quickshell, and the owner's physical security keys. No new services, protocols, or guest environment. Install only missing runtime prerequisites found during Task 1.

**Spec:** The owner's November 3 reinstall direction, the [work review](../research/2026-11-03-remote-privilege-work-review.md), and the existing [remote privilege architecture](../architecture/remote-privilege.md). This plan replaces the upgrade approach for the requested rollout. It does not resume the old upgrade plan.

This is a plan only. The owner's stop instruction remains in force until this plan is approved.

## Global Constraints

- Targets are only `omarchy-main` and `omarchy-legion-laptop`, on the existing main/requester, main/target, laptop/seat route. Do not add basement or onward routes.
- Preserve personal SSH keys, ordinary SSH masters, host SSH identity, unrelated system configuration, and the base prompt/queue installation. Recreate feature-owned connections because service pins will change.
- Fresh enrollment uses new service identities and a new generation domain. Archive old identities, counters, configuration, and outcomes together; do not reset a counter while retaining its old authority.
- Keep archived private material root-owned and private. Do not copy it into the worktree, publish it, or silently restore it into the fresh enrollment.
- Root commands use announced, serialized `pkexec-queued` phases. The owner already confirmed both screens are available. Do not ask that question again.
- No automatic reboot. If existing controls cannot retire the old authentication runtime, report that concrete blocker and propose a supervised reboot instead of building more retirement machinery. Explain that a reboot would close SSH connections.
- Do not touch or enumerate `privilege/native/build/`. Do not resume the upgrader, paired VM lab, software token, or generation-test project.
- Do not fix unrelated review findings, refactor the feature, or build a reusable migration framework. Fix only a failure that blocks this reinstall or the real user checks below.

## Review Focus

- Laptop root requests were dismissed: prove usable root access before writing teardown code or changing either installation. Task 1 owns this check.
- Existing owner handles must work with the current feature: check public identity and required flags before teardown. Task 1 owns this check.
- Committed commands must survive: refuse teardown when the actual old Broker reports active or unresolved work. Task 2 tests this refusal.
- The wrong path or installation must remain untouched: pin the old inventory and reject path, ownership, symlink, or digest drift. Task 2 tests these refusals.
- A failed reinstall must leave local authentication usable: do not enable partial enrollment or automatically restore old authority after new admission. Tasks 2 and 3 check this boundary.

## Task 1: Confirm access and freeze the inputs

**Files:** Read the existing candidate, release, public inventories, and reviewed machine records. Create only a private reinstall manifest under `.privilege-build/reinstall-20261103/`.

**Interfaces:** Produce the actual old inventory digest for each machine, compatible owner-key facts, the exact owned-path list, and pinned root/user artifacts. Do not mutate enrollment in this task.

- [ ] Confirm one successful `pkexec-queued /usr/bin/true` from each machine's actual desktop session. If the laptop's remote request still fails, use the existing local-terminal fallback and prepare the exact command for the owner. Do not develop another remote authentication mechanism.
- [ ] Inspect both installed states before teardown: service processes, local authentication, installed feature paths, root policy, owner-handle compatibility, runtime dependencies, and any visible active work. Keep private contents local and out of output. An inspection does not itself prove zero jobs.
- [ ] Reuse root candidate `8422cc2a0cf54eb60d66cd97b25559e06628e802e4376b0259ae4be279590e8d` from controlled source `99aae45b67dd518d737bb6d61324e3f0e2a0e3b1`, subject to exact artifact verification.
- [ ] Reuse full user release `fb2b2dd`, manifest SHA256 `0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4`. Verify its complete manifest and the 130 candidate user artifacts already matched to it.
- [ ] Record fixed paths, pins, existing permitted route/key choices, and backup destinations in the reinstall manifest. Finish this task with a concrete ready-or-blocked result for each machine.

**Exit condition:** Both machines are accessible, existing keys are compatible, and exact inputs are pinned. Any failure stops here before the old installation is disturbed.

## Task 2: Prepare one fixed-scope reinstall tool

**Files:** Create `tools/remote-privilege-reinstall-once.py` and `tests/test_privilege_reinstall_once.py`. Do not add the tool to the shipped product or modify the initial installer to allow overwrites.

**Interfaces:** The tool accepts `inspect|apply|prepare-enrollment`, `--machine main|laptop`, `--manifest FILE`, and `--manifest-sha256 SHA`. It verifies those manifest bytes before consuming them. It resolves only the fixed feature paths reviewed in Task 1 against the installed catalogues. `inspect` is read-only. `apply` refuses an old-inventory mismatch before changing admission. It reports the completed phase and root-only archive locations. It has no automatic resume or rollback engine.

`prepare-enrollment` also requires `--source-sha256 SHA` and `--review-sha256 SHA`. It resolves the candidate and measured profile from pinned facts. It calls `render_enrollment(EnrollmentRenderRequest(...))` from `lib/privilege_enrollment_builder.py`. It writes the initial installer's exact seven inputs under `/var/lib/omarchy-privilege-staging/enrollment/<machine>/<plan-sha256>/`: `public-enrollment-v2.json`, `administrator-enrollment-v1`, `root-policy-v1.json`, `seat-inbox-v1.json`, `owner-0406`, `owner-0407`, and `plan.json`. The public file keeps its installer-required name while containing the renderer's current v3 schema.

The preparer uses the real broker identity from `prepare-identity.py`, both peers' verified public facts, compatible existing owner handles, actual measured profile evidence, current boot, generation 1, and only Task 1's explicit route and permissions. If an owner handle existed only in the old feature state, use its verified root-only archive copy. It must not call guest materializers, generate software owner/security-key credentials, or change personal SSH key files. The required fresh software broker identity remains separate from those owner credentials. It publishes private files without overwrites, validates them with the existing `preflight_enrollment()` parser, then returns the machine and plan digest for `install-root.py enroll`.

- [ ] Write focused tests for read-only inspection, active/unresolved-job refusal, stale inventory, symlink or ownership substitution, preservation of unrelated files, private archives, and failure to restore local authentication. Use temporary paths and mocked service calls; do not create another VM suite.
- [ ] Implement the teardown sequence: close old feature admission, obtain a real zero-job result, use the installed disable/recovery operation, stop only feature services, confirm their processes and cgroups are empty, and return polkit to its existing local-auth configuration. Do not replace the base polkit package or prompt installation.
- [ ] Only after that succeeds, archive old feature configuration/state/staging and remove the exact feature-owned runtime files, units, enablement links, and overrides. Use fixed paths and recorded ownership; no wildcard deletion or broad recursive cleanup.
- [ ] Preserve the old private identity/outcome/counter domain in the archive. Leave personal key files and unrelated SSH masters untouched. A repeated invocation must refuse once the old inventory no longer matches.
- [ ] Add the bounded enrollment-preparation mode described above. Test both machine outputs through the actual installer parser and temporary-destination enrollment. Test changed profile/review facts, missing or mismatched handles, changed peer pins, and existing output paths as refusals. Compare rendered permissions with the explicit reinstall manifest.
- [ ] Run the focused tests, Ruff, and basedpyright for the new tool and tests. Obtain one focused code review. Make no live changes until this bounded tool is ready.

**Exit condition:** One reviewed tool can retire the old feature and prepare every required fresh-enrollment input for either machine. Its refusal tests pass. Native code, the upgrade coordinator, and the guest lab remain unchanged.

## Task 3: Reinstall both participants with existing enrollment tools

**Files:** Use the pinned candidate's `install-root.py`, `prepare-identity.py`, `prepare-policy.py`, `build-policy-image.py`, and lifecycle helper; use the existing enrollment renderer and official user installer. No new enrollment framework.

**Interfaces:** Consume the verified candidate, user release, teardown tool, existing owner handles, and existing intended permissions. Produce fresh root-owned enrollments with matching peer pins and generation 1 in their new identity domains. Keep admission closed until both participants are ready.

- [ ] Retire and archive the old feature on both machines through serialized root phases. Verify local authentication still works before proceeding. Do not roll one participant into active use against the other's old identity.
- [ ] Stage the pinned candidate and generate fresh service identities locally. Exchange only the public facts needed for the existing two-machine route. Reuse compatible personal owner handles; do not re-enroll hardware credentials unnecessarily.
- [ ] Use `prepare-policy.py collect-preview` to measure the actual host policy plus the candidate recovery policy in private staging. Review that exact source. Use `build-policy-image.py --source-preview` to build each image once. Do not install live candidate policy files early: no-overwrite enrollment installs them once, and activation must verify the resulting live source matches the reviewed preview. Do not reuse an old review under a new source hash.
- [ ] Run the tool's `prepare-enrollment` mode against the actual source/review facts for each machine. Use its returned plan digest with ordinary no-overwrite initial enrollment on the now-empty feature destinations. Verify both public enrollments, intended permissions, and generations before activation.
- [ ] Activate the pinned user release as UID 1000 through the official `Installer.activate("fb2b2dd")` and `session_env()` APIs while root admission stays closed. Use its normal backup and manifest checks; do not call guest-only activation helpers. Reload the shell once when idle and verify its actual loaded release and prompt capabilities. Preserve unrelated user configuration.
- [ ] Run `initial-activate` and require the existing native acknowledged handoff on both machines. A service being active or a mode file saying enabled is insufficient.

**Failure behavior:** Keep the new feature disabled and local authentication working. Report the exact failing phase. Do not automatically restore old root authority, overwrite old execution history, or start a new migration project.

## Task 4: Prove the real user path, then finish

**Files:** Use the installed CLI and normal desktop prompts. Change production code only if an observed failure blocks these checks; record that failure before making the smallest fix.

- [ ] Open the existing route through the normal `privilege-seat` CLI. Verify the displayed requester, target, command context, and selected physical key. Complete the real PIN/touch approval.
- [ ] Run `/usr/bin/id -u` through the feature and receive `0` at the original caller. This is the first working milestone; report it immediately.
- [ ] Run a harmless command that emits distinct stdout/stderr and exits 7. Verify both streams and exit 7 reach the original caller. Check detached status without resubmission and interactive entry.
- [ ] Smoke-test successful route close/reopen. Partial-close recovery remains an explicit known limitation of this minimum rollout, not a claim established by that smoke test. If close fails, record the actual inbox and both route states, close feature admission through existing maintenance, and leave the feature unavailable while reporting the failure. Do not assume a timed-out close succeeded or build a distributed close journal here.
- [ ] Check refusal after closing the feature-owned connection. Verify ordinary SSH and local authentication still work. Do not kill unrelated masters or the desktop to test controller loss.
- [ ] Record installed digests, loaded UI version, native acknowledgements, and actual command results for both participants. Update current-state documentation and stop. Broader onward, reboot, and multi-route matrices stay outside this rollout.

## Execution order and scope limit

Inspect both machines first. While the teardown tool is prepared and reviewed, artifact verification and read-only enrollment preparation may run in parallel. All live root phases, shell reloads, and physical-key actions stay serialized. One implementer and one focused reviewer are sufficient; no implementation fan-out is needed.

Reuse the existing native and artifact evidence while those bytes are unchanged. Test the new teardown tool directly. Run only checks affected by an actual production fix, plus the live checks above. Do not rerun the upgrade matrix as an installation prerequisite.

The first target is one approved root command with correct output on the real machines. If a step blocks it, report that concrete blocker rather than expanding this plan. No duration is promised before root access and key compatibility are confirmed.

## Agent Index
- **Status:** retired

<!-- docgraph-retired
plan_id: e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3
path: docs/plans/2026-11-03-supervised-feature-reinstall.md
action: retire_with_decision
replacement: docs/architecture/remote-privilege.md
residual_intent: No reinstall tooling needed for normal SSH integration.
evidence: docs/architecture/remote-privilege.md
-->
