---
kind: spec
status: retired
owner: ntw
created: 2026-11-02
last_verified: 2026-11-06
---

# Preserve existing state while upgrading remote privilege

Historical design. The owner replaced this delivery direction with manual installation and ordinary restart. The [current operating architecture](../architecture/remote-privilege.md) is the successor. Retained upgrade contracts and bounded guest evidence do not make this an active execution plan or establish complete upgrade acceptance.

Build and test an upgrade for existing root enrollment, then install the matched user and native feature. Preserve the owner's identities, keys, grants, command outcomes, and rollback data. This design follows the owner's November 2 choice of a full upgrade rather than a user-tools-only install.

## Existing state and scope

Main runs user release `df471d8`, without drift. Privilege mode is `disabled`; the Broker is running and the seat service is inactive. Public enrollment is version 2, without a policy generation or seat inbox configuration. Its existing route is laptop requester to laptop target, approved on main, with route ID `a687e711599a7fc097599af8a4bc1f24`.

The prepared, inactive release `be628e7` passes 3,908 Python tests and 85 native tests. It supplies the CLI launcher and version query, but not an existing-state root upgrade. Initial `enroll()` uses no-overwrite writes and cannot serve as an upgrade. The root production candidate and user release are separate matched artifacts; the user installer's legacy `--privilege-bundle` format does not accept the production candidate.

Upgrade main and the enrolled laptop participant with matched artifacts and a compatible generation. Inventory each participant before proposing its root transaction. Do not change basement, add routes, rotate keys, broaden grants, or replace ordinary SSH masters. Main's existing enrollment remains the authority for this rollout's topology. A missing participant or incompatible inventory blocks route activation.

## Chosen approach

Use a journaled maintenance-mode transaction, with native evidence for quiescence and a retained backup of each replaced artifact. The owner chose the full upgrade path. A user-tools-only installation is no longer the selected outcome. Re-enrollment is excluded because it does not preserve existing root state.

Python owns bounded staging, journal publication, artifact replacement, and rollback coordination. C++ owns process identities, authentication and outcome settlement, policy fences, and admission evidence. Reuse the current lifecycle's prepared-authority and acknowledged-admission transaction. Do not create a second approval authority.

## Fixed entry points and records

Extend the root installer with `upgrade-check`, `upgrade`, `upgrade-resume`, and `upgrade-rollback`. Each accepts only candidate and upgrade-plan SHA256 identifiers and the existing machine selection. Resolve records beneath fixed root-owned staging directories; accept no caller-supplied destination, executable, PID, key, or trust pin.

An upgrade plan binds the machine, boot, candidate digest, old artifact inventory, exact old policy and public-document digests, profile evidence, starting epoch, target generation, retained identity metadata, backup inventory, and a fresh transaction nonce. Publish canonical bytes under `/var/lib/omarchy-privilege-staging/upgrades/<machine>/<plan-sha256>/`.

Keep the transaction journal and backups under `/var/lib/omarchy-privilege/upgrades/<plan-sha256>/`. Use root-owned `0700` directories and `0600` records, no symlinks, bounded regular files, atomic replacement, and file and parent-directory fsync. A separate upgrade lock serializes transactions. A restart must reread the journal and revalidate its evidence before advancing a phase.

The journal records prepared, admission-closed, legacy-retired or modern-settled, backed-up, artifacts-installed, profile-prepared, user-aligned, acknowledged, and rolled-back phases. These are migration records, not command outcomes or authorization receipts.

## Bootstrap the reviewed upgrade tools without replacing the runtime

Add catalogue and installation roles for `root_upgrade_coordinator`, `native_upgrade_guard`, `native_maintenance_settle`, and `native_reactivation_quiesce`. Their installed destinations are `/usr/libexec/omarchy-privilege/upgrade.py`, `/usr/libexec/omarchy-privilege/privilege-upgrade-guard`, `/usr/libexec/omarchy-privilege/privilege-maintenance-settle`, and `/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce`.

The installed old stager cannot be assumed to recognize these roles. Bootstrap the new standalone stager using a fixed standard-library Python command carried in the privileged process arguments. It opens only the candidate's `root/install-root.py` without following symlinks, verifies its bounded bytes against the separately pinned installer digest, and publishes them under the fixed root-owned bootstrap directory. It never executes a user-writable script after authentication. The staged stager must keep its check/stage path standalone and must not import candidate modules before validation.

Run that root-owned stager to validate and copy the complete candidate into its digest directory. Only then load its coordinator and execute its staged native upgrade guard. Staged execution is restricted to this bootstrap path: the guard verifies its own executable against the root-owned catalogue and reads the fixed root-owned plan and journal. It accepts no executable path from a caller. Installed modern settlement helpers keep their fixed installed paths and run only after the modern runtime is present.

The staged guard handles legacy closure and adoption. It consumes the approved legacy inventory, old boot and epoch, preserved policy and public digests, exact old process identities, and the plan nonce. It publishes root-owned bounded evidence for the measured transition. Modern settlement helpers query the modern Broker's native lifecycle boundary, bound to its verified instance; Python does not construct their success output.

## Root inventory must pass before replacement

Validate the candidate with the production catalogue. Verify every old artifact and helper against an explicit supported legacy inventory or the modern installed manifest. Unknown legacy versions refuse. For main, the observed Broker SHA256 is `0fa500ae35c76661b3c76867e26a6dd6db7b126fc21cb92e7d59a458d9be1091`; the seat service SHA256 is `490434c97cc99675c24611c2515a7ae772897322d2469fa319ce26a8f7b48ae8`. These observations alone do not establish reproducible source provenance or complete the compatibility inventory.

Establish legacy support against exact deployed artifacts rather than guessing a Git revision from debug paths. The retained `.privilege-build/rollout-79de064/manifest.json`, SHA256 `3e6bba8c3e1b6ebf9058ac23ad5e39433e100a75dc6fcc45a2da1be3e880b9fe`, matches 17 observed installed root roles, including the Broker and lifecycle tools. Other roles differ or are absent, so that manifest alone is insufficient. Implementation first captures the complete root-owned installed inventory, records explicit absences and later artifact changes, and freezes a separate compatibility profile for that exact combination.

Use those exact retained or copied public binaries and scripts in isolated legacy-upgrade fixtures. Only a complete inventory with successful native closure and adoption tests may enter the supported compatibility table. Record unavailable reproducible source provenance honestly; it is not replaced by a machine-note claim. A different laptop inventory needs its own verified profile and fixture before mutation. Capturing an inventory does not automatically authorize adopting it.

Read root policy, administrator and public enrollment, the profile manifest and image, source enrollment and review evidence, epoch, installed marker, and current runtime evidence. Validate ownership, modes, exact supported schemas, public pins, and consistency. Inventory private identity and SK-handle metadata without displaying key material or probing a device.

Validate existing handles with the reviewed native parser and offline public derivation. The new checked-master contract requires touch and verification flags `0x05`. An incompatible handle blocks the transaction before replacement; this upgrade does not silently rewrite a credential or weaken verification.

Preserve existing route IDs, caller and administrator UIDs, selected keys, allowed keys, limits, machine pins, SSH host pins, identity paths, and grants. The renderer's defaults are not migration authority. Reuse its canonical v3 and seat-mapping logic only after comparing the result with the preserved policy facts. Do not replace root policy wholesale with a default-rendered policy.

## Close old work before changing authority

First persist maintenance admission and obtain genuine `PMNT` closure evidence from the old Broker. Require closed admission, closed scopes, and zero committed jobs before changing binaries, advancing the epoch, or restarting polkit. A positive job count blocks replacement and leaves the jobs running. Do not invoke the old lifecycle's maintenance operation first: it advances the epoch even when its returned job count is positive.

`PMNT` is not authentication-settlement proof. The modern path must use real native authentication-ledger and OutcomeStore checks under their existing locks. Implement and package the currently missing `privilege-maintenance-settle` and `privilege-reactivation-quiesce` producers. Their fixed outputs must match the current Python backend parsers and derive from actual retained kernel and durable evidence.

Wire explicit retirement of historical authentication records through `AuthenticationSettlementLedger::retire_historical_settled()`. First validate and audit the complete modern ledger at the old boot and generation fence. After a verified epoch advance, retire only those already-settled older records under the new fence and recheck the ledger. Revalidate at each additional advance. An unresolved or malformed record refuses. Do not erase history to obtain an empty ledger.

Preserve the OutcomeStore and its original OFD lock. Prepared, unknown, ambiguous, malformed, or live committed records block replacement. A dead committed child remains Unknown and blocks; it never becomes NotStarted. Preserve terminal records and their original requester ownership.

## Legacy adoption needs a distinct native proof

The installed legacy runtime cannot emit modern authentication-settlement evidence. An absent ledger must never count as a settled ledger. Add a bounded native legacy-adoption producer with a separate receipt domain and an explicit supported runtime inventory.

After the zero-job closure response, retain exact old pidfds and inspect every old Broker thread's child list, managed scope trees, and service cgroups. Stop only the verified old services. Require their exact processes to be dead, their cgroups and managed scope trees empty, and their listeners gone. Acquire the same OutcomeStore lock and validate the preserved terminal records.

Retire the old polkit authority through the supported policy maintenance transition under its exclusive authentication lock. Verify the old authority's death and a distinct replacement bus owner, PID, start identity, and namespace. Positively account for old authentication helpers; any remaining or unidentifiable helper blocks adoption. A receipt binds these observations to the boot, old inventory, plan nonce, preserved outcomes, and advanced epoch.

Only this verified transition may initialize the modern ledger for the new epoch. It must not claim the absent old ledger was settled. If complete legacy retirement cannot be proved, stop closed and report the missing evidence. Do not substitute a reboot automatically or relax a check to finish installation.

## Advance fences and prepare the measured policy

Never restore or directly assign an older profile epoch. The supported transition limit is `9_223_372_036_854_775_806`. A maintenance transition must advance exactly once. Closed legacy state may already have an epoch above its old root-policy generation; validate that state rather than resetting it.

The coordinated plan selects one target generation above the largest authenticated participant epoch. Advance each participant only through supported maintenance transitions while admission stays closed. This version permits at most 16 advances per participant per plan; a larger gap refuses during preflight. Verify every increment and bind the final generation to each participant's plan. Do not open routes until their required participants agree.

Do not hold `authentication.lock` in the Python parent while launching a child transition that reacquires it. Use the separate upgrade lock for transaction ownership. Native phases acquire and release their lifecycle locks and revalidate returned evidence at the next boundary.

Install managed polkit policy files before measuring the new source tree. In particular, adding the recovery policy can change that tree. A policy source hash measures polkit configuration, not the application Git revision. Reuse an existing fs-verity profile only if new native validation proves its source and image still match. Otherwise prepare fresh source enrollment, review evidence, image, and verity identity; do not relabel old review evidence as a new review.

Publish the preserved root policy, public v3 generation, and seat inbox mapping with their new verified profile facts. Before activation, require root policy, public enrollment, epoch, prepared authority, witness, and admission transaction to agree on their required bindings.

## Replace artifacts and align the user release

Back up every replaced path from `_RUNTIME_DESTINATIONS` and the replaced enrollment and policy documents. Record previously absent paths. Preserve fs-verity where relevant. Never replace the broker private identities, SK handles, administrator enrollment, outcomes, requester submissions, or mutable execution truth from a backup snapshot.

Install the matched native payload while admission remains closed. Reload systemd and verify installed digests and units. Activate the matching user release through `install.py`; preserve SSH configuration and ordinary masters. Restart the shell only after authentication is idle and the preceding privileged phase has finished. Verify the loaded prompt capabilities and release identity.

Then use the existing activation sequence: prepare authority, start the closed runtime, verify the current witness, publish the pending transaction, enable the lifecycle marker, perform the native admission handoff, and reread the acknowledged transaction. An enabled mode file alone is not success. Each root phase uses `pkexec-queued`, with no overlapping hardware operation. Remote root dialogs require the owner to be present at that machine.

## Failure, resume, and rollback

On every entry to resume or rollback, first reconcile the native activation transaction, current witness, lifecycle mode, and retained process identity. A matching native acknowledgement proves admission opened even if the journal still says user-aligned. Treat it as acknowledged and prohibit automatic rollback. A pending or missing acknowledgement with enabled mode also counts as potentially opened: close admission and require fresh settlement before replacement. Inconsistent or unverifiable evidence blocks further mutation in a closed state; never infer that admission stayed closed from the journal alone.

Every interrupted or failed pre-admission phase stays disabled or in maintenance. Resume only the same validated plan after checking installed bytes, counters, locks, process identities, and journal consistency. Refuse a changed candidate, changed backup, unknown publication state, or changed policy evidence.

Rollback restores recorded artifact bytes and configuration that is not bound to the generation fence while admission is closed. Root policy, public generation, seat mapping, authority records, witnesses, activation transactions, and generation-bound profile records are excluded from byte restoration. Regenerate and validate those records for the current or a higher epoch before any reactivation. If restored legacy artifacts cannot support that fence, retain disabled mode and report recovery as incomplete.

Rollback must not restore an older epoch, overwrite current outcomes, or invent nonexecution. Remove only new paths recorded as formerly absent, subject to those fence rules. Keep identities and handles in place. Reactivation needs a newly measured or freshly validated profile, fresh authority preparation, and a new acknowledged transaction; otherwise remain disabled.

After admission has opened, automatic artifact rollback is forbidden. A later rollback must first obtain a new valid settlement and zero-job replacement proof. Live committed work continues to block replacement.

## Verification and acceptance

Use real native producers in guest acceptance. Fake backends remain unit-test tools and cannot satisfy an upgrade phase. Preserve every attempt and its source and artifact digests.

- Test modern and legacy upgrades from existing v2 enrollment, with exact preserved keys, route IDs, grants, limits, and terminal outcome bytes.
- Refuse positive job counts before epoch advancement, live descendants, lingering authentication, absent or malformed settlement evidence, unknown legacy artifacts, changed pidfds, lock contention, and incompatible SK flags.
- Test profile reuse and changed-source capture, the recovery-policy ordering, mismatched peer generations, counter exhaustion, and the 16-advance bound.
- Interrupt each publication phase, resume the same transaction, reject substitutions, and restore prior artifacts without lowering counters or replacing outcomes.
- Run project and native gates, installation catalogue checks, and independent review on the final source. Build a clean matched release after the checks pass.
- On the installed existing route, verify ordinary CLI entry, signed output and exit mapping, interactive entry, detached status without resubmission, and refusal after controller loss. Serialize real SSH and approval prompts. Preserve local authentication.

Installation completion requires matched participants, the acknowledged native handoff, loaded user release and UI capabilities, and successful checks through the actual command paths. Broader onward, reboot, and physical seat/key matrices remain separately labeled acceptance work.

## Source references

Historical approval: the owner approved the upgrade direction on November 2, then replaced it with manual deployment on November 4. The [former implementation plan](../plans/2026-11-02-remote-privilege-root-upgrade.md) is retained as retired history, not an instruction to execute.

- [Initial-only root enrollment](../../privilege/packaging/install-root.py)
- [Lifecycle coordinator and backend](../../privilege/packaging/lifecycle.py)
- [Policy transition and epoch fence](../../privilege/packaging/policy-transition)
- [Enrollment renderer](../../lib/privilege_enrollment_builder.py)
- [Authentication settlement ledger](../../privilege/native/authentication_settlement.hpp)
- [OutcomeStore lifecycle contract](../../privilege/native/outcomes.hpp)
- [Prepared authority and maintenance](../../privilege/native/authority_instance.hpp)
- [Current installation and bounded proof](../context/current-state.md)

## Adversarial Review

On November 6, 2026, the independent `review_final_docs` documentation review checked this design's lifecycle disposition against the manual-deployment decision, current architecture and retained evidence. It found one medium issue: the superseded design still carried active status and directed execution. The required correction is superseded status with successor, contract and evidence pointers.

This is a scoped documentation and lifecycle review. It does not accept the upgrade implementation, its unfinished physical/paired cases, or a new deployment. The [operating architecture](../architecture/remote-privilege.md#root-upgrades-keep-admission-closed-during-replacement) preserves implemented contracts; the [checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md) preserves exact historical guest evidence. The declaration is applied by the governed migration and checked again afterward.

## Agent Index
- **Status:** retired

<!-- docgraph-retired
plan_id: e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3
path: docs/specs/2026-11-02-remote-privilege-root-upgrade-design.md
action: retire_with_decision
replacement: docs/architecture/remote-privilege.md
residual_intent: No upgrader delivery prerequisite. General recovery acceptance is retained in plans/README.md.
evidence: docs/architecture/remote-privilege.md
-->
