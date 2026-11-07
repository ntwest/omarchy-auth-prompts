---
kind: plan
status: retired
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Remote privilege root upgrade implementation plan

Historical plan, retired as superseded by the owner's manual-deployment decision. Do not execute this checklist. The [operating architecture](../architecture/remote-privilege.md) and [current roadmap](../../plans/README.md) are authoritative. This retained plan records old requirements and evidence; its full implementation was not accepted.


> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox syntax to track implementation and verification.

**Goal:** Upgrade existing root enrollment without losing identities, grants, outcomes, or rollback evidence, then install and verify the matched feature.

**Architecture:** A root-owned staged bootstrap and journaled Python coordinator invoke native lifecycle producers. Native code proves modern settlement or legacy cold adoption before replacement. Every activation uses the existing prepared-authority witness and acknowledged admission handoff.

**Tech Stack:** Existing C++23 strict native gate, system Python 3.14+ standard library, root-owned staging, systemd, fs-verity policy profiles, pytest, CTest, and isolated QEMU guests.

**Spec:** [Approved root upgrade design](../specs/2026-11-02-remote-privilege-root-upgrade-design.md). The owner approved it and instructed execution on November 2. Preserve the already selected parallel subagent execution method.

## Global Constraints

- Preserve the user's untracked `privilege/native/build/`; use `.privilege-build/native` or a private source snapshot for builds.
- Preserve keys, broker identities, route IDs, caller/admin grants, selected keys, limits, existing SSH masters, requester submissions, and durable command truth.
- Initial enrollment remains no-overwrite. Upgrade operations resolve only fixed root-owned candidate/plan identifiers.
- Upgrade journal and backup directories are `0700`; private records are `0600`, bounded, no-follow, atomic, and fsynced with their parents. Preserve existing public socket directory modes.
- `PMNT` closes admission/scopes but is not authentication-settlement evidence. Positive committed counts block replacement before counter advancement.
- Never lower the profile epoch. Its maximum is `9_223_372_036_854_775_806`; each supported transition increments exactly once, with at most 16 advances per participant per plan.
- Missing or unresolved authentication evidence is not success. Legacy adoption has a distinct native proof and initializes only a new epoch.
- No fake native authority, success output, Wayland compositor, or command result may satisfy production or guest acceptance.
- Never hold the lifecycle/authentication lock in a parent waiting on a child that must reacquire it.
- Serialize live root and hardware work through `pkexec-queued`; announce dialogs first. Ask about presence before remote root dialogs. Do not reboot automatically.
- No root or user activation until the upgrade's final gates and real guest acceptance pass. The install itself is authorized.

## Review Focus

- A live committed job or lingering authentication must block replacement without killing it: Tasks 1, 2, and 5.
- A crash after native acknowledgement but before journal publication must not permit artifact rollback: Tasks 2, 3, and 5.
- An old policy generation may lag its closed epoch; neither migration nor rollback may reset a fence: Tasks 2, 3, and 5.
- A user-writable bootstrap, changed candidate, or substituted legacy inventory must refuse before root execution or publication: Tasks 2, 4, and 5.
- Renderer defaults, partial peer deployment, and incompatible SK flags must not change existing authority: Tasks 2, 3, and 5.

## Shared interfaces and ownership

The integrator owns `install-root.py`, the catalogue/builder, bootstrap entry point, documentation, and installation. Native worker A owns modern lifecycle wire/server/clients and all CMake/gate registrations. Native worker B owns `upgrade_guard*`, `upgrade_records*`, and their native tests. Python worker C owns the upgrade records, journal, coordinator, and their Python tests. Each worker is not alone and must preserve others' edits. Workers do not install, push, or edit another owner's files.

Native worker A owns the F-owned server, where F is the native Broker process retaining its controllers and OutcomeStore. It exposes `LifecycleSettlementStatus` with the verified boot, retained profile epoch, policy generation, and `std::size_t active_committed_jobs`. Root-only `PLSQ\x01` requests carry one operation byte: `1=settle`, `2=quiesce`. `PLSA\x01` success carries tag 0, the echoed operation, the 32-byte boot identity, big-endian u64 profile epoch and policy generation, and a big-endian u32 count. Refusal carries tag 1, echoed operation, and existing Error. No descriptors, trailing bytes, zero generation, or non-root peers are accepted. Successful settlement means admission/scopes closed, authentication settled, and durable outcomes inspected; it does not mean the count is zero. Quiescence does not advance the epoch or stop committed jobs.

The native client API is `request_lifecycle_settlement(LifecycleSettlementOperation) -> Result<LifecycleSettlementStatus>`, with enum values `settle=1` and `quiesce=2`. The returned status also retains the Broker `ProcessIdentity` captured from the socket peer, not a frame-supplied PID. Transport opens only the fixed production endpoint with bounded deadlines. Native guard code uses this API for the modern close path; client main programs add their required cold/retirement checks before emitting canonical output.

Installed clients emit only the backend's existing canonical success lines: `settlement=complete active_committed_jobs=N\n` or `replacement=ready active_committed_jobs=0\n` / `replacement=blocked active_committed_jobs=N\n`. Missing Broker alone never proves success. Legacy cold ownership belongs only to the upgrade guard.

For modern reactivation, a ready replacement also requires the exact idle Broker to be stopped, its pidfd dead, its unit/cgroups empty, its listener absent, and its OutcomeStore lock released. Never stop it for a positive count. Modern helpers may prove an already-cold runtime independently only from a closed lifecycle mode, matching boot/epoch/policy, an initialized and settled modern ledger, empty managed process/cgroup state, no listener, and ownership of the same terminal-only OutcomeStore. Broker absence alone is not proof; a missing legacy ledger refuses. Publish no ready result until this complete native check passes, then release the owned locks before the next activation process starts.

Owned runtime masks remain until the fixed `privilege-reactivation-quiesce --release-owned-masks` operation verifies a prepared authority. Ownership records live at `/run/omarchy-privilege/runtime-masks/{broker,seat}.ownership`, under a root-owned `0700` parent, with `0600`, single-link, no-follow files. They bind the exact mask symlink device/inode, boot, captured epoch, and captured policy generation/digest. A captured generation may lag its epoch. The release operation validates every record before unlinking any mask. It never removes an unrecorded operator mask. Its success output is `replacement=masks-released\n`; the lifecycle calls it after preparation and before starting the closed Broker.

Legacy closure returns a move-only native proof retaining original pidfds and the non-pruning OutcomeStore lock until the guard publishes its canonical closure evidence. Subsequent steps consume that immutable evidence and revalidate current kernel state. Counter advancement observes the real stock polkit replacement after maintenance; maintenance deliberately removes the managed authority record. A crash that loses the original process handles before a native transition receipt exists must remain closed when its required proof cannot be reproduced.

Compatibility approval records are fixed at `/var/lib/omarchy-privilege/upgrades/compatibility/<inventorySHA>.profile`. Their ordered fields are `version=1`, `inventory_sha256`, `fixture_sha256`, `guest_report_sha256`, and `candidate_sha256`. Native code independently rehashes the bounded companions `fixtures/<fixtureSHA>.manifest` and `reports/<guestReportSHA>.json`. The integrator publishes this approval only after real fixture acceptance; inventory capture alone grants nothing.

Python and native plans and receipts use strict ordered ASCII lines, final newline, no unknown/duplicate fields, maximum 16 KiB. `UpgradePlan` fields, in order, are `version=1`, `machine`, `candidate_sha256`, `legacy_inventory_sha256`, `boot_sha256`, `nonce`, `old_policy_sha256`, `old_public_sha256`, `old_profile_sha256`, `old_epoch`, `target_generation`, `identity_manifest_sha256`, `backup_manifest_sha256`, `target_manifest_sha256`, `old_broker_pid`, `old_broker_start`, `old_seat_pid`, `old_seat_start`, `old_authority_pid`, `old_authority_start`, `old_authority_bus_owner`, `old_authority_namespace_device`, and `old_authority_namespace_inode`. Digests and nonce are 64 lowercase hex characters. Machine is `main` or `laptop`. Decimal integers have no leading zero except zero. Broker PID/start are positive. Seat PID/start are either both zero or both positive. An absent authority has PID/start/namespace fields zero and bus owner `-`; otherwise all identities are positive and its unique D-Bus name matches `:[1-9][0-9]*\.(0|[1-9][0-9]*)`, at most 128 bytes. PIDs are at most `2_147_483_647`; starts and namespace values are uint64. Epochs are positive and obey the transition maximum and advance bound. Native code remeasures all process facts rather than trusting plan values.

`UpgradePhase` is the specification's ordered phase enum. `UpgradeJournal` binds plan SHA256, candidate, nonce, current phase, native receipt digests, backup manifest, and publication records; journal records are bounded to 1 MiB. Python production consumes native guard receipts from fixed root-owned paths. A receipt binds operation, plan, candidate, nonce, boot, epoch, result, and observed evidence digests. Python cannot mint native success.

The single-link rule applies to mutable private records. Kernel-verified fs-verity images may retain up to 64 root-owned aliases for their source cache, live installation, staged plans, and audit backups. Consumers remeasure the real immutable inode, ownership, stable metadata, and content digest, with a 64 MiB image bound. Publication preserves the inode and checks the newly created alias. It does not copy image bytes into an unverified inode. Unknown mutable aliases still refuse.

The plan also binds the target inputs through `target_manifest_sha256`. Its fixed source is `/var/lib/omarchy-privilege-staging/upgrades/<machine>/<plan>/target/target-manifest.json`; despite the suffix, its encoding is ordered ASCII. Fields are `version=1`, `machine`, `target_generation`, then eight `artifact=<role>|<sha256>` lines in role order: `administrator_enrollment`, `policy_enrollment`, `policy_image`, `policy_manifest`, `policy_review`, `public_enrollment`, `root_policy`, and `seat_inbox_configuration`. The final fields are `user_release`, containing 7–40 lowercase hexadecimal characters, and `user_release_manifest_sha256`. Each artifact is read from the fixed same-named file inside `target/`. No source name or destination comes from the manifest. Rehash all inputs before native mutation. Validate target documents against the current epoch, profile evidence, preserved grants/routes/public keys and identities. User alignment verifies the actual regular `current` pointer plus the pinned release manifest and every file it declares. Profile publication installs reviewed inputs; the installed lifecycle's fixed `reactivate` operation performs native preparation, handoff and acknowledgement only after user alignment.

Journal encoding is ASCII lines with fixed headers, in order: `version=1`, `machine`, `plan_sha256`, `candidate_sha256`, `nonce`, `phase`, `sequence`, `backup_manifest_sha256`, and `ever_acknowledged`. The last field is literal `0` or `1`; sequence is a positive canonical decimal revision. Phase values are `prepared`, `admission-closed`, `legacy-retired`, `modern-settled`, `backed-up`, `artifacts-installed`, `profile-prepared`, `user-aligned`, `acknowledged`, and `rolled-back`. The forward chain is prepared → admission-closed → either legacy-retired or modern-settled → backed-up → artifacts-installed → profile-prepared → user-aligned → acknowledged. Same-phase append-only updates are allowed; ordinary backward moves and skips refuse. Verified native acknowledgement may advance any earlier journal directly to acknowledged. Explicit rollback may reach rolled-back only with the required fresh native closure/settlement and restoration evidence. The acknowledgement latch cannot revert to zero.

After headers, append an event log with contiguous positive decimal event IDs: `receipt=<id>|<operation>|<after_epoch>|<sha256>` or `publication=<id>|<role>|<before-sha-or-dash>|<after-sha-or-dash>|<state>`. Publication state is `backed-up`, `installed`, `restored`, `removed`, or `fence-regenerated`. Roles come only from the fixed runtime/document catalogue. Repeat a role only for a legal later publication state; retain earlier events. A byte-identical retry is idempotent and adds no event. Decode rejects missing/extra/duplicate headers, unknown fields/enums, noncanonical integers/hashes, missing or duplicate event IDs, invalid publication order, revision rollback, changed bindings, and records over 1 MiB. Production loading also verifies every referenced native receipt and backup/publication against its fixed root-owned source.

For a runtime artifact, legal per-role publication order is backed-up → installed → restored or removed. Restoration requires a concrete original backup; removal requires that the original backup recorded absence. Backed-up records have equal before/after hashes, or both `-` for a recorded absence. Installed/restored records have concrete after hashes; removed records end in `-`. Each later before hash must match the previous live after hash. Fence-bound policy/public/mapping/profile/authority/witness/transaction roles may follow backed-up → fence-regenerated, with further fence-regenerated events only through freshly verified current-or-higher policy preparation. Decode forbids installed, restored, or removed states for those roles. Terminal restored/removed runtime roles cannot be installed again within the same transaction. Production reconciliation may append a missing publication event only after actual bytes and metadata match the plan's authorized old/new state; unknown bytes block.

`GuardReceipt` is ordered ASCII with fields `version=1`, `operation`, `machine`, `plan_sha256`, `candidate_sha256`, `nonce`, `boot_sha256`, `before_epoch`, `after_epoch`, `policy_generation`, `proof_kind`, `reconciliation`, `active_committed_jobs`, and `evidence_sha256`. The digest/integer grammar and 16 KiB bound match plans. Operation is one of the six guard operations below. Proof kind is `inventory`, `modern_settlement`, `legacy_closure`, `epoch_transition`, `legacy_adoption`, `historical_retirement`, or `reconciliation`. Reconciliation is `not_applicable`, `old_closed`, `old_active`, `prepared`, or `acknowledged`; only `reconcile` may return a value other than `not_applicable`. Positive counts are allowed only in a read-only reconciliation receipt. Mutating success requires zero jobs and the required native proof, never a caller boolean.

Receipt paths are `/var/lib/omarchy-privilege/upgrades/<plan-sha256>/native/receipts/<receipt-sha256>.receipt`; evidence is under the sibling `evidence/<evidence-sha256>.evidence` directory. These content-addressed files are immutable, so a later reconciliation does not overwrite earlier evidence. Native-owned `current/<operation>` records contain exactly `receipt_sha256=<64hex>\n`; advancement slots are `current/advance-<after_epoch>`, with at most 16 slots derived from the plan. Native and Python readers require regular root-owned `0600` files, single links, safe parents, no symlinks, exact encoding, and all plan/candidate/nonce/boot bindings. Python derives paths from validated hashes and fixed operation names, never an output pathname. The evidence file's actual SHA256 must match `evidence_sha256`. Native code publishes evidence, receipt, and current pointer durably in that order. Blocked or ambiguous operations return nonzero and publish no success receipt.

Every native and Python receipt reader recomputes SHA256 over the exact receipt bytes and requires equality with its filename, the expected journal/stdout digest, and any current pointer used to select it. A mismatch refuses before decoding or consuming the receipt. Evidence bytes are checked independently against their own content-addressed filename and receipt digest field.

Evidence files are native-owned opaque audit bytes bounded to 1 MiB; Python validates their bytes against the receipt digest rather than interpreting them as authority. Native consumers revalidate the required kernel and durable predicates at each phase.

The native guard executable accepts `inspect`, `close`, `advance`, `cold`, `retire`, and `reconcile`, plus only candidate SHA256, plan SHA256, and machine. Its root-owned receipt is published below the fixed transaction directory, with stdout `receipt_sha256=<64hex>\n`. A blocked operation is nonzero and publishes no success receipt. `reconcile` precedes every mutating coordinator entry and identifies old/closed, prepared, acknowledged, or ambiguous state from native records rather than journal assertions.

The required native sequence is:

| Operation | Required evidence and effect |
| --- | --- |
| inspect | Validate the local plan, inventory, old policy/public/profile and kernel identities without closing or advancing anything; publish inventory evidence. |
| close, modern | Obtain PMNT closure and the modern native settlement response at the retained F fence; require zero jobs and auditable settled authentication/outcomes. |
| close, legacy | Obtain PMNT closure and zero jobs; stop only verified old units and prove exact pidfd death, empty children/cgroups/listeners, original OutcomeStore lock ownership and terminal records. Publish legacy closure, never authentication-settled evidence. |
| advance | Require the correct zero-job close receipt, remeasure closure and outcomes, audit modern records when present, and perform exactly one supported maintenance transition. Verify old authority retirement and an epoch increment of one. Retire already-settled modern historical records under the advanced fence. A pending native step record permits recovery only when all resulting kernel/counter conditions can be reproved. At target generation it returns the verified final slot without another increment. |
| cold | Legacy only: require the complete contiguous advance receipt chain through the target generation, positive old authority/helper retirement, empty old cgroups and original locked terminal outcomes. Initialize the modern ledger for this new epoch, then publish distinct legacy-adoption evidence. |
| retire | Modern only: require audited settled prior-fence evidence and the verified advance chain; retire historical settled records under the current fence and recheck. Missing or unresolved evidence refuses. |
| reconcile | Recheck native transaction, witness, mode and exact process identities. A native acknowledgement dominates an older journal; ambiguous or potentially-open state cannot authorize replacement or automatic rollback. |

Every mutating guard operation independently reconciles native state before acting. The guard reopens and validates the same outcome lock and closed-unit conditions at each boundary. Native step intent is fsynced before advancing; a counter without matching verified step evidence blocks rather than being guessed complete. Ledger initialization remains a legacy-only cold-adoption action. Additional advances repeat the same audited sequence, bounded by the plan.

Legacy artifact inventories are canonical ASCII, maximum 1 MiB: `version=1\n`, then role-sorted `artifact=<role>|<absolute-path>|<presence>|<uid>|<gid>|<four-octal-mode>|<sha256-or-dash>\n` entries. Presence is exactly `present` or `absent`; UID/GID are uint32 canonical decimals without leading zero except zero. Mode is exactly four octal digits, with leading zero. Roles and paths must match `install-root.py`'s fixed `_RUNTIME_DESTINATIONS`, including new upgrade runtime roles but excluding staging-only preparers and machine-specific enrollment/profile documents. Require exactly one entry for every runtime role and reject missing, duplicate, or extra entries. Absent entries use UID/GID zero, mode `0000`, and digest `-`; present entries are regular root-owned files and include their actual modes and lowercase hashes. A compatibility profile pins this complete encoding's SHA256 after exact-artifact guest acceptance; PID, boot, profile and private identity facts remain separate plan bindings. Unknown inventory digests can be captured for review but cannot authorize closure or adoption.

### Task 1: Real modern lifecycle settlement

**Files:** Create `privilege/native/lifecycle_settlement_wire.hpp/.cpp`, `lifecycle_settlement_client.hpp/.cpp`, `maintenance_settle_main.cpp`, `reactivation_quiesce_main.cpp`; modify `broker_server.hpp/.cpp`, native `CMakeLists.txt`, `gate.sh`; add `tests/native/privilege/lifecycle_settlement_wire_test.cpp` and server tests.

**Interfaces:** Consume retained Broker controllers, `AuthenticationSettlementLedger`, `OutcomeStore::settle_for_lifecycle()`, and the existing root socket. Produce the root-only wire and installed fixed clients above. CMake/gate owner also registers Task 2 files on handoff.

- [x] Write and observe failures for codec substitutions/descriptors/non-root access, missing or pending ledger evidence, unknown outcomes, and live committed children.
- [x] Implement settlement in the F-owned server; use the retained instance's verified fence, preserve terminal outcomes, and return a positive count rather than killing committed work.
- [x] Implement bounded fixed-endpoint clients and canonical backend output; refuse absent or forged peers and distinguish blocked replacement from errors. Prove idle Broker retirement before ready replacement and implement the strict broker-independent modern cold path, with missing-ledger and surviving-listener negative tests.
- [ ] Run scoped native tests, then the resolved native format/lint/test gate after integration. Commit only owned files after review.

### Task 2: Root native upgrade guard and legacy adoption

**Files:** Create `privilege/native/upgrade_records.hpp/.cpp`, `upgrade_guard.hpp/.cpp`, `upgrade_guard_main.cpp`; add native record/guard tests. CMake/gate registration is handed to worker A. Refactor shared private-key parsing only if needed, with explicit ownership coordination.

**Interfaces:** Consume the canonical plan above, root-owned inventories and fixed service/process evidence. Produce immutable root-owned native receipts for the six guard operations. Test-only path/kernel seams must be compiled out of production and must not construct production authority from caller assertions.

- [ ] Write and observe failures for malformed/noncanonical plans, root-path substitution, changed executable/pidfd/boot, positive job counts, live cgroups/helpers, wrong OutcomeStore lock, incompatible handles, and ambiguous acknowledgement.
- [ ] Implement staged self-verification, fixed service discovery, legacy inventory validation, and zero-job closure before stop or epoch advancement.
- [ ] Implement exact process/cgroup/helper retirement and polkit authority replacement, preserving original outcome locking and terminal records. Initialize a new ledger only from the distinct cold-adoption proof.
- [ ] Implement bounded counter advancement and modern historical-ledger retirement with correct lock order; reconcile native acknowledgement before any resume/rollback mutation.
- [ ] Pass scoped tests and hand exact targets/source lists to worker A. Review native guard and legacy proof before guest use.

### Task 3: Canonical records and journaled coordinator

**Files:** Create `privilege/packaging/upgrade_records.py`, `upgrade_journal.py`, `upgrade.py`, and `tests/test_privilege_upgrade_records.py`, `test_privilege_upgrade_journal.py`, `test_privilege_upgrade.py`.

**Interfaces:** Produce frozen `UpgradePlan`, `UpgradeJournal`, `UpgradePhase`, and `GuardReceipt` types with `encode_plan(plan)->bytes`, `decode_plan(bytes)->UpgradePlan`. Produce `UpgradeCoordinator.run(operation, candidate_sha256, plan_sha256, machine)` against a narrow typed backend; production backend uses real fixed-root native receipts. Alternate roots/backends are Python test API only, never CLI inputs. Expose `capture_inventory(candidate_sha256, machine)` as the non-activating first `upgrade-check` pass; final plan creation waits for approved compatibility inventories.

Use package-qualified imports within `privilege.packaging`. The integrator bundles these three source modules into one deterministic isolated zipapp at the `root_upgrade_coordinator` destination, with generated empty package initializers and a fixed `__main__`. The root installer invokes the verified zipapp only after staging validation; no untrusted sibling module enters its import path.

- [x] Write and observe failures for reordered/duplicate/unknown fields, a 17-advance target, counter overflow, wrong plan/candidate/nonce/boot, unsafe paths, and changed receipts.
- [x] Implement canonical records, durable no-follow journal and backup publication, and idempotent phase transitions under a separate upgrade lock.
- [x] Implement preservation checks and v2-to-v3 conversion without renderer-default grant changes. Keep mutable outcomes and identities outside restoration.
- [ ] Implement interrupted publication/resume and rollback. Exclude fence-bound documents from byte restoration; require current-or-higher regenerated policy/profile and fresh admission acknowledgement.
- [ ] Prove acknowledged-native/stale-journal reconciliation blocks automatic rollback, and a changed candidate or incomplete backup stays closed. Run focused tests, Ruff, basedpyright, and `make gate`; review and commit owned files.

The production `upgrade-plan` entry point binds reviewed source, review, image, target user release, its manifest, and an explicit coordinated generation. Source preview adds recovery policy only in private staging. Offline image inspection produces an `inspected` pending artifact; it cannot authorize admission. Actual preparation still verifies live policy.

### Task 4: Bootstrap, catalogue, and root entry points

**Files:** Modify `lib/privilege_install.py`, `lib/privilege_candidate_builder.py`, `privilege/packaging/install-root.py`; create `privilege/packaging/bootstrap-upgrade.py` and `build-upgrade.py`; update candidate/install tests and the immutable release source list only where required.

**Interfaces:** Register the approved four roles and destinations. The bootstrap root command verifies the stager's pinned bytes before copying/executing its root-owned copy. `upgrade-check` without a plan captures inventory only; other upgrade operations require both digests. Load the validated staged coordinator only after candidate verification; initial `enroll()` stays no-overwrite.

Pin provenance is the administrator-authorized candidate and installer digests from the reviewed clean build, passed as immutable privileged process arguments. Before opening candidate code, the fixed standard-library bootstrap publishes a root-owned `0600` authorization record under `/var/lib/omarchy-privilege-staging/upgrade-bootstrap/authorizations/<candidate-sha256>.pins`, binding those two digests. Reuse requires identical bytes. The root-owned stager and guard require that record, compare the actual manifest and installer bytes, and never derive their expected installer pin from an untrusted candidate declaration. Changed or absent authorization refuses before candidate import or execution.

Open the candidate's fixed `root/install-root.py` with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK`. Before reading, require a regular single-link file, owner UID 0 or 1000, no group/world write bits, and size 1 through 1 MiB. Read at most that bound plus one, verify stable before/after metadata and the authorized digest, then copy those verified bytes to the root-owned destination. Reject symlinks, changed bytes, extra bytes, wrong types, and unsafe metadata before import or execution.

Resolve the normalized absolute candidate directory from a verified `/` descriptor, opening every component with `O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW` and rejecting unsafe owners or writable ancestors. Open its fixed `root` component the same way, then open `install-root.py` relative to that retained descriptor. No intermediate symlink may redirect the read. Do not return to pathname-based lookup for copying or execution; only verified bytes reach the fixed root-owned bootstrap destination.

- [x] Write failures for absent roles, digest drift during copy, symlink/permission substitution, untrusted sibling imports, unsupported legacy inventory, and attempts to use `enroll()` as upgrade.
- [x] Wire strict root CLI dispatch, staged module loading, catalogue and builder paths, and the standard-library bootstrap command with fixed destinations.
- [ ] Test actual isolated candidate and user-release builds, explicit installed destinations, inactive preparation, and unchanged active release/SSH/plugins before activation.
- [ ] Run focused catalogue/install tests and required Python gate. Review integration with Tasks 1–3 and commit the reviewed boundary.

### Task 5: Real guest acceptance and supervised installation

**Files:** Create `privilege/lab/upgrade-run.sh`, `upgrade-guest.sh`, `upgrade-fixture.py`, inventory/collector tests, and update current-state/intent/decision docs from actual results.

**Interfaces:** Use exact captured public legacy artifacts and a frozen candidate; root configuration and software identities are guest-generated, never copied private host keys. Reuse existing authenticated guest preparation, isolation markers, no USB, preserved attempts, and bounded collectors.

- [ ] Capture and validate the actual legacy inventory without root changes; freeze and test an explicit compatibility profile for each enrolled participant before accepting it.
- [ ] In fresh guests prove real modern/legacy adoption, native producers, preserved identities/grants/outcomes, rejected positive job counts, staged bootstrap, changed policy sources, and resumed/rolled-back fault cases at every publication boundary. Include explicit mismatched-participant-generation refusal, unchanged-profile reuse, and refusal when recovery-policy installation follows rather than precedes source capture.
- [ ] Run full serial project and native gates once per final integrated candidate; fix material review findings and rebuild a clean matched artifact. Record digests and skipped checks honestly.
- [ ] Stage and install on the approved participants through serialized root phases. Align the user release while root admission is closed, verify the loaded UI, then require the native acknowledged handoff and matching generation.
- [ ] Exercise actual CLI, output/exit, interactive/status and controller-loss behavior on the existing route. Preserve local auth and ordinary masters. Record completion only when every required participant and runtime check is verified.

## Plan self-review and execution

Tasks cover bootstrap and inventory, modern producers, legacy retirement, preserved configuration, monotonic fences, durable recovery, catalogue integration, real guests, and live verification. Cross-language plan fields and installed client outputs are fixed above. Native and Python source ownership is disjoint; all shared catalogue/CMake edits have one owner.

The owner approved the design and said to proceed. Execute the plan without another planning approval round. Record routine implementation rulings and preserve the approved design's refusal conditions. Stop only for a genuinely new destructive action, an unprovable required safety condition, missing owner presence for a remote dialog, or a failed deployment check requiring recovery.

## Agent Index
- **Status:** retired

<!-- docgraph-retired
plan_id: e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3
path: docs/plans/2026-11-02-remote-privilege-root-upgrade.md
action: retire_with_decision
replacement: docs/architecture/remote-privilege.md
residual_intent: General recovery acceptance is in plans/README.md; further upgrader work is deferred.
evidence: docs/architecture/remote-privilege.md
-->
