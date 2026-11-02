---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Native privilege lifecycle implementation plan

Native profile preparation, activation handoff, recovery, settlement, and boot-guard prerequisites are implemented. The [architecture](../architecture/remote-privilege.md#authentication-and-lifecycle-records-preserve-uncertainty) records current behavior and bounded guest evidence. This plan stays open for its full crash/reboot, replacement, recovery, and rollback acceptance matrix. Source presence and the separate direct-command proof do not close those cases. Earlier draft/task wording below preserves the original contract and sequence.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the native prepared-authority, closed-admission, settlement, recovery, and boot-guard boundaries required by the lifecycle recovery plan without weakening the existing enabled-only production authority checks.

**Architecture:** The native service gets one opaque prepared-authority state. It is valid only while mode is `maintenance` and is verified against the same root-owned boot, epoch, process, mount, image, package, and bus evidence as an active authority. A closed broker and closed seat can start from that state, but neither owns routes, launchers, signers, or an admission gate. The fixed handoff rereads a newly enabled active authority and records the acknowledgement durably. Only then does it install those capabilities and open admission.

**Tech Stack:** C++23, CMake/CTest, existing root-owned policy and scope records, systemd socket activation, stock polkit, Python lifecycle helpers, and the isolated privilege VM.

**Spec:** [Privilege lifecycle recovery plan](2026-10-29-privilege-lifecycle-recovery.md), [native integration plan](2026-10-29-privilege-native-integration.md), and [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md).

## Global constraints

- This is a native Task F dependency plan. It changes no product files until Phase 1 is accepted. Native phase-one work already underway owns `authority_instance.*`, `broker_server.*`, `broker_main.cpp`, `CMakeLists.txt`, and its authority APIs; this plan must be reconciled with that work before any shared-file edit.
- Production equality remains exact: `profile-epoch == authority-record generation == AuthorityInstance.policy_generation == root-policy policy_generation == route policy_generation`. Parser fixtures that accept unequal values, including the existing 17/41 fixture, are parser data only and never become production evidence.
- `current_record()`, `load_active_instance()`, and `verify_instance()` remain enabled-only. No caller, mode switch, or broad `accept_maintenance` option may make an active API accept maintenance.
- A prepared authority is opaque. It has no implicit conversion to `AuthorityInstance`, and no route, launcher, signer, or approval API accepts it.
- Every root helper remains fixed-path, no-argument, empty-environment, null-stdin, bounded-timeout, and root-owned. The Python boundary receives only the exact output contracts already frozen by Task E.
- The reactivation settler and quiescer close admission and uncommitted scopes, settle authentication and outcomes, and retain committed jobs. They never kill, cancel, retry, reauthorize, or call a root job merely to replace a broker.
- Recovery proves the direct Unix peer is the enrolled `ntw` UID and is outside every persisted scope before it requests `org.omarchy.privilege.recover` with fresh `AUTH_ADMIN`. It accepts no routed identity, PID, UID, cgroup, path, descriptor, or environment input.
- A valid `disabled\n` marker is idempotent. A stale, pending, missing, malformed, or mismatched activation acknowledgement selects maintenance with admission closed. A reboot never treats an old acknowledgement as current.
- Use fixtures and the isolated VM only. Do not install, restart a live service, open SSH, touch hardware, authenticate with polkit, or run a full live acceptance sequence.

## Review focus

- A prepared service must not acquire a route or hardware approval capability before durable acknowledgement, even if its process and socket are live.
- A broker crash after committed work exists must produce durable terminal or `unknown` state, never an assumed-empty runtime.
- Recovery must refuse a managed, expired, closed, malformed, unreadable, PID-reused, or ambiguous-cgroup peer before stock polkit is called.
- A positive committed-job count must block replacement without terminating the job or changing authority, policy, generation, or epoch.
- The acknowledgement must be atomically durable before gate-open and must match current boot, all root-owned policy evidence, and the newly active authority.

## Source findings that set the design

1. `authority_instance.cpp` makes `current_record()` reject any mode other than `enabled\n`; `load_active_instance()` and `verify_instance()` depend on it. `BrokerStatusServer::create_with_routes()`, `VerifiedRuntimeEligibility::capture_active()`, `broker_main.cpp`, and `Launcher::create()` therefore cannot construct a maintenance-mode route runtime.
2. `authority_instance.cpp` passes `activate` to `policy-transition`. The Python transition now deliberately refuses legacy `activate`, while its in-process `prepare_activate()` and `publish_enabled()` split already exist. `profile_preparer_main.cpp` still invokes `activate_profile()` and then `verify_instance()`. A native `prepare` operation is required; restoring legacy activate would bypass the acknowledgement boundary.
3. `BrokerStatusServer::quiesce_for_maintenance_internal()` closes admission and scopes but reports only controller state. Its comments expressly say this is not proof that authentication settled. The new settler needs durable authentication and outcome accounting, plus an offline reader for a dead broker.
4. `KernelPeer::enable_capture()` already enables `SO_PASSCRED` and `SO_PASSPIDFD`, and `KernelPeer::receive()` captures UID, PID/start identity, pidfd, cgroup identity, and transferred descriptors. `classify_caller()` is unsuitable for recovery because it relies on active-mode and broker-availability rules. Recovery needs a narrower persisted-scope reader, not a maintenance exception in `classify_caller()`.
5. `seat_service_main.cpp` currently creates `RootSeatHardwareSigner` at startup. Starting that service in maintenance without a new gate could permit hardware approval before acknowledgement. The smallest safe design is a closed-seat startup path. Its per-request gate freshly checks enabled mode, active authority, current policy, and the durable matching acknowledgement before constructing or using a signer.

## Frozen native boundary

The following values are fixed. They are not configuration and are not supplied by Python or a caller.

- Activation record: `/var/lib/omarchy-privilege/activation-transaction-v1`. It is a root-owned `0600` regular non-symlink under the root-owned `0755` shared state directory, is at most 4096 bytes, and uses Task E's ten canonical lines in that order. The parent permits no group or other writes and keeps public lifecycle routing controls readable by the ordinary-user wrapper. Private identity, outcome, and authentication subdirectories retain their `0700` modes.
- Root executables: `privilege-maintenance-settle`, `privilege-reactivation-quiesce`, `privilege-activation-transaction-begin`, and `privilege-admission-handoff`; each takes no arguments.
- Exact successful helper output remains Task E's `settlement=complete active_committed_jobs=<decimal>\n`, ready/blocked quiesce records, `activation=pending\n`, and `admission=opened\n`.
- Recovery socket/service/client and policy action remain the Task E names and paths. The client sends only `PRCR\x01`; success is `PRCA\x01`; refusal is `PRCR\x01` plus the fixed typed refusal. Neither direction transfers descriptors.
- The existing root broker socket stays the fixed broker endpoint. A closed broker can own it with admission latched closed, but all route and status-signing dispatch remains unavailable until handoff installs a freshly verified active runtime.

## File ownership and dependency order

| Area | Future owner | Files |
| --- | --- | --- |
| Prepared authority | native authority owner | `privilege/native/authority_instance.{hpp,cpp}`, `profile_preparer.{hpp,cpp}`, `profile_preparer_main.cpp`, authority/preparer tests |
| Closed broker and handoff | native lifecycle owner, coordinated with phase one | `broker_server.{hpp,cpp}`, `broker_main.cpp`, `maintenance_wire.*`, new lifecycle helper mains, broker tests |
| Durable authentication and outcomes | native lifecycle owner, after the phase-one shared-file handoff | `privilege/native/launcher.{hpp,cpp}`, `privilege/native/outcomes.{hpp,cpp}`, `privilege/native/lifecycle_settlement.{hpp,cpp}`, `tests/native/privilege/launcher_test.cpp`, `tests/native/privilege/outcomes_test.cpp`, lifecycle-settlement fixtures and focused tests |
| Offline scope proof | independent helper owner | new `offline_scope_admission.*`, fixtures and focused tests |
| Closed seat | native lifecycle owner | `seat_service_main.cpp`, new `seat_activation_gate.*`, seat tests |
| Recovery package and bridge | Task F integrator | recovery source files, systemd units, policy action, `install-root.py`, manifests, installation tests |
| CMake, executable registration, gate, and final VM composition | one integrator | `privilege/native/CMakeLists.txt`, installer catalogues, VM plumbing |

Independent record and offline-reader work may proceed in parallel after Phase 1 accepts their schemas. Only the integrator changes CMake or combines the shared broker, authority, and packaging files. Every shared-file change waits for the native phase-one owner to rebase or hand off first.

## Phased work

### Phase 1: Freeze the prepared authority and lifecycle record schemas

**Files:** No product-file change. Record the accepted source/test ownership in the coordinator record only; the integrator reserves future CMake registration without editing it.

**Acceptance contract:** The authority owner accepts a move-only `PreparedAuthorityInstance` that privately retains the validated authority record and manifest evidence. `load_prepared_instance()` and `verify_prepared_instance(const PreparedAuthorityInstance&)` are maintenance-only. They run the complete existing root, boot, epoch, process start, mount namespace, image/device/inode, package, service configuration, and bus checks against a `maintenance\n` record. `AuthorityInstance`, `load_active_instance()`, and `verify_instance()` remain unchanged and enabled-only.

- [ ] Accept the opaque type, canonical activation record, fixed preparer argv/output/order, and exact production generation equality. The active APIs have no maintenance switch.
- [ ] Accept the fixture names and expected refusals before a source file changes: matching maintenance record; mode, boot, common generation, root-policy generation, process start, mount, image, package, and bus mismatch; reordered, duplicate, missing, extra, oversized, symlink, wrong-owner, wrong-mode, leading-zero, and stale-boot transaction records.
- [ ] Record that one integrator owns `CMakeLists.txt` and gates. No implementation starts until this phase is accepted.

### Phase 2: Implement the prepared authority and transaction records

**Files:** Modify `privilege/native/authority_instance.{hpp,cpp}`, `profile_preparer.{hpp,cpp}`, and `profile_preparer_main.cpp`. Create `privilege/native/activation_transaction.{hpp,cpp}`, `tests/native/privilege/activation_transaction_test.cpp`, and `tests/fixtures/privilege/activation-transaction-v1.json`. The integrator alone adds the targets to `CMakeLists.txt`.

- [ ] Write compile-time tests proving a prepared instance is not convertible to `AuthorityInstance` and cannot call route, launcher, or eligibility constructors.
- [ ] Add the accepted maintenance-record mismatch fixtures. Each rejects before a capability is returned.
- [ ] Implement the canonical transaction parser/writer and test same-directory temporary-file write, file fsync, atomic rename, and directory fsync through syscall seams.
- [ ] Freeze the two-owner preparation contract. The native authority owner changes `authority_instance.*` and the preparer; Task E owns `policy-transition` and `lifecycle.py` mapping. Native `prepare IMAGE ENROLLMENT REVIEW` captures the profile, invokes only fixed root `policy-transition prepare /var/lib/omarchy-privilege/policy/profile.squashfs <image_sha256> <verity_sha256> <profile_id> <boot_sha256> <profile_epoch>`, and accepts only `prepared profile_id=<128hex> profile_epoch=<decimal> active_instance_generation=<decimal> authority_instance_sha256=<64hex>\n`. The Python `prepare` CLI calls `Transition.prepare_activate()` and emits that line; lifecycle maps every field into `PreparedActivation`, starts only closed services, writes pending, and calls its owned `publish_enabled()` after the pending reread. There is no `publish`, `publish-enabled`, or legacy `activate` CLI, and the preparer never publishes enabled.

### Phase 3: Start broker and seat with admission closed

**Files:** Modify `privilege/native/broker_server.{hpp,cpp}`, `privilege/native/broker_main.cpp`, `privilege/native/seat_service_main.cpp`, and their focused tests. Create `privilege/native/current_policy_witness.{hpp,cpp}`, `privilege/native/seat_activation_gate.{hpp,cpp}`, and their focused tests.

**Interfaces:** Add an explicit closed-runtime factory that accepts only `PreparedAuthorityInstance`. It creates the fixed root endpoint with `admission_closed=true`, no `Broker`, no `Launcher`, no `VerifiedRuntimeEligibility`, no status signer, and no route/classification operation. It may serve only the root lifecycle controls needed to settle or hand off. `create_with_routes()` stays active-only and retains its current `verify_instance()` call.

- [ ] Test that every public route, relay, requester-proof, status-signing, prepare, and classify frame returns refusal from a closed server without constructing active dependencies.
- [ ] Have the closed broker atomically produce `/run/omarchy-privilege-broker/current-policy-witness-v1` from root-owned prepared authority, root policy, enrollment, current boot, and image evidence. It uses the eight canonical Task E witness lines, root ownership, no symlink, and bounded canonical bytes. It is a witness only; it cannot open admission or make a prepared authority active.
- [ ] Add a root-only handoff entry point to the closed server. It may run only with mode `enabled\n`, a current matching pending transaction, and a fresh `load_active_instance()`/`verify_instance()` result. It then rereads root policy, checks all five common generations, captures `VerifiedRuntimeEligibility`, constructs route/launcher/signer dependencies, and retains the exact active bindings before it can acknowledge or open a gate.
- [ ] Add a closed-seat request gate. Before any hardware signer is created or called, it rereads enabled mode, active authority, root policy, current boot, and the same durable acknowledged transaction. It rejects absence, pending, stale boot, changed evidence, and gate-closed state. This is a per-request check; it does not treat a seat process started in maintenance as enabled.
- [ ] Test broker and seat startup in maintenance, then prove no hardware or remote authorization occurs before acknowledgement. Test changed authority or policy between enabled publication and handoff; both services remain closed.

### Phase 4: Make settlement and replacement durable

**Files:** After the Phase 1 shared-file handoff, the native lifecycle owner modifies `privilege/native/launcher.{hpp,cpp}`, `privilege/native/outcomes.{hpp,cpp}`, `privilege/native/broker_server.{hpp,cpp}`, and `privilege/native/maintenance_wire.{hpp,cpp}`. It creates `privilege/native/lifecycle_settlement.{hpp,cpp}`, `privilege/native/maintenance_settle_main.cpp`, `privilege/native/reactivation_quiesce_main.cpp`, `tests/native/privilege/lifecycle_settlement_test.cpp`, and its fixtures. It also extends `tests/native/privilege/launcher_test.cpp` for the authentication write hooks and `tests/native/privilege/outcomes_test.cpp` for the v3 `unknown` codec and lifecycle scan. The Phase 7 integrator is the only owner of `privilege/native/CMakeLists.txt`; this phase does not edit it.

**Interfaces:** Reuse the existing root-owned `OutcomeStore` at `/var/lib/omarchy-privilege/outcomes`: its `OAPR` v3, 0600 per-request records, `outcomes.lock`, atomic writer, and committed child PID/start/namespace checks remain the sole outcome source. Add only `/var/lib/omarchy-privilege/authentication-settlement-v1/`, root `0700`, containing one root `0600`, non-symlink `<32-lowercase-hex-request-id>` file of at most 1024 bytes. Its exact ordered keys are `version=1`, `request_id`, `route_id`, `scope_id`, `caller_uid`, `caller_pid`, `caller_start_identity`, `caller_cgroup`, `broker_pid`, `broker_start_identity`, `boot_sha256`, `profile_epoch`, `policy_generation`, and `state=prepared|authenticating|settled`; IDs are 32 lowercase hex, boot is 64 lowercase hex, and numeric fields are positive decimal without leading zero. Every create/replace uses a no-follow parent descriptor, same-directory 0600 temporary, file fsync, atomic rename, and directory fsync.

`Launcher::prepare_job()` writes the authentication record in `prepared` before exposing a challenge. `Launcher::begin_commit()` changes it to `authenticating` and fsyncs before `PolkitAgent::register_parent()` can cause an authentication exchange, then to `settled` after that exchange has a receipt or a terminal refusal. It retains the existing order in which `OutcomeStore::commit()` atomically persists the committed child before `write_exact(..., 'G')` releases the child. The scanner's only new OAPR v3 state byte is `unknown=7`, written only by its root lifecycle method. It may mark an uncommitted prepared/authenticating record settled only after validating its broker PID/start is dead and writing the paired unknown outcome; it never calls it `NotStarted`. It scans every owned OAPR/authentication/scope file; an absent, malformed, foreign-owner, wrong-mode, unreadable, or process-ambiguous record is refusal, never empty runtime.

- [ ] Add the root-only `OutcomeStore` lifecycle scan and `unknown` record state using its existing v3 codec and writer, not a second outcome ledger. It verifies each committed child with the current boot, PID namespace, PID, and start identity; a matching live child remains committed and increments the blocked count, while a dead, changed, or unverifiable child becomes a durable `unknown` without retry.
- [ ] Reuse the existing root-only maintenance frame only for an online broker. With no broker, the helper scans the fixed authentication directory, `OutcomeStore`, and existing scope records directly; it does not connect, create a route, or treat a missing endpoint as empty.
- [ ] Test ready-live-old-broker, ready-dead-broker-durable-state, blocked-one-active-job, blocked-many-active-jobs, unsafe-state, timeout, and crashed-after-commit cases. Assert `job_kill_attempted=false` in every fixture and assert no policy or epoch action happens on blocked output.
- [ ] Test that a successful settler never claims authentication or outcome settlement solely because `BrokerMaintenanceStatus` has closed scopes.

### Phase 5: Begin, acknowledge, and open one transaction

**Files:** Modify the Phase 2 transaction module and Phase 3 closed broker. Create `privilege/native/activation_transaction_begin_main.cpp`, `privilege/native/admission_handoff_main.cpp`, and focused tests.

**Interfaces:** The begin helper requires secure maintenance mode, matching prepared authority and current witness, and a running closed broker endpoint. It gathers every field from root-owned sources, atomically writes `state=pending`, and emits `activation=pending\n`. One broker `admission_handoff_mutex` guards every public route, relay, proof, status-signing, and seat approval dispatch. Handoff holds it while the gate is closed, freshly verifies the enabled-only active authority and all common generations, installs active dependencies, atomically writes acknowledged, opens the gate, and successfully writes `admission=opened\n`; only then may another dispatch acquire the mutex.

- [ ] Test that begin refuses active, disabled, missing prepared state, any generation mismatch, broker endpoint absent, endpoint already open, or a caller-supplied record field.
- [ ] Test the handoff order: current matching pending record; fresh enabled-only verification and all common generations; active dependencies installed; atomic acknowledged write; gate-open; successful reply; dispatch unlock. The route and closed-seat gates require both their in-memory state and the durable matching acknowledgement; no key access occurs before acknowledgement.
- [ ] Never restore pending after acknowledgement. A failed gate-open leaves acknowledged with gate closed. A live reply-write failure after gate-open closes admission, persists maintenance, and calls the durable settler before releasing `admission_handoff_mutex`; it preserves any committed outcome and never retries or labels it unstarted. A process crash before reply success leaves the mutex unreleased and the endpoint absent, so the boot guard selects maintenance. Fixtures inject crashes before acknowledgement, after acknowledgement, after gate-open, after reply write, and after one admitted command commits. They prove no command enters before reply success; an admitted command retains its OAPR committed/terminal/unknown outcome, blocks replacement while its exact child is live, and is never retried.
- [ ] Test simultaneous handoffs. One root-side serialization lock admits one acknowledgement; the other request refuses without changing the record or opening a second gate.

### Phase 6: Admit recovery without the broker

**Files:** Create `privilege/native/offline_scope_admission.{hpp,cpp}`, `recovery_admission.{hpp,cpp}`, `recovery_service_main.cpp`, `recovery_client_main.cpp`, `tests/native/privilege/recovery_admission_test.cpp`, and `tests/fixtures/privilege/recovery-admission-v1.json`. Modify `scope.*` only to extract its existing secure record parser and PID/cgroup probes; do not change `classify_caller()` semantics.

**Interfaces:** `classify_recovery_peer(const KernelPeer&) -> Result<RecoveryAdmission>` first loads the sole root-enrolled `ntw` identity and requires its captured real UID. The offline reader then checks the captured pidfd, PID/start identity, and cgroup against every existing 0600 scope record. It returns admit only for a positive unscoped result; active, expired, closed, missing, malformed, unreadable, changed-pidfd, or ambiguous-cgroup evidence refuses. It does not call broker availability or active scope classification.

- [ ] Use a systemd-activated `SOCK_SEQPACKET` listener with `KernelPeer::enable_capture()` before receiving the fixed five-byte frame. Reject extra bytes, SCM descriptors, truncated control, and a second request.
- [ ] Test `unscoped`, `non-ntw`, `active`, `expired`, `closed`, `missing`, `malformed`, `cgroup-mismatch`, `pid-reuse`, and `broker-down`. Every refusal asserts `polkit_called=false`.
- [ ] After positive admission only, build the polkit `unix-process` subject from the captured peer, request non-retained `AUTH_ADMIN` for `org.omarchy.privilege.recover`, and execute only fixed `install-root.py recover-to-disabled` with an empty environment. No identity or authorization result crosses into Python.
- [ ] Test rejected authorization, helper refusal, and broker-down settlement. No case invokes a router, generic systemd authorization, `sudo`, `pkexec`, or a caller-selected command.

### Phase 7: Package and prove the closed lifecycle

**Files:** Modify `privilege/native/CMakeLists.txt`, `privilege/packaging/install-root.py`, `privilege/packaging/omarchy-privilege-boot-disable.service`, packaging manifests, and `tests/test_privilege_install.py`. Create the three recovery package assets named by Task E and isolated-VM cases owned by the integrator.

- [ ] Register all new targets and focused tests in one integration change. Do not change compiler flags, presets, `.clang-format`, `.clang-tidy`, or `cpp-conventions.toml`.
- [ ] Install the four no-argument lifecycle executables and recovery client/service only at their fixed paths. Verify manifest catalogue entries, modes, owners, symlink refusal, socket activation, and that the recovery action is present in both root policy source views.
- [ ] Wire `install-root.py` only to the frozen lifecycle operations. Keep real/effective-root checks, marker validation, fixed path, empty environment, null stdin, bounded timeout, and rejection of extra argv.
- [ ] Change the installed boot unit from its current fixed `disable` call to fixed `boot-guard`. The bridge accepts that one explicit operation, and the VM proves a valid disabled marker returns without settlement or epoch mutation while every old, pending, missing, malformed, or mismatched acknowledgement selects maintenance with admission closed.
- [ ] Prove in the isolated VM: maintenance closed start; prepared witness; pending before enabled; durable acknowledgement before admission; seat refusal before acknowledgement; epoch 1→2 and 2→3; stale acknowledgement after reboot; positive-job replacement block; broker-down recovery; disabled-marker idempotence; and rollback marker-last ordering.
- [ ] Run the native gate and affected Python installation tests after integration. The resolved native gate is `./gate.sh format`, `./gate.sh lint`, then `./gate.sh test` with `config: gate=explicit tidy=shipped format=.clang-format std=23 exceptions=unknown overrides=0`. Run the repository Python gate separately as required by `CLAUDE.md`.

## Dependency checkpoints

1. Phase 1 schema acceptance is required before any native lifecycle code begins.
2. Phase 2 supplies the prepared authority and transaction writer but does not publish enabled or create active route capabilities.
3. Phase 3 consumes Phase 2 and starts only closed broker and seat paths.
4. Phase 4 must complete before Task E can use settlement or replacement outputs.
5. Phase 5 requires Phases 2–4 and is the only path from closed startup to admission open.
6. Phase 6 is independent of a live broker but depends on the extracted secure scope-record reader and the Task E fixed recovery bridge.
7. Phase 7 alone changes CMake, installer catalogues, and VM composition.

## Corrections required in coordinating plans

- The present lifecycle sequence calls the native preparer `activate`, but that command reaches `activate_profile()` and enabled-only `verify_instance()`. Replace it with the Phase 2 fixed `prepare` command and parse its prepared-only output. Do not revive legacy `policy-transition activate` or expose `publish_enabled` as a generic CLI.
- A sequence that starts the current seat service during maintenance has an unguarded `RootSeatHardwareSigner`. Use the Phase 3 closed-seat request gate; do not label the present seat service safe merely because the broker admission gate is closed.
- A dead broker cannot prove settlement using `BrokerMaintenanceStatus`. Task E must wait for Phase 4's durable online/offline settler, not infer an empty runtime from a missing endpoint.
- Task E's witness validation must require the existing common-generation equality in addition to its separate serialized fields. A valid fixture with parser numbers such as 17/41 is not a valid production witness.

## Plan self-review

- The plan preserves active enabled-only authority verification and introduces a separate prepared type rather than a maintenance bypass.
- Each Task E native dependency has one owner, root-owned inputs, an exact helper boundary, and a focused fixture matrix.
- The plan names the current contradictions, changes only the smallest affected boundary, and does not claim a live or VM proof has run.
- No task permits a committed root job to be killed for quiescence or lets recovery fall back to a broker, route, or generic systemd authorization.

## Execution handoff

Prepared-authority and durable-record source prerequisites are integrated. Resume at the remaining acceptance matrix described in the opening summary. Preserve the accepted contracts and require reviewed, isolated evidence for new runtime claims.
