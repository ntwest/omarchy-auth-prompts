---
kind: plan
status: active
last_verified: 2026-11-01
---

# Direct queued execution bridge implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect the retained direct queued request to real native approval, execution, output binding, and durable outcome truth without transferring ownership of the original interactive scope.

**Architecture:** The installed Broker remains the only OutcomeStore owner. A sealed direct capability binds the original parked F role, the retained S2 owner, and one exact held job. A direct TargetController reuses the existing root-only precommit protection while separately watching F. It publishes only Launcher and OutcomeStore results through a historical association.

**Tech Stack:** C++23, Linux `SOCK_SEQPACKET`, pidfds, eventfds, CMake/CTest, the existing Broker, Launcher, OutcomeStore, and native test harnesses.

**Spec:** [Native integration plan](2026-10-29-privilege-native-integration.md), [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md), [archived handoff](../_archive/handoff/2026-11-01-100130-native-direct-execution-next.md), `.privilege-build/resume-20261101-goal/native-direct-execution-plan.txt`, `.privilege-build/resume-20261101-goal/direct-execution-interfaces.txt`, and `.privilege-build/resume-20261101-goal/proof-acceptance.txt`.

This document defines the current implementation interfaces. It supersedes conflicting signatures in the two scratch design and interface files cited above. Those files remain review history; the task interfaces below govern implementation. The proof acceptance checklist remains required.

## Agent Index

- Goal: Build the bounded native direct execution bridge described here.
- State: Role bindings landed in `6a650f9`; guarded controllers, native publication, and the Launcher watch landed in `a3f1e9d`. Strict-mode server composition and guest proof remain incomplete.
- Scope: `queued_command`, `target_controller`, `launcher`, `broker`, and `broker_server`, with the listed native tests and narrow build dependencies.
- Next: Complete the Task 3 integration amendment, direct routing, cleanup, and final gates before isolated guest acceptance.
- Boundary: The separate isolated-guest acceptance remains required; this component plan does not prove it.

## Global Constraints

- Preserve the installed Broker as the sole owner of real Launcher and OutcomeStore state. Do not replace it with a component, proxy, Python input, public writer, public result setter, fake scoped relay, or dummy output pipe.
- Keep the original registered PILS/PILK socket as the unique F role. Fresh checked sockets from that same live F are operation transport only. PILK and PILQ stay original-socket operations.
- Each newly registered role gets a fresh `DirectQueuedRoleWitness` generation. Revoke its witness before closing any role socket or duplicate. A later same-PID PILS role is legitimate but never inherits an old witness.
- Precommit verification requires live F identity, pidfd, parked socket, witness, original S2 owner, immutable tuple, current policy/key/generation/notice, and deadlines. Result-recipient verification requires the current exact F role but not the precommit deadline or guard.
- Native publication after commit or cancellation uses only a value-owned `DirectQueuedNativeAssociation` and actual Launcher/OutcomeStore truth. It must not require a signed target challenge, live F, witness, original owner, deadline, or queue-map record. A separate real signed supplement remains mandatory for execution-capability matching and approval.
- Use the existing root eventfd plus root `SOCK_SEQPACKET` protective socketpair for `PrecommitSources`. Do not pass F's UID-1000 socket to `PrecommitSources::create`, and do not weaken its root `SO_PEERCRED` check.
- Carry a sealed direct liveness watch into `PrecommitSources::live()`. Launcher must check F and the actual original owner after synchronous Polkit registration, even while the controller event loop cannot run. Keep this watch out of committed-job polling and publication.
- Reserve one of 16 direct preparation slots before native PREPARE claim. `RootPolicy::create` caps the per-UID pending limit at 16 and only admits requester UID 1000. Respect a lower configured limit.
- A failed cancellation or outcome query keeps the exact job retry owner or committed controller. Return Unknown/refusal; never invent `NotStarted`, retry a command, or add OutcomeStore, OAPR, or durable ticket-index recovery.
- Original PILS close keeps its existing owned-S2 close/revoke and shell-lifetime behavior. Direct-command cleanup never owns, closes, revokes, or kills borrowed S2, its shell, parent, or route.
- Do not add inbox/PICV/CLI activation, physical authentication, real SSH, host-root changes, VM execution, live rollout, or a durable recovery migration in this component.
- The A–K isolated-guest proof in `proof-acceptance.txt` remains separate required acceptance. It requires genuine installed-Broker behavior, raw ledger evidence, output cases, and no replay; passing these native tests is not that proof.

## Review Focus

- A copied role FD or same-PID re-registration must not revive an old capability; Task 1 proves generation revocation.
- Any failure after PREPARE claim must leave an exact job owner for durable cancellation retry; Task 3 proves every composition failure path.
- F loss after commit must block F result access but must not stop native polling or publication; Tasks 2 and 4 prove the split.
- F or original-owner loss during synchronous Polkit registration must fail Launcher's post-registration precommit check. A controller check after native commitment cannot repair that gap.
- Original F cleanup must still close owned S2, while direct cleanup must preserve its borrowed S2 and committed job; Task 5 proves both behaviors.
- A missing queue record or failed store query must never create a false terminal result or replay; Task 4 proves historical publication and Unknown/refusal.

### Task 1: Seal the role, capability, and historical association

**Files:**

- Modify: `privilege/native/queued_command.hpp`, `privilege/native/queued_command.cpp`, `privilege/native/broker.hpp`, `privilege/native/broker.cpp`
- Test: `tests/native/privilege/queued_command_test.cpp`, `tests/native/privilege/broker_test.cpp`

**Interfaces:**

- Produces `RootSelectedDirectQueuedRole` and non-copyable `RootValidatedDirectQueuedControllerCapability` with private construction.
- Produces:

```cpp
[[nodiscard]] auto Broker::mint_direct_queued_controller_capability_internal(
    VerifiedDirectQueuedPrepare& prepared, RootSelectedDirectQueuedRole role)
    -> Result<RootValidatedDirectQueuedControllerCapability>;
[[nodiscard]] auto Broker::mint_direct_queued_native_association_internal(
    const VerifiedDirectQueuedPrecommitAuthority& authority, const OwnedJob& job)
    -> Result<DirectQueuedNativeAssociation>;
[[nodiscard]] auto Broker::make_direct_queued_outcome_publisher_internal(
    DirectQueuedNativeAssociation association, OutcomeStore& outcomes)
    -> Result<std::unique_ptr<DirectQueuedOutcomePublisher>>;
```

- Produces capability checks `verify_precommit()` for internal state transitions, `verify_precommit_sender(const KernelPeer&)`, `verify_original_owner_turn(const KernelPeer&)`, and `verify_result_recipient(const KernelPeer&)`, each returning `Result<void>`. The capability retains its immutable notice. Sender checks compare the current kernel-captured peer with the retained F or original owner; checking only retained peers is insufficient.
- Produces value-owned `DirectQueuedNativeAssociation`; it contains immutable request, route, ticket, notice, canonical invocation and digest, original S2 scope, expected original owner, and exact `OwnedJob` identity. Only Broker's earlier verified-preparation authority and the retained native job may construct it; it has no wire decoder. It retains no pointer, reference, or view into a moved capability or preparation record.
- The native association and publisher exist before and independently of target signing or late capability creation. The reservation separately retains an optional real `SignedChallengeV2` supplement after successful signing. Late verified preparation, capability matching, and approval require that supplement; native cancellation publication never does. They may project only matching Launcher/OutcomeStore-confirmed results.

- [ ] Write RED tests that reject a forged, copied, stale, wrong-UID/PID/start/cgroup, wrong-route, wrong-ticket, wrong-notice, or old-witness capability. Include a legitimate same-PID new role with a new generation.
- [ ] Write RED tests that allow only the retained original S2 owner to attach TATQ and allow only the current exact F role to request a direct result.
- [ ] Implement the sealed types and Broker factories. Capability minting consumes late `prepared` only on success and requires its real signed supplement, confirmed writer binding, and prebound protection proof. Create the native association/publisher from the earlier authority and retained job before signing; if construction fails, retain that reservation and retry without dropping its job. Native publication must not consult a live role, guard, deadline, queue record, or signed supplement.
- [ ] Run `privilege_queued_command_test` and `privilege_broker_test` to GREEN.

### Task 2: Add a direct TargetController endpoint

**Files:**

- Modify: `privilege/native/target_controller.hpp`, `privilege/native/target_controller.cpp`, `privilege/native/launcher.hpp`, `privilege/native/launcher.cpp`, `privilege/native/queued_command.hpp`, `privilege/native/queued_command.cpp`
- Test: `tests/native/privilege/target_controller_test.cpp`, `tests/native/privilege/launcher_test.cpp`, `tests/native/privilege/queued_command_test.cpp`

**Interfaces:**

- Consumes `RootValidatedDirectQueuedControllerCapability` and a publisher owned by the preparation record.
- Produces:

```cpp
[[nodiscard]] static auto TargetController::create_direct(
    std::optional<RootValidatedDirectQueuedControllerCapability>& capability,
    std::chrono::steady_clock::time_point deadline,
    TargetControllerOperations& operations,
    std::unique_ptr<DirectQueuedOutcomePublisher>& publisher)
    -> Result<std::unique_ptr<TargetController>>;
[[nodiscard]] auto TargetController::verify_direct_precommit_sender(
    const KernelPeer& peer) const -> Result<void>;
[[nodiscard]] auto TargetController::verify_direct_original_owner_turn_sender(
    const KernelPeer& peer) const -> Result<void>;
[[nodiscard]] auto TargetController::verify_direct_result_recipient(
    const KernelPeer& peer) const -> Result<void>;
```

- `TargetController` owns `std::unique_ptr<DirectQueuedOutcomePublisher> direct_publisher_`. All fallible validation, descriptor setup and allocation precede capability/publisher adoption. Any returned error leaves both in/out owners intact in the preparation record. The final moves and optional reset must be non-throwing. No separately fallible endpoint factory may consume the sole capability first.
- The three controller sender methods delegate to the sealed direct endpoint and refuse other endpoint kinds. Internal tick/source/deadline transitions use retained-state verification without a caller parameter. Every incoming direct seat, turn or result request must use the corresponding current-peer method.
- Produces a move-only `DirectQueuedPrecommitWatch` in `queued_command`. Only the sealed capability or the earlier Broker-verified preparation authority described in Task 3 may mint it. The watch owns a duplicate of the actual parked F socket and retains the exact witness, the value-owned notice, and the shared original-owner guard. That guard already owns the kernel-captured F and original-owner peers and their pidfds. It has no pointer into a moved capability or preparation record, no wire decoder, and no caller-supplied callback.
- The watch checks socket half-close, witness revocation, both retained peers' PID/start/cgroup identity, the original remote route, the guard notice, and deadlines. Its `noexcept` liveness boundary catches guard and classification exceptions and returns false. Factory allocation and descriptor preparation precede capability/publisher adoption.
- `PrecommitSources` retains and duplicates this sealed watch alongside its existing root eventfd/socketpair. Store the notice in immutable shared state prepared before adoption, so later duplication need not allocate or copy notice bytes. Any failure at a `noexcept` duplication boundary becomes a returned error, preserves the original source/controller owner, and never terminates the process. Test guard-check exceptions and duplication failure explicitly.
- The source `live()` check includes the watch, so Launcher's existing checks before and after Polkit registration observe direct liveness without waiting for a controller tick. Existing scoped-relay sources keep their current behavior. Launcher already links `queued_command`; no Broker-to-Launcher dependency cycle is needed.

Launcher must recheck direct liveness after synchronous Polkit registration. The controller event loop cannot signal its root protection while that call blocks. This extends the earlier controller-only design with a sealed source watch; it preserves the existing root peer check and public protocol.

The coordinator's uninstalled `privilege/lab/direct-queued-proof.py` guest harness must exercise that blocking boundary through the actual installed Broker. In a fresh isolated guest, it pins the real Polkit daemon's PID/start/pidfd. It pauses that daemon before real APPROVE and waits for the raw authenticating ledger record. It then injects F exit or half-close, or loss of the original requester while its S2 launcher remains alive. Before native deadlines expire, it resumes the exact daemon through its pidfd in a `finally` path. A missing barrier or timeout fails the test; it cannot count as a successful refusal.

The harness observes the same Broker's exclusive OutcomeStore ownership and the exact request's durable `NotStarted` result after refusal. Combined with the native prohibition on Committed-to-NotStarted regression, this proves the request never crossed durable commitment. It must preserve any ambiguous or failed attempt. No registration callback, pause command, or result setter is installed into production, and this harness runs only in the separately authorized guest-acceptance phase after component review and input freezing.

- [ ] Write RED tests showing that the direct endpoint watches the sealed F pidfd, parked socket, and witness, while `PrecommitSources` still receives the internal root eventfd/socketpair.
- [ ] Write RED tests for precommit loss cancellation, committed F loss with continued polling, and no direct call to scoped-relay revocation, `close_scope`, or SIGKILL.
- [ ] Write RED tests for direct-source loss while registration is blocked: F exit or half-close, witness revocation, and original-owner death or cgroup drift. Prove the post-registration check refuses before durable commitment. Keep genuine root-capability and OutcomeStore cases in the isolated-guest acceptance when ordinary unit fixtures cannot exercise them.
- [ ] Implement the `scoped_relay`/`direct_queued` endpoint branch. Signal direct loss through the existing eventfd and root protective peer. Surround every direct precommit boundary with `verify_precommit()`.
- [ ] Mint and retain the sealed watch before adoption. Preserve it through `PrecommitSources` duplication and require it in Launcher's post-registration precommit check. Never use it to stop committed authentication, execution, polling, or publication.
- [ ] Implement final non-failing capability/publisher adoption and native result polling. Test each factory failure leaves the exact capability and publisher available to the preparation owner. Run `privilege_target_controller_test` to GREEN.

### Task 3: Retain the exact job before direct composition can fail

Strict-mode integration requires protection before challenge exposure. `prepare_and_sign_onward_internal` calls its binder before `approval_challenge_v2`, and production requires live sources at that point. `Launcher::bind_precommit_sources` binds once. A controller created after PIPB must therefore inherit the already-bound protection rather than create and bind another source. Never select disposable-guest compatibility to bypass this ordering.

This amendment governs the remaining Tasks 3–5 and supersedes any earlier assumption that direct protection can first bind after PIPB. Keep the public `create_direct` signature and wire protocol unchanged where possible; change private ownership and proof phases to meet the following contract.

- Reserve a fixed server preparation slot before native preflight/PREPARE claim. Broker mints `VerifiedDirectQueuedPrecommitAuthority` only from the actual released F role/witness, stored delivery/ticket, current POR guard/notice, verified attestation, canonical invocation, and actual original owner/S2. This earlier sealed value authorizes preparation protection, not execution or a fabricated target challenge.
- The real native binder first retains the exact returned `OwnedJob` in that slot, then creates and binds one `DirectQueuedPrecommitProtection`: root eventfd, root protective socketpair, and sources containing the sealed watch. Every later failure leaves a job/protection owner for exact cancellation and publication retry.
- The late verified preparation and capability retain proof of that successful native binding. `create_direct` adopts the same protection and marks sources bound without rebinding. It must reject missing, foreign, or mismatched job/protection proof before adoption; it cannot silently ignore native bind failure or close the original protective peer.
- Split the historical evidence into an immutable native association and an optional real signed-challenge supplement held separately by the reservation. The native association contains request, ticket, route, scope, actual expected owner, notice, canonical invocation, and held-job identity. It permits native cancellation/query publication when source binding or signing fails before a target challenge exists. Execution-capability matching and approval require the real signed supplement; the native publisher never does. Never construct a placeholder signed challenge or a public bare-ID/result writer.
- Separate writer-binding completion from preparation ownership consumption. The current output-binding success flag must not make later capability minting impossible. Mint the capability only after actual native writer binding is confirmed.
- After successful writer binding, transfer or close the queue's command-owned writer originals while retaining receipt, ticket, and status metadata. Launcher retains its bound copies. This lets the original requester observe stdout/stderr EOF without waiting for queue eviction. Never replace the original endpoints or close borrowed S2, reader, shell, or parent descriptors.
- Integrate direct routing and every cleanup path as one coherent server slice. Pending cancellation or publication failure retains its exact owner; committed direct jobs continue polling after F loss. Preserve scoped-relay behavior and Broker/Launcher/OutcomeStore/operations lifetime ordering.

**Files:**

- Modify: `privilege/native/broker_server.cpp`, `privilege/native/broker.hpp`, `privilege/native/broker.cpp`, `privilege/native/queued_command.hpp`, `privilege/native/queued_command.cpp`, `privilege/native/target_controller.hpp`, `privilege/native/target_controller.cpp`, `privilege/native/launcher.hpp`, `privilege/native/launcher.cpp`; corresponding headers and narrow CMake test dependencies only when genuinely needed.
- Test: `tests/native/privilege/broker_server_test.cpp`, `tests/native/privilege/broker_test.cpp`, `tests/native/privilege/queued_command_test.cpp`, `tests/native/privilege/target_controller_test.cpp`, `tests/native/privilege/launcher_test.cpp`

**Interfaces:**

- Consumes the capability and controller factories from Tasks 1–2, retained writers, and the existing verified PREPARE path.
- Produces a private fixed 16-slot `DirectQueuedPreparation` with `selected_role`, `operations`, earlier authority, retained native job, native association, protection, optional signed supplement, late `prepared`, `capability`, `deadline`, `publisher`, and `constructed_controller` ownership. Each transfer leaves exactly one active cancellation/polling owner.
- Also owns the earlier verified preparation authority, native job association, and already-bound protection until the controller takes ownership. Tests must prove binding precedes challenge exposure, happens once, and transfers the same protection; signing failure must retain cancellation ownership without a signed supplement.
- Write real pipe regressions for writer EOF while receipt/status remain queryable, and separate writer-bound versus capability-consumed phases. Test foreign protection rejection and failed cancellation/query retry without replay.

- [ ] Write RED tests for role/authority setup, native preparation, source binding, signing, writer binding, deadline lookup, publisher/controller construction, and ControllerEntry insertion failures. Distinguish failure before a job exists from every failure after the binder retains the native job.
- [ ] Reserve the slot and allocate role duplicates and operations before claim where possible. Retain `OwnedJob` immediately in the native binder before source binding or challenge exposure. Retain the late `VerifiedDirectQueuedPrepare` only after the real signed supplement and native job are verified; do not treat this late proof as the first job owner.
- [ ] Create the native association/publisher from the earlier verified authority and retained job before signing. If setup fails, keep that reservation and retry. Drive exact `Launcher::cancel_job(request_id)` retries and publish only confirmed native cancellation, even when no signed supplement or late capability exists. Durable failure or possible commitment retains the owner and returns Unknown/refusal, never invented `NotStarted`.
- [ ] Insert an empty `ControllerEntry` before noexcept unique-pointer moves. Keep a constructed controller in the preparation record until insertion succeeds. Run `privilege_broker_server_test` to GREEN.

### Task 4: Publish native outcomes and route direct approval safely

**Files:**

- Modify: `privilege/native/broker.hpp`, `privilege/native/broker.cpp`, `privilege/native/broker_server.cpp`
- Test: `tests/native/privilege/broker_test.cpp`, `tests/native/privilege/broker_server_test.cpp`, `tests/native/privilege/launcher_test.cpp`

**Interfaces:**

- Consumes `DirectQueuedNativeAssociation`, `DirectQueuedOutcomePublisher`, the retained direct controller with its real signed supplement, existing seat freshness, `OfflineApprovalVerifier`, and the installed `OutcomeStore`.
- Produces private:

```cpp
[[nodiscard]] auto DirectQueuedOutcomePublisher::publish_from_store(
    const OwnedJob&, const ExecutionResult&) -> Result<void>;
```

- [ ] Write RED tests for pending → Committed → Finished, equal repeated results, verified `NotStarted`, native authoritative Unknown, conflicting terminal results, and Committed → NotStarted refusal.
- [ ] Write RED tests that SBP, SOB, admission probe, and APPROVE call `verify_direct_precommit_sender(peer)` and require the retained F plus native freshness and offline approval. TATQ must call `verify_direct_original_owner_turn_sender(peer)` and accept only the original S2 owner. ACTIVE_RESULT must call `verify_direct_result_recipient(peer)`. Use a different current kernel peer while the retained F remains live to prove the sender checks.
- [ ] Implement publication by reading the associated installed OutcomeStore and requiring equality with the Launcher/controller result. Remove the bare ID/result writer. Do not accept decoded replies, Python input, or a proxy result.
- [ ] Install the publisher before `begin_commit()` and the signed approve reply. Publish Committed first, then native Finished or native Unknown. For ACTIVE_RESULT, use current-F recipient verification; retain polling/publication after F loss.
- [ ] Test missing queue state: native historical publication still succeeds, while an original query with lost queue correlation returns Unknown/refusal. For missing or failed OutcomeStore reads, retain the job or publication retry owner and return Unknown/refusal without replay. Run the three focused tests to GREEN.

### Task 5: Preserve ownership across every cleanup path

**Files:**

- Modify: `privilege/native/broker_server.cpp`
- Test: `tests/native/privilege/broker_server_test.cpp`, `tests/native/privilege/target_controller_test.cpp`

**Interfaces:**

- Consumes `ControllerEntry::Kind { scoped_relay, direct_queued }`, the direct preparation table, and direct controller lifecycle state.
- Produces a result-returning direct-aware replacement for unconditional `clear_active_dependencies() noexcept` clearing.

- [ ] Write RED tests for `tick_controllers`, route close, close-all, fair-client disconnect, unacknowledged expiry, maintenance, admission-handoff failure, activation failure, `clear_active_dependencies`, and destruction.
- [ ] Preserve existing PILS `InteractiveController` owned-S2 close/revoke behavior. Revoke the role witness first. A direct precommit controller enters cancellation retry; a direct committed controller stays retained and polls its root job.
- [ ] Make direct cleanup close only command-owned duplicates and state. It must not close, revoke, or kill borrowed S2, its shell, parent, or route. Keep scoped-relay cleanup unchanged.
- [ ] Declare `ControllerEntry::operations` before `controller`, and declare direct records/controllers after launchers and launchers after outcomes. Drain precommit work, refuse to clear active committed direct jobs, then clear direct records, controllers, launchers, and outcomes in that order.
- [ ] Run both focused tests to GREEN.

### Task 6: Run the native and project gates

**Files:**

- Modify: `privilege/native/CMakeLists.txt` only for the required target-controller-to-Broker library dependency or a genuinely required narrow test-harness dependency. No warning, preset, suppression, or gate-policy change is authorized.
- Test: `tests/native/privilege/queued_command_test.cpp`, `target_controller_test.cpp`, `broker_test.cpp`, `broker_server_test.cpp`, and `launcher_test.cpp`

**Interfaces:**

- Consumes the completed Tasks 1–5 implementation. Produces gate evidence only.

- [ ] Run the five scoped native tests after each task and rerun the exact failing step after every fix.
- [ ] Run the resolved native gate in order: `cd privilege/native && ./gate.sh format`, `./gate.sh lint`, and `./gate.sh test`.
- [ ] Run the project gate: `make gate` and `make test-serial`. Run changed-line suppression checks against the implementation base. Report the governing `cpp-conventions.toml` configuration, every note, and any necessary suppression.
- [ ] Freeze source hashes and seek the required code review. Do not release a guest, use root, start a live service, authenticate hardware, or claim A–K proof acceptance from these checks.

## Separate guest acceptance remains required

The owner has authorized the A–K proof sequence in `.privilege-build/resume-20261101-goal/proof-acceptance.txt` through the active goal. After this component is reviewed, gated and frozen, the coordinator may release the isolated guest attempt. It needs a fresh isolated guest, frozen source/candidate/seed/provider identities, real installed Broker and OutcomeStore ownership, genuine software-seat signatures, original-owner two-stream output, and raw prepared/authenticating/settled ledger evidence. This plan neither starts nor satisfies that sequence.
