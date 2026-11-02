---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Remote privilege parallel delivery implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver normal remote command entry, interactive scopes, status recovery, consistent prompts, permanent maintenance and full acceptance through independent work tracks.

**Architecture:** One integrator owns shared dispatch and release composition. Up to three workers build separate components against agreed interfaces. The integrator keeps physical authentication and live rollout in one queue.

**Tech Stack:** System Python 3.14+ and standard library, existing native C++, OpenSSH, stock polkit, QML/JavaScript, pytest and native test fixtures.

**Spec:** [Remote approval design](../../plans/remote-privilege-approval-design.md), [verified rollout](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md), and [connection implementation](../architecture/remote-privilege.md).

This is a coordination plan. It defines ownership, dependencies, contracts and acceptance. Each track needs a reviewed implementation plan with exact new signatures and tests before product code starts. The ordinary-SSH entry proposal also needs a design amendment; the current design explicitly excludes plain SSH scope propagation.

The owner resumed source integration on October 31. The [archived handoff](../_archive/handoff/2026-11-01-100130-native-direct-execution-next.md) records the accepted source slices, exact evidence and native execution work then remaining. Task F remains unfinished. Older unchecked task boxes preserve task detail; they do not establish that accepted component code is missing.

The [bounded software-seat proof](../proof/2026-11-01-direct-queued-software-seat-proof.md) now covers Broker-owned original-requester approval, native execution, retained output and durable settlement in isolated guests. Inbox/PICV, CLI, real SSH, physical approval, onward behavior and crash/reboot recovery remain separate Task F work.

The completed direct queued bridge, codecs, and prepared-output plans have been promoted to [architecture](../architecture/remote-privilege.md). Their [retirement record](../context/decisions.md) preserves the evidence. The [intent map](../context/intent-map.md) is the current ordered list of remaining work. A–E have integrated component source; Task F and its acceptance obligations remain incomplete. Historical boxes below preserve contract detail and are not a missing-code inventory.

## Global Constraints

- The installed main release `df471d8` is the working baseline. Only the direct laptop true path has this live acceptance, with main approval and key 0407.
- Keep transport authentication separate from command approval. Preserve the one-hour transport default, 24-hour maximum and original expiry. Each command keeps a fresh request, signature and 120-second approval route.
- Ordinary SSH support must use an explicit approval-enabled command tree. Do not attach existing unrelated processes or silently reinterpret an ordinary SSH socket as the checked approval channel.
- Root broker records and kernel process/cgroup membership remain authoritative. Environment variables, copied descriptors and display labels cannot establish scope membership.
- Unknown results never trigger automatic command resubmission or local authentication fallback.
- No worker installs on a live machine, restarts a live service, opens hardware authentication or changes enrolled pins. Root rollout is a separate supervised phase.
- Preserve basement root SSH's source restriction and forwarding prohibitions. Preserve existing keys and local authentication.
- Use separate worker worktrees and commits. Workers must preserve others' edits. One integration owner controls shared files. Preserve the existing untracked native build directory.
- Full suites run once per integrated candidate, serially. Workers run their scoped gates and tests. Use fixtures for malformed inputs and wrong-PIN cases. Never intentionally spend a real PIN retry.

## Review Focus

- A lost remote scope must refuse before local pkexec authentication. Track A tests classification failure and missing route details.
- Terminal loss, reparenting and closed inherited descriptors must preserve scope rules. Track B tests these with children, grandchildren and unrelated siblings.
- A lost result may follow successful execution. Track D proves status queries cannot submit a command again.
- Display changes must preserve verified command identity and cancellation. Track C tests hostile arguments, stale cards and detail disclosure.
- Maintenance failure must preserve a recoverable refusal state and monotonic epochs. Track E proves failure ordering before live deployment.

## Task 0: Agree contracts and prepare worker plans

**Owner:** Integrator. This precedes parallel product edits.

**Files:** Amend `plans/remote-privilege-approval-design.md`; create track plans under `docs/plans/`. Reserve shared files listed below before dispatch.

- [ ] Amend the design for explicit entry from an ordinary SSH session. Recommended behavior: start a new approval-enabled subshell after login; existing siblings and already-running agents stay outside it. Plain onward SSH still does not carry scope. Agree command syntax and approval-seat selection before implementation.
- [ ] Freeze the general command result contract around existing `Invocation`, `SignedTargetExecutionResult` and `RunSessionUnknownOutcome`. Preserve nonzero exits, signals, stdio and possible-execution outcomes; remove the demo's true-only and exit-zero assumptions only in the new general path.
- [ ] Freeze interactive launch messages, descriptor ownership and order, PTY and non-PTY behavior, cwd/environment rules, terminal signals, and closure. Define how frontend entry locates an enrolled route. Define which scope and request deadlines root policy permits.
- [ ] Freeze status request lookup, requester proof RPC, pinned exchange and display/exit mapping. Reuse `StatusRecoveryRequest`, `RecoveredStatus` and the existing signed status protocol.
- [ ] Keep the existing verified card payload stable for presentation work. Agree which details remain visible and which move into diagnostics. Retain full internal request identifiers for correlation.
- [ ] Freeze maintenance/reactivation inputs and rollback completion criteria: current boot, advanced epoch, policy generation, reviewed profile, authoritative pins and settled command outcomes.
- [ ] Approve the amendment and review each track's implementation plan. Publish shared test vectors before workers implement dependent code.

## Task A: Build the general command runtime

**Component plan:** [Entry runtime](2026-10-29-privilege-entry-runtime.md).

**Owner:** Python command worker. **Starts:** Wave 1, after Task 0.

**Exclusive files:** Create `lib/privilege_entry_runtime.py` and `tests/test_privilege_entry_runtime.py`. Driver/session observer hooks and their tests belong to F; A consumes the released interfaces. Keep the fixed demo as a regression path.

**Consumes:** `ManagedMasterProvider.ensure/verify`, root-selected enrollment, `TargetInvocationInspector.inspect`, and `PrivilegeRunDriver.run(*, request_id: bytes, invocation: Invocation) -> SignedTargetExecutionResult`.

**Produces:** A general enrolled-command composition and authenticated result rendering. Its exact entry signature is fixed in the Task 0 child plan. Shared CLI and wrapper integration belongs to the integrator.

- [ ] Observe failing tests for supported argv, nonzero exit, signal, stdio, a lost result after commitment, and classification refusal before local authentication.
- [ ] Extract the working direct composition without granting wider policy permission or reusing an approval. Keep route opening/closure and cleanup failures explicit.
- [ ] Pass the Python gate, focused execution tests and independent review. Commit an independently testable adapter.

## Task B: Build interactive scoped launch

**Component plan:** [Interactive scope](2026-10-29-privilege-interactive-scope.md).

**Owner:** Native scope worker. **Starts:** Wave 1, after Task 0; can run alongside A and C.

**Exclusive files:** `privilege/native/scope.hpp`, `privilege/native/scope.cpp`, `tests/native/privilege/scope_test.cpp`. New native launch modules must be named in the child plan before dispatch. Shared broker dispatch/build files remain integrator-owned.

**Consumes:** The agreed launch/descriptor contract, existing root-owned cgroups and kernel caller identity. The existing launcher is headless and cannot be treated as an interactive shell implementation.

**Produces:** A tested native interactive launch backend and versioned launch/descriptor fixtures. B hands those fixtures and required wire changes to F. F owns the Python codec and changes to `RouteClient.launch(LaunchRoute) -> RouteScope` and `RouteClient.classify() -> RouteClassification`; B does not edit that shared wire surface.

- [ ] Observe failing tests for PTY and pipe stdio, cwd/environment policy, signal delivery, terminal loss and exit status.
- [ ] Prove child/grandchild routing, descriptor closure/reacquisition, reparenting, sibling isolation and refusal after scope expiry or broker restart.
- [ ] Pass the native gate, focused Python tests and independent review. Provide fixture launch exchanges for A and the integrator.

## Task C: Make authentication prompts consistent

**Component plan:** [Prompt consistency](2026-10-29-privilege-prompt-consistency.md).

**Owner:** UI worker. **Starts:** Wave 1 after the existing payload contract is frozen; can finish before command integration.

**Exclusive files:** Canonical `ssh-askpass/plugin/PrivilegeCard.qml`, `PrivilegeModel.js`, `AskpassModel.js`, `shell.qml`, and their model tests; `polkit-dialog/PolkitAgent.qml`, `PolkitModel.js`, and their model tests. Installer-owned generated/shared copies are not edited directly.

**Produces:** Consistent machine, account, command, selected-key and next-action presentation. Request/Job IDs move out of the primary display into diagnostics; verification and cancellation identifiers remain unchanged.

- [ ] Review fixture layouts for SSH login, command approval, PIN/touch, waiting, cancellation, failure and completed states.
- [ ] Test long or hostile arguments and control-character refusal. Test stale cards and exact cancellation. Keep SSH authentication visibly distinguishable from root-command approval.
- [ ] Pass JavaScript model tests, visual fixture review and independent code review. Live shell restart stays with the integrator after authentication settles.

## Task D: Wire detached status recovery

**Component plan:** [Status recovery](2026-10-29-privilege-status-recovery.md).

**Owner:** Python status worker in C's released slot. **Starts:** Wave 2 after C finishes; does not wait for live command rollout.

**Exclusive files:** `lib/privilege_status_client.py`, `lib/privilege_status.py`, `lib/privilege_status_wire.py`, their tests; create `lib/privilege_status_transport.py`, `lib/privilege_status_native.py`, `lib/privilege_requester_status_proof_wire.py`, and their tests. Request changes to native status modules through the integrator if required.

**Consumes:** `StatusRecoveryClient(verifier, exchange, signer).recover(StatusRecoveryRequest) -> RecoveredStatus`. `StatusExchange(bytes) -> bytes` uses an already authenticated pinned channel; requester proof comes from the root requester broker.

**Produces:** A production status adapter for the integrator's CLI dispatch. Native target and requester status hooks already exist in source; do not rebuild them from an outdated detached-hook comment.

- [ ] Observe failing tests for a replacement frontend process, expired/disconnected execution routes, exact requester ownership, changed broker pins, replay and transport failure.
- [ ] Prove at most one challenge and one answer, unknown results on failure, and zero execution submissions or implicit authentication from a status query.
- [ ] Pass the Python gate, focused protocol/native integration fixtures and independent review. Supply result fixtures to C and the integrator.

## Task E: Finish maintenance, reactivation and rollback

**Component plan:** [Lifecycle recovery](2026-10-29-privilege-lifecycle-recovery.md).

**Owner:** Lifecycle worker in B's released slot. **Starts:** Wave 2 after B finishes. Its backend can develop independently of D.

**Exclusive files:** `lib/privilege_root_lifecycle.py`, `privilege/packaging/lifecycle.py`, `privilege/packaging/policy-transition`, `privilege/packaging/broker-control.py`, `privilege/packaging/privilege-policy-maintenance.hook`, and focused lifecycle/maintenance tests. The child plan names any additional owned service asset.

**Consumes:** Task 0's epoch/profile/recovery contract and authoritative command outcomes.

**Produces:** Permanent reactivation after maintenance and executable rollback. Current initial activation is epoch-1-only; rollback is modeled but its installed executor still refuses.

- [ ] Observe failing tests for epoch advancement without reset, refused admission during maintenance, committed commands, failed policy activation and failed rollback stages.
- [ ] Prove rollback ordering: close routes, settle authentication/outcomes, restore stock authority/policy behavior, then remove the installed marker last.
- [ ] Pass scoped gates and independent review, then prove update/reboot/rollback in isolated VM fixtures. No live authority experiment or one-off generation reset is a substitute.

## Task F: Integrate, validate and release

**Completed components:** [Prepared output, direct codecs, and native bridge](../architecture/remote-privilege.md). **Open plans:** [native integration](2026-10-29-privilege-native-integration.md) and [native lifecycle](2026-10-29-privilege-native-lifecycle.md). Lifecycle source prerequisites are integrated; the wider fault/reboot acceptance remains open.

**Owner:** Integrator. Fixture preparation can run as worker slots free; physical execution is serial.

**Reserved shared files:** `lib/privilege_entry_contracts.py`, `lib/privilege_run_driver.py`, `lib/privilege_run_session.py` and their tests; new `lib/privilege_scope_launch.py` and `tests/test_privilege_scope_launch.py`; `bin/privilege-seat`, `bin/pkexec-queued`, `lib/privilege_cli.py`, `lib/privilege_client.py`, `lib/privilege_router.py`, `lib/privilege_route_client.py`, `lib/privilege_install.py`, `install.py`, enrollment composition, `privilege/native/broker_main.cpp`, `privilege/native/broker_server.cpp`, native wire/build declarations, `privilege/packaging/install-root.py`, packaging manifests and machine notes.

- [ ] Integrate A and B first for a complete normal command and scoped-shell path. Wire the broker's complete authenticated classification into dispatch; do not discard the route identity or infer local routing from a missing descriptor.
- [ ] Integrate C and D, then E. Commit each integration boundary. Run one full suite and the applicable native gate for the combined candidate. Resolve review findings before staging a release.
- [ ] Build the acceptance matrix: eight direct seat/key/target combinations, plus laptop approval of main-to-basement onward execution with both keys. Each scenario needs two distinct approved invocations and exact root outcomes/route cleanup.
- [ ] Prove scope isolation and failure behavior using fixtures/VMs first: cancel, expire, lock, lose transport, restart services, lose result delivery and issue simultaneous reverse requests.
- [ ] Stage reviewed role digests and matched user/native artifacts. Perform supervised installation and serialized key tests. Preserve existing ordinary SSH masters. Never overlap hardware prompts.
- [ ] Verify maintenance/reboot/rollback and ordinary local authentication. Record per-machine installed versions, evidence, and remaining exceptions. Update the scoped handoff.

## Schedule and completion

1. Task 0 fixes interfaces and produces the component plans. Product implementation starts only after those contracts are approved.
2. Wave 1 runs A, B and C concurrently. The integrator owns shared composition and reviews incoming commits.
3. Reuse slot 1 for A/B integration fixtures after A and B are ready. Reuse slot 2 for E only after B releases it. Reuse slot 3 for D only after C releases it. These are replacement assignments, not additional workers. F integrates A/B only after both reviewed deliverables and their descriptor fixtures pass.
4. Task F combines components and performs the supervised acceptance sequence. Native root rollout and physical key use are serialized.

The first useful release is normal command entry plus an explicit scoped shell and consistent prompts. Status recovery is required before broad deployment; maintenance/rollback must pass before treating the system as ready for everyday use. Partial milestones remain labeled experimental.
