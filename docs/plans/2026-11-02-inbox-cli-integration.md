---
kind: plan
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Inbox and ordinary privilege CLI integration implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax to track implementation and verification.

**Goal:** Build genuine inbox registration/freshness and connect ordinary command, interactive launch, and detached status entry points to the existing checked native authority.

**Architecture:** The requester Broker retains held frontend and relay identities, verifies a root-issued seat claim, and permits interactive release only after PICV. A separately supervised seat controller carries bounded approval/freshness messages over a checked existing master. The original requester retains command output and result ownership. Python composes existing adapters; native code owns authority.

**Tech Stack:** Existing C++23 native Broker and seat service; system Python 3.14+ standard library; OpenSSH checked passengers; existing pytest, CTest, Ruff, basedpyright, JavaScript, and shell gates.

**Spec:** [Native integration contract](2026-10-29-privilege-native-integration.md), [remote privilege design](../../plans/remote-privilege-approval-design.md), [current architecture](../architecture/remote-privilege.md), and the owner's request to build remaining-work items 1 and 2 with subagents. The prior reply included interactive launch and detached status within item 2; they remain in this scope.

## Global Constraints

- Work only in this isolated worktree. Preserve the previous staged documentation migration and the user's untracked `privilege/native/build/`.
- No host-root changes, live installation, host service restart, host SSH authentication, or physical key use. Use fixtures and isolated guests for verification. Guest loopback SSH uses only software keys.
- Preserve original requester, two output writers, fresh command approval, native committed-before-release ordering, durable result monotonicity, and no replay/local fallback.
- A cached master is not a live inbox. The seat root service must supervise the exact fixed controller, executable identity, pidfd, and checked master before signing SIC.
- Native PICQ captures the relay's actual local kernel identity; PICS cannot replace it. PICV is required before PILK.
- PIF exchanges bind route, scope, inbox nonce, session nonce, request, target nonce, and challenge digest. They never carry program output or become arbitrary RPC.
- Root policy, enrolled pins, and checked kernel/root responses supply identity and generation. Never infer authority from environment, display labels, caller PIDs, or an unverified status challenge.
- One owner edits each shared surface. Workers do not stage, commit, install, alter gate settings, add suppressions, or launch further agents. Full suites run once per integrated candidate, serially.

## Contract amendments required by existing code

`RootSeatController` already requires operation 7, ADMISSION_PROBE, before popup summon. Add `PIFA\x01` from the registered seat relay through the requester Broker to the exact frontend. It carries the same PIF binding prefix and one canonical PTXQ operation-7 request. The frontend compares its request ID and fresh seat nonce, then calls the existing `TargetExchangeClient.admission_probe(challenge=..., seat_nonce=...)` for the saved challenge. PIFC carries only that operation-7 PTXA success/refusal back to the same relay.

The concrete `InboxFreshnessTarget.admission_probe(*, challenge: SignedTargetChallenge, seat_nonce: bytes) -> SignedTargetAdmissionProbe` decodes `TargetAdmissionProbeSuccess`, checks the target's signature through the existing verifier, and compares all target facts and the exact seat nonce before returning. Keep boot proof (5), observation (6), cancel (3), and terminal approval result (2) distinct. Tests reject a foreign seat nonce, target binding, operation, or response kind. No synthetic admission success is permitted.

Registration is asynchronous. PICV returns typed unavailable while the same challenge is pending. `verify_inbox_registration` retains the verified socket only for that typed refusal. `prepare_inbox` polls this query every 25 milliseconds within the original held deadline, with at most `ceil(remaining_seconds / 0.025) + 1` attempts. Each receive timeout is bounded by the remaining deadline. A matching success ends polling. Expiry, a different refusal, malformed reply, changed binding, disconnect, or local interruption closes the held session. It never repeats PILS, PICH, PICQ, PICS, command submission, or approval. Tests require exactly one PICH, no release before matching success, bounded pending attempts, and closure on every terminal failure. Native release independently rechecks current registration and all existing authority.

## Review Focus

### Original-owner authentication-turn readiness

The guest proof used a private test notification to tell the original requester when native preparation was ready. Production must replace that notification with a read-only Broker query. `PIRT\x01` carries request ID (16), queue ticket (32), and route ID (16), with zero descriptors. `PIRY\x01` success has tag 0, request ID (16), route ID (16), phase byte `0=waiting`, `1=prepared`, or `2=turn-confirmed`, and native remaining command lifetime in nanoseconds (u64). Refusal has tag 1 and the existing typed Error. All replies reject trailing bytes and descriptors. Polling uses a 25-millisecond cadence and the smaller of the first native remaining lifetime and every later reported remaining lifetime; elapsed local time is subtracted, never renewed.

Only the original queued requester or the exact current frontend that owns that delivered dispatch may query its phase. A copied receipt, foreign peer, route, request, or ticket refuses. The phase derives from retained native job/controller state; it is never set by Python. The query does not create, prepare, approve, attach a turn, return output, or change execution state.

The original requester waits for prepared, acquires the existing authentication-turn lock, and calls TATQ once from its own process. A received matching TATA success is required before it sends one `PITA\x01` confirmation containing the same request/ticket/route tuple and zero descriptors. Native accepts PITA once only from that original owner and only after actual turn attachment. `PITY\x01` echoes tag 0, request ID, and route ID; refusals use tag 1 and typed Error. PIRT reports turn-confirmed only after this confirmation. A lost TATA cannot authorize confirmation, and an absent confirmation cannot open seat approval.

The frontend waits for turn-confirmed before depositing the seat approval envelope. Both endpoints poll only PIRT within the existing deadline. Loss or an uncertain TATQ/PITA exchange ends the requester operation as Unknown; it never repeats TATQ, PITA, submission, or approval. Any actual confirmed intent already received by native remains subject to original-owner liveness and all existing precommit checks. Native approval independently checks the attached turn and confirmation; no reply-loss path invents nonexecution.

### Root-rendered configuration for new composition

Public enrollment version 3 adds positive uint64 `policy_generation` from the existing verified profile. Versions 1 and 2 remain readable by legacy components, but the new composition refuses their absent generation. Status and interactive verification use this root-owned value rather than the challenge being verified.

The root renderer also produces `seat-inbox-v1.json` for `/etc/omarchy-privilege/seat-inbox-v1.json`. It maps each local-seat route/key to reviewed broker/host pins, generation, the fixed UID-1000 connection runtime base, and the deterministic existing-master record key. Seat root treats the user-owned record only as a locator and independently validates process, executable, command profile, private files, socket, and no-auth control check. No wire caller supplies a PID, executable, master path, signer, or trust pin.

### PIF transport preserves the interactive control socket

PIF uses bounded push delivery, with no new polling or transport-acknowledgement frames. The first PIFM establishes a separate persistent operation socket from the same exact frontend. Native binds it to that frontend's unique parked PILS role, witness, scope, and inbox. Later frontend PIFC/PIFK/PIFT packets must arrive on that notification socket. It creates no new role. Closing the original PILS role revokes its notification socket and mailbox.

The original PILS/PILK/PILQ socket carries only its existing interactive request/reply traffic. Sending asynchronous PIF there would race terminal queries. Relay boot/observation/admission/cancel frames push to the notification socket; relay PIFU becomes frontend PIFR. Frontend PIFM becomes relay PIFD; frontend PIFC/PIFK/PIFT push to the registered relay. The frontend cannot originate PIFR. Every hop verifies the exact retained peer and immutable binding. Each destination has at most one bounded pending frame; full buffers, EAGAIN, EOF, or role loss revoke the session while preserving committed native outcomes.

- A replacement relay or copied claim must not release a held scope; Task 1 tests same-connection identity and revocation.
- A dead controller or replaced master must not produce SIC; Task 2 tests local root supervision and cancellation.
- Admission, freshness, and approval must bind the same prepared command; Task 3 tests canonical frames, operation restrictions, and every tuple substitution.
- Missing remote metadata must refuse before local authentication; Task 4 tests CLI and wrapper classification order.
- A lost result or output stream must preserve known terminal truth without resubmission; Tasks 3–5 test ownership and exit mapping.

### Task 1: Requester-native inbox authority

**Files:** `privilege/native/broker_server.hpp/.cpp`, narrow `broker.hpp/.cpp` changes, new native PIF wire/state modules, and corresponding `tests/native/privilege/` tests. The native requester worker owns these files and native CMake/gate inventories.

**Interfaces:** Consume existing PIC codecs, canonical SIC parser, RootPolicy, held/released controller state, and fixed signing helper. Produce retained registration, live relay role, required PICV-before-PILK, and bounded PIF mailboxes. The worker records exact new internal signatures before implementation.

- [ ] Pin behavior failures for held registration, pending PICV, missing registration, same-connection SIC, replay/replacement refusal, loss/expiry/maintenance, and cross-bound mailboxes.
- [x] Implement retained native state and canonical PIF parsing without weakening direct result or cleanup ownership.
- [x] Run scoped native tests and the resolved native format/lint/test gate. Supply exact diff, source hashes, gate logs, and review evidence.

### Task 2: Seat-root controller supervision and SIC issuance

**Files:** New native inbox supervisor/issuer/socket modules and tests; `privilege/native/seat_service_main.cpp` and seat-service configuration. Coordinate build registration with Task 1. Packaging remains integrator-owned.

**Interfaces:** Consume enrolled root seat policy/key identity and verified existing-master evidence. Produce a root-supervised fixed UID-1000 controller, exact pidfd/executable/master checks, canonical SIC signing, and close/loss revocation. The worker records the fixed executable/IPC contract before implementation. No user-supplied executable, PID, or signer is accepted.

- [ ] Write and observe failed tests for absent/dead/replaced controller or master, wrong executable, changed route/key/generation, copied handles, and signing after loss.
- [x] Implement the narrow root service and truthful controller readiness. Opening fails unless the controller and passenger are established.
- [x] Run scoped native tests and the resolved gate. Hand exact wire/API fixtures to Task 3 and root packaging integration.

### Task 3: Bounded Python inbox and frontend composition

**Files:** New `lib/privilege_inbox_freshness_wire.py`, inbox client/controller/freshness modules and focused tests; narrow `lib/privilege_scope_client.py` and `lib/privilege_terminal_proxy.py` changes. Shared CLI/catalogue files remain integrator-owned.

**Interfaces:** Consume Tasks 1–2's genuine registration and fixed root service, existing `RootSeatApprovalSession`, `DirectQueuedControllerClient`, `InteractiveScopeClient.prepare_inbox`, and original target clients. Produce bounded PIF codecs, concrete freshness target, controller/frontend loops, and inbox-required interactive entry. Exact public signatures are recorded in the worker's interface report before use.

- [ ] Observe failed canonical/malformed/opcode/tuple tests, asynchronous PICV tests, and approval/freshness cleanup tests.
- [x] Compose the actual native dependencies; missing dependencies refuse rather than succeeding through injected dummy authority.
- [x] Preserve original-owner output, target result verification, terminal state, cancellation, and no retries. Run `make gate` and focused Python tests.

### Task 4: CLI, wrapper, and detached status composition

**Files:** Integrator owns `lib/privilege_cli.py`, `lib/privilege_client.py`, `lib/privilege_router.py`, `bin/privilege-seat`, `bin/pkexec-queued`, new CLI/status runtime modules, their tests, and catalogue/packaging changes.

**Interfaces:** Consume genuine inbox readiness, interactive terminal composition, original requester submission/query, and independently pinned target/requester status adapters. Resolve policy generation from authoritative root state or a narrowly reviewed root query, never from the challenge being verified.

- [ ] Pin failures for default unsupported dispatch, ignored command exit, missing classifier/route/controller, status relay substitution, implicit authentication, and duplicate submission.
- [x] Wire open/list/close, enter/launch, direct run/scoped wrapper, and detached status. Render signed nonzero exits, signals, unknown, and incomplete output honestly.
- [x] Register every new production module/artifact, verify fixed paths/identities, and run scoped Python/shell/install tests and gates.

### Task 5: Integrated review and acceptance

- [x] Run full project and native gates serially on the final candidate. Review code through correctness, failure paths, compatibility, and data-integrity lenses; fix and recheck material findings.
- [ ] Use fresh isolated guests for new runtime acceptance claims. Cover genuine registration, required PICV, approval/freshness, original-owner execution/output, and refusal/loss cases. Preserve all attempts and uncertainty.
- [x] Update architecture, current state, intent, and handoff from actual results. Keep real SSH, physical, onward, broader crash/reboot, and deployment claims separate.

## Progress and evidence

Source integration is implemented. Ruff and basedpyright pass. The install-preparation project run passed 3,908 Python tests with 171 skips in 278.66 seconds. JavaScript and shell tests also passed. The project run includes hidden remote-entry route/key checks, isolated system-Python launcher coverage, root enrollment-v3 validation, candidate dependency closure, and guarded guest fixtures. Independent Python and native code reviews have no remaining actionable production findings after corrections and rechecks.

The native strict all-target build, format, whole-project tidy, and all 85 CTests passed. A parent-loss regression observed failure before the fix and passed after exact retained socket teardown was added. A fresh guest collected bounded production controller/master/PICV evidence. Final approval requires the actual unlocked Wayland seat boundary; no fake compositor or synthetic approval may stand in for it. These checks do not expand the five older accepted guests' claims.

Guest runs exposed and corrected root enrollment-v3 validation, isolated import and candidate dependency closure, an interactive environment mismatch, and verified socket-directory traversal. Interactive requests now leave HOME, USER, LOGNAME, SHELL, and PATH to the native Broker's trusted environment.

Directory handles use Linux `O_PATH` to traverse the root-owned `0711` seat socket parent. They retain all ownership, mode, symlink, socket, and peer checks. Guest-only fixes preserve real loopback SSH, native pre-PICV release refusal, and strict timeout types. The software-key helper changes only the cold-login provider; it cannot supply PICV or command approval.

The completed collection is `.privilege-build/inbox-registration-attempts/registration.GcgRMdna`, frozen at `c58b66ab9ec5b5c0e98bab6d5390fa89103aff9a`. It verifies production PICV, native and frontend refusal before verification, and readiness changing to `closed` after the retained passenger is killed. Its 11 scoped native tests passed.

The collector remains `accepted:false`; PAP2, privileged output and exit status, and installed Wayland UI acceptance were not tested. All 12 attempts remain preserved and are indexed in `.privilege-build/inbox-cli-20261102/guest-attempts.json`. At the integration checkpoint, all 486 non-test inputs matched the successful guest source; the bundle-hash update changed only a test expectation. Later install preparation adds the versioned CLI launcher and its version query. It does not expand this guest's claims. The [current-state digest](../context/current-state.md) records the inactive candidate and root upgrade gap.

The generic Bash backstop also detects pre-existing formatting, strict-header, and `SC2174` findings in `bin/pkexec-queued`; the same checks fail on the committed baseline. The wrapper's project behavioral suite passes. No gate setting or suppression was weakened.
