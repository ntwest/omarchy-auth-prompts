---
kind: plan
status: active
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Post-PIN cancellation implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Keep cancellation effective after PIN submission and before hardware touch, then verify fresh requests and cleanup.

**Architecture:** Retain a request-bound cancellation path throughout native signing. Preserve the existing user-session identity checks, reply tokens, one-use PIN, deadlines and no-replay rules. Repair the separate QML null-details transition without claiming it explains the missing popup.

**Tech Stack:** Existing C++ native service, Python control protocol, QML cards and Qt tests.

**Spec:** The [ordinary-SSH design](../specs/2026-11-06-ordinary-ssh-root-approval-design.md) requires cancellation and disconnect behavior to preserve command authority and outcomes. The [shared UI architecture](../architecture/authentication-ui.md) owns the cancellation controls.

## Global Constraints

- Preserve per-command approval and original-requester output. Never replay an uncertain command.
- Keep exact request ID, reply-key, peer UID and process identity checks. Consume each PIN once and wipe it after use.
- Never enumerate or read `privilege/native/build/`; use the isolated `.privilege-build/native` gate.
- No live installation, service restart, policy change or hardware probing during source verification.
- Live observations and isolated component proofs establish different results.
- Any further live Polkit test includes its approve/cancel instruction in the command arguments and in chat, as required by the owner's current agent rules. Unsupported arguments do not justify widening policy.

## Review Focus

- Cancellation before PIN, after PIN, during touch wait and after signing completes.
- Wrong request tokens, wrong peers, repeated replies and late cancellation.
- Expiry, controller loss, queue progression and cleanup of signer descendants.
- Fresh request after cancellation, with no stale PIN or old card context.
- Unknown outcome retention and original-requester output preservation.

### Task 1: Verify the existing SSH-session composition

**Files:** `tests/test_privilege_ssh_acceptance.py`.

- [x] Exercise repeated verified requests through the same source listener.
- [x] Exercise native-confirmed nonexecution followed by a fresh request.
- [x] Verify unknown/incomplete outcomes retain recovery ownership and refuse unsafe reuse.
- [x] Verify disconnect before and after readiness with event-controlled fake transport.
- [x] Reproduce and repair premature daemon teardown, blocked idle-peer receive, and duplicate close under a concurrent abort.
- [x] Complete independent Python review after the gate. `make gate` and 36 scoped SSH tests passed; focused review found no remaining actionable issues.

### Task 2: Repair card teardown and native cancellation

**Files:** `ssh-askpass/plugin/PrivilegeCard.qml`, `tests/fixtures/auth-card/tst_auth_card.qml`, native reply endpoint/service/controller files and their native tests.

- [x] Reproduce the null-details binding warning with a failing Qt test.
- [x] Guard missing details and verify a fresh card opens without stale PIN state.
- [x] Reproduce cancellation after PIN consumption in an isolated native test.
- [x] Retain and check request-bound cancellation while signing waits for hardware.
- [x] Prove cancellation prevents approval and permits a fresh request in isolated tests. The existing hardware-signer guard remains responsible for owned child cleanup. Physical post-PIN cancellation and a following fresh key approval also passed on main.
- [x] Check bound cancellation, delayed and closed peers, cancellation latching, peer expiry and the existing reply-validation/endpoint-cleanup cases in native tests.
- [x] Run native format, strict build, tidy and tests, then independent review. The final full gate passed all 199 tidy inputs and 92 native tests; focused review found no remaining actionable issues.

### Task 3: Reconcile evidence before further live acceptance

- [x] Record the physical test sequence, user observations and uncertain chronology separately from source findings.
- [x] Record that the initial cancellation-after-PIN attempt was not physically accepted: the expected popup was absent on a subsequent request.
- [x] Keep concurrent physical queue advancement, disconnect, expiry and locked-seat cases open until demonstrated.
- [x] Prepare a reviewed candidate before deciding on installation and renewed physical tests.

### Task 4: Install and verify the reported repair

- [x] Install the reviewed main-seat repair and verify its running artifact identity.
- [x] Repair the sealed helper's target cancellation, completed-maintenance recovery and independent seat/target generation checks.
- [x] Verify physical post-PIN cancellation with key 0407: `CANCEL-AFTER-PIN-5` returned 69 without interruption and the native signer logged cancellation after PIN claim.
- [x] Approve a fresh distinct request in the same shell: `APPROVE-AFTER-PIN-CANCEL-6` returned zero; routes and queue emptied.
- [ ] Complete concurrent physical queue progression, disconnect, expiry, locked-seat and wider key/seat acceptance through the roadmap.

The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md#final-post-pin-cancellation-and-fresh-approval-passed) owns the observed scope and exact versions. The main-seat bug repair is accepted; the wider cases remain open.

## Inactive candidate metadata

This is the historical checkpoint before the first activation. Current installed identities are recorded in the acceptance record and deployment architecture.

```toml
source_commit = "452ff756f2ec929ba8718f79170b658f87fd0c28"
user_release = "452ff75"
user_release_path = "/home/ntw/.local/share/omarchy-auth-prompts/releases/452ff75"
user_release_manifest_sha256 = "c93824a201fb69340ba252a426f9c2681089a0757a08d371c9cfd646769ffacc"
root_candidate_path = ".privilege-build/ordinary-ssh-acceptance-20261107/candidate-452ff75/root/privilege-seat-popup-service"
root_candidate_sha256 = "8c28372335569f5f036def7fea6c10945d213f76bd57f81b530963073eb87b2a"
installed_user_release = "20261107-ordinary-ssh-a754a36"
installed_seat_binary_sha256 = "b6c4ec6a2d99f8e1c3401dc830aa7cd3c0d17c3b763dfbff519b69cf11b84a83"
activation_performed = false
```
