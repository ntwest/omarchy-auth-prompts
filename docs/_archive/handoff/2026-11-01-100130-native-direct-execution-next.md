---
kind: archive
status: retired
created_at: "2026-11-01T10:01:30Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "cbfaad62d371e7a73c8ffff74ddc1306887325d2"
supersedes: "2026-11-01-031846-launcher-proof-needs-broker-output.md"
handoff_reason: "material_resume_change"
host: "codex"
created: "2026-11-01"
last_verified: "2026-11-02"
---

> **Retired — superseded by `docs/handoff/2026-11-02-011241-direct-queued-proof-accepted.md`.**


# Connect the retained requester to native execution

The Python request path is committed, but genuine Broker command execution remains unproved. The next native bridge must retain an execution controller, route approval to it, and publish actual outcomes without closing the requester's interactive scope.

## Agent Index

- Goal: Prove approval, execution, original-requester output binding and durable truthful settlement through the installed Broker in an isolated guest.
- State: Three Python pieces and the native parked-controller lookup are committed, reviewed and gated.
- Next: Implement the independently reviewed direct execution bridge.
- Safety: Preserve failed evidence and unknown outcomes. No host-root, live rollout, physical authentication, dummy transport or public writer setter.

## Goal

The owner requested continuous work in small verified pieces toward an isolated guest proof. Save a checkpoint after each piece and compact when supported. No callable compaction tool was found; use honest checkpoints and fresh worker contexts.

The estimate is now 8–16 hours total after finding native gaps.

The original requester must retain stdout and stderr. A separate checked frontend, F, remains outside its interactive scope, S2. The installed production Broker must remain the sole owner of its outcome stores throughout the proof.

## Done

- `a211368` adds PIRN/PIRD dispatch codecs and the public canonical PIV parser. Native structural vectors remain structural: the controller checks the invocation digest before preflight. Only the deterministic relay test digest changed; no installed release pin changed.
- `978ea54` adds single-use direct preparation: PIRN, PRAQ PREFLIGHT, PIRO, verified target PREPARE, then PIPB. It checks enrollment pins, request bindings, preflight boot identity and generation, and the returned output binding. It never sends PRAQ ACTIVATE or approves a command.
- `cd0f74f` adds original-requester PIRQ/PIRA submission with two borrowed writers and receipt-bound PIRW/PIRX queries. It refuses submission replay, closes unexpected received descriptors, preserves caller descriptors and retains the receipt after query loss.
- Independent Python reviews found no remaining issues after fixes. Exact source hashes, gates and reports are retained in the current scratch directory.
- `cbfaad6` fixes the native lookup after review. PIRN/PIRC/PIRO/PIPB locate the unique released F role across current and parked fair-client slots. PILK/PILQ remain bound to the original connection. Half-close and unread-data regressions pass. Independent C++ review reports no remaining findings.
- The direct execution bridge plan passed ordinary independent review. It preserves exact-job retry ownership, distinguishes precommit admission from result visibility, and branches every cleanup path by endpoint kind.

## Not Done

Direct PREPARE currently uses a deliberately empty binder. PIPB binds writers but creates no retained execution controller. The server's seat and result handlers accept only scoped remote peers, while F is local. The root-internal queued-result association has no production caller. These gaps must be fixed before a new guest can prove execution or settlement.

Implement the sealed direct capability and controller composition described in the reviewed plan. A root-owned retry record must retain the exact held job before any binding failure can lose ownership. A failed cancellation write must retain retry state or Unknown. Every direct cleanup path must preserve borrowed S2 and committed root execution.

The target-role guest fixture, real software-seat approval/freshness, original-owner authentication-turn attachment, raw ledger snapshots and actual output cases remain unimplemented or unproved. No new guest has been released.

Full inbox/PICV/PIF handling, CLI activation, real SSH and physical/onward acceptance remain separate. The source has inbox codecs but no connected Broker inbox handlers. Never fabricate PICV success or claim full Task F completion from the bounded native proof.

## Failed approaches

The four earlier Launcher acceptance attempts and the diagnostic guest remain failed, sealed evidence. The last component guest signed successfully but failed while duplicating unbound stdout. Do not retry it as a full proof or add a writer setter. Use the genuine retained-owner Broker path.

The saved controller audit incorrectly assumed short same-F connections already worked. The fair loop loaded only the current slot's controller, so queued handlers rejected a fresh connection. The lookup change fixes that prerequisite while retaining native owner, ticket, scope and policy checks.

The first lookup RED was only a missing test-seam symbol. A separate controlled current-slot-only simulation then failed the parked-F behavior. The half-close regression also failed on the actual pre-fix implementation before passing. Keep these evidence classes distinct from a historical binary or guest proof.

## Decisions

A fresh checked operation socket from the same F process is transport, not a new role. The original registered parked connection must remain live and uniquely associated. Its closure must revoke the role even if capability-owned socket duplicates remain open or F creates another connection.

Reuse the tested native controller state with a sealed direct endpoint. Never fabricate a scoped-relay capability.

Direct command cleanup must not revoke S2, its shell or a borrowed parent route.

Result publication must use actual Launcher or OutcomeStore results, remain monotonic and idempotent, and never turn commitment into NotStarted.

Do not add a durable queue-ticket index or change OAPR for this first proof. Existing OutcomeStore durability remains authoritative. Lost in-memory correlation after restart must stay refused or Unknown without replay. Crash/reboot acceptance remains separate.

The proof checklist requires a base `/usr/bin/true` Finished0 case and a supplementary two-stream case. The proposed supplementary command is a pre-capture reviewed AUTH_ADMIN mapping for `/usr/bin/ls` over one present and one absent path inside a root-only guest directory. Its expected Finished2 is a deliberate command result. Validate the mapping before capture; never weaken a native refusal to force a pass.

## Current state

Work only in the recorded worktree. The primary checkout's unrelated edits remain untouched. Preserve the pre-existing untracked `privilege/native/build/` directory. Generated native checks use `.privilege-build/native/`.

The active goal remains incomplete. No live services, host-root configuration, physical keys, live SSH, push or rollout changed.

The latest scratch checkpoint is authoritative for any work completed after this handoff was drafted.

## Verification

The committed Python slices passed full serial runs of 3,381, 3,435 and 3,462 tests respectively, each with 171 skips plus JavaScript and shell checks. The controller's full run started before its final annotation-only cleanup; its final strict gate and 345 focused tests ran after that cleanup. The requester finished with 386 focused tests and matching final hashes.

The coordinator reran the final native lookup gate successfully: formatting, 156 strict lint inputs and all 75 native tests. The generic resolver backstop refused the build-directory layout; it was not counted as passing. The exact project native gate supplied the independent coordinator check. The final project gate passed. The full repository run passed 3,462 tests with 171 skips in 303.94 seconds, plus JavaScript and shell checks. All three final source hashes matched before commit.

The lookup and bridge reviews are component and design evidence. No actual installed-Broker approval, execution, output or settled ledger acceptance has passed on these changes.

## Pointers

- `docs/plans/2026-10-29-remote-privilege-parallel-delivery.md`
- `docs/plans/2026-10-29-privilege-native-integration.md`
- `docs/plans/2026-11-01-direct-queued-codecs.md`
- `plans/README.md`
- `.privilege-build/resume-20261101-goal/checkpoint.txt`
- `.privilege-build/resume-20261101-goal/native-lookup-brief.txt`
- `.privilege-build/resume-20261101-goal/native-lookup-freeze-report.txt`
- `.privilege-build/resume-20261101-goal/native-lookup-source.sha256`
- `.privilege-build/resume-20261101-goal/native-direct-execution-plan.txt`
- `.privilege-build/resume-20261101-goal/native-bridge-design-review.txt`
- `.privilege-build/resume-20261101-goal/native-bridge-reviewed-plan.sha256`
- `.privilege-build/resume-20261101-goal/proof-acceptance.txt`
- `.privilege-build/resume-20261101-goal/proof-audit-notes.txt`
- `.privilege-build/resume-20261031/launcher-output-ownership-audit.txt`
- `.privilege-build/resume-20261031/launcher-guest-acceptance-report.txt`

## Resume steps

1. Read the latest scratch checkpoint, current source status and final gate results. Do not repeat the four committed slices or touch the user's untracked build.
2. Use the reviewed direct execution plan and its exact proof checklist. Preserve the accepted same-F transport contract, root role lifetime, retained retry ownership, result visibility and every cleanup branch.
3. Finalize the exact interfaces and test plan in a fresh C++ worker context, then implement and review the bridge. Use bounded file ownership, actual behavior RED/GREEN tests and the full native/project gates. Do not authorize a guest from unit tests alone.
4. Build the Main target-role fixture and validate the output command mapping before capture. Freeze and verify source, native, candidate, seed and software-provider identities. Only then release one isolated guest attempt.
5. Inspect actual trusted output, original-owner queries, signed outcomes and prepared/authenticating/settled bytes. Preserve every failure and unknown result. Continue until the stated proof passes; do not mark the active goal complete from component checks.
