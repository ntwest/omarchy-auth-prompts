---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Documentation migration decisions

Completed implementation plans now yield to architecture docs. Unfinished product requirements and acceptance remain in partial plans and the intent map.

## 2026-11-02 — Separate implemented behavior from product acceptance

- Context: old architecture and roadmap text still described a failed Launcher output experiment after the bounded Broker-owned proof passed.
- Decision: promote implemented remote privilege and seat-signing behavior into [remote privilege architecture](../architecture/remote-privilege.md) and [seat-signing architecture](../architecture/seat-signing.md). Keep broader plans partial and maintain the [remaining-work list](intent-map.md).
- Rationale: component source, bounded guest evidence, narrow live evidence, complete physical acceptance, and rollout are different results.
- Evidence: source `982306a7b43d096fc28d775c78c94888e4164117`, the [A–K proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md), [archive manifest](../proof/2026-11-01-direct-queued-attempts.sha256), [October 29 live record](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md), completed plan checklists, source/test inspection, and the retained component-review ledger.
- Remaining work: inbox/PICV, ordinary CLI, interactive/status composition, real SSH, onward, lifecycle fault/reboot acceptance, physical matrix, and supervised release. The separate SSH-signing physical runbook remains open.

## 2026-11-02 — Retired implementation plans

The seven plans below are removed from live paths after promotion. Their original bytes remain in Git at parent `7314ad4903546064934761fbcdeb7fad8f9d6522`. Inbound Markdown links now name the architecture replacement. No proof archive or machine evidence was removed.

| Old path | Outcome and evidence | Superseded by | Remaining work |
| --- | --- | --- | --- |
| `docs/plans/2026-10-29-privilege-prepared-output.md` | Implemented. Preparation observer, factory, binding/start ordering, and signed-result-preserving cleanup are in `lib/privilege_prepared_output.py` and its tests. The coordination ledger records component review and fixes. | [Remote privilege architecture](../architecture/remote-privilege.md#output-attaches-before-approval) | Production entry/CLI composition remains in Task F. |
| `docs/plans/2026-11-01-direct-queued-codecs.md` | Implemented. All tasks checked; native-vector and malformed/binding tests cover `lib/privilege_direct_queued_wire.py`. | [Remote privilege architecture](../architecture/remote-privilege.md#output-attaches-before-approval) | Inbox and production dispatch remain in Task F. |
| `docs/plans/2026-11-01-direct-queued-execution-bridge.md` | Implemented. Sealed role/capability, retained exact-job ownership, native publication, liveness watch, and direct cleanup are exercised by native tests and the accepted five-guest proof. | [Remote privilege architecture](../architecture/remote-privilege.md#preparation-retains-an-exact-cancellation-owner) | Broader product and crash/reboot acceptance remain open. |
| `docs/superpowers/plans/2026-10-28-reusable-privilege-connection.md` | Implemented. Completed checklist, checked connection manager/tests, and two distinct live approvals sharing a master in the October 29 record. | [Remote privilege architecture](../architecture/remote-privilege.md#checked-ssh-reuse-grants-no-command-authority) | No work remains in this bounded transport plan; complete product acceptance is separate. |
| `plans/ssh-seat-signing-implementation.md` | Implemented feasibility phase. All tasks checked; exact source pins, measurements, and limits remain in the [feasibility report](../../plans/ssh-seat-signing-feasibility.md). | [Seat-signing architecture](../architecture/seat-signing.md#release-identity-includes-the-pinned-openssh-build) | Production implementation followed; physical matrix remains separate. |
| `plans/ssh-seat-signing-production-implementation.md` | Implemented source preparation. The plan explicitly records implementation and branch/document reviews complete. Job, policy, helper, installer, and simulated tests exist; completed reuse staging supersedes the earlier staging checkpoint. | [Seat-signing architecture](../architecture/seat-signing.md) | Physical negatives, observed cards, rollout, and rollback remain in the [live runbook](../../plans/ssh-seat-signing-live-validation.md). |
| `plans/ssh-seat-signing-reuse-implementation.md` | Implemented. Every task checked, including source review, gates, authenticated production bundle, and inactive release. Session/PIN code and tests substantiate the component. | [Seat-signing architecture](../architecture/seat-signing.md#sessions-reuse-transport-while-jobs-stay-separate) | Full physical acceptance remains in the runbook; herdr opener is deferred separately. |

Removal commit: not committed. This worktree contains the reviewable migration changes.

## 2026-11-02 — Retain detailed proof history and unfinished plans

- Decision: retain the feasibility report, accepted proof report, immutable evidence archives, and historical handoffs. Keep the broad privilege spec, eight partial integration/component plans, and physical runbook live.
- Rationale: exact source hashes, experiment limits, failed attempts, and unresolved contracts must remain recoverable. Retiring completed implementation checklists must not erase physical or product requirements.
- Evidence: the [current-state digest](current-state.md), [partial delivery plan](../plans/2026-10-29-remote-privilege-parallel-delivery.md), and [physical runbook](../../plans/ssh-seat-signing-live-validation.md).
- Remaining work: the [intent map](intent-map.md). Older authentication-policy decisions remain unresolved; this migration does not decide them.

## Migration check scope

The initial default docgraph index held 29 documents and reported six orphan advisories, zero blocking issues, and no legacy-unverified findings. There was no `docgraph.toml` or configured workflow. This is an evidence-based remote documentation reconciliation, not a completed repository-wide legacy-verification migration.

A future full governance migration needs explicit document includes for `plans/**` and `machines/**`, plus an enabled workflow and legacy checks. The current default discovery omits those trees. This pass therefore also checks local Markdown link targets directly across the affected files. No config or enforcement policy changed.

## 2026-11-02 — Keep inbox authority in root enrollment and process evidence

- Decision: new runtime composition requires root-rendered public enrollment v3 with a positive policy generation. The installed filename remains `public-enrollment-v2.json` for path compatibility. Legacy v1/v2 documents still load, but cannot supply generation to the new runtime.
- Decision: root-rendered `seat-inbox-v1.json` supplies the exact route, key, generation, broker pins, SSH host, selected public key, and connection-record locator. The root seat service independently checks live process and file evidence before issuing SIC. A user's connection record never authorizes the master.
- Decision: the original requester retains submission, the actual turn descriptor, output readers, and receipt queries. The same frontend uses a separate bounded PIF socket and a new session nonce for each command. Neither a lost result nor detached status recovery resubmits a command.
- Rationale: challenge bytes, cached records, display labels, and caller-selected processes cannot become authority. These decisions preserve the reviewed ownership and freshness boundaries while composing the production entry points.
- Evidence: [enrollment renderer](../../lib/privilege_enrollment_builder.py), [root master checks](../../privilege/native/seat_inbox_master_backend.cpp), [original-requester runtime](../../lib/privilege_queued_runtime.py), and [integration plan](../plans/2026-11-02-inbox-cli-integration.md).
