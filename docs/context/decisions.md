---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-12-05
---

# Documentation migration decisions

Completed implementation plans now yield to architecture docs. Unfinished product requirements and acceptance remain in partial plans and the intent map.

## 2026-11-02 — Separate implemented behavior from product acceptance

- Context: old architecture and roadmap text still described a failed Launcher output experiment after the bounded Broker-owned proof passed.
- Decision: promote implemented remote privilege and seat-signing behavior into [remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) and [seat-signing architecture](../_archive/retired-privilege-20261201/architecture/seat-signing.md). Keep broader plans partial and maintain the [remaining-work list](intent-map.md).
- Rationale: component source, bounded guest evidence, narrow live evidence, complete physical acceptance, and rollout are different results.
- Evidence: source `982306a7b43d096fc28d775c78c94888e4164117`, the [A–K proof report](../_archive/retired-privilege-20261201/research/2026-11-01-direct-queued-software-seat-proof.md), [archive manifest](../_archive/retired-privilege-20261201/research/2026-11-01-direct-queued-attempts.sha256), [October 29 live record](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md), completed plan checklists, source/test inspection, and the retained component-review ledger.
- Remaining work: inbox/PICV, ordinary CLI, interactive/status composition, real SSH, onward, lifecycle fault/reboot acceptance, physical matrix, and supervised release. The separate SSH-signing physical runbook remains open.

## 2026-11-02 — Retired implementation plans

The seven plans below are removed from live paths after promotion. Their original bytes remain in Git at parent `7314ad4903546064934761fbcdeb7fad8f9d6522`. Inbound Markdown links now name the architecture replacement. No proof archive or machine evidence was removed.

| Old path | Outcome and evidence | Superseded by | Remaining work |
| --- | --- | --- | --- |
| `docs/plans/2026-10-29-privilege-prepared-output.md` | Implemented. Preparation observer, factory, binding/start ordering, and signed-result-preserving cleanup are in `lib/privilege_prepared_output.py` and its tests. The coordination ledger records component review and fixes. | [Remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Production entry/CLI composition remains in Task F. |
| `docs/plans/2026-11-01-direct-queued-codecs.md` | Implemented. All tasks checked; native-vector and malformed/binding tests cover `lib/privilege_direct_queued_wire.py`. | [Remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Inbox and production dispatch remain in Task F. |
| `docs/plans/2026-11-01-direct-queued-execution-bridge.md` | Implemented. Sealed role/capability, retained exact-job ownership, native publication, liveness watch, and direct cleanup are exercised by native tests and the accepted five-guest proof. | [Remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Broader product and crash/reboot acceptance remain open. |
| `docs/superpowers/plans/2026-10-28-reusable-privilege-connection.md` | Implemented. Completed checklist, checked connection manager/tests, and two distinct live approvals sharing a master in the October 29 record. | [Remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | No work remains in this bounded transport plan; complete product acceptance is separate. |
| `plans/ssh-seat-signing-implementation.md` | Implemented feasibility phase. All tasks checked; exact source pins, measurements, and limits remain in the [feasibility report](../_archive/retired-privilege-20261201/plans/ssh-seat-signing-feasibility.md). | [Seat-signing architecture](../_archive/retired-privilege-20261201/architecture/seat-signing.md) | Production implementation followed; physical matrix remains separate. |
| `plans/ssh-seat-signing-production-implementation.md` | Implemented source preparation. The plan explicitly records implementation and branch/document reviews complete. Job, policy, helper, installer, and simulated tests exist; completed reuse staging supersedes the earlier staging checkpoint. | [Seat-signing architecture](../_archive/retired-privilege-20261201/architecture/seat-signing.md) | Physical negatives, observed cards, rollout, and rollback remain in the [live runbook](../_archive/retired-privilege-20261201/plans/ssh-seat-signing-live-validation.md). |
| `plans/ssh-seat-signing-reuse-implementation.md` | Implemented. Every task checked, including source review, gates, authenticated production bundle, and inactive release. Session/PIN code and tests substantiate the component. | [Seat-signing architecture](../_archive/retired-privilege-20261201/architecture/seat-signing.md) | Full physical acceptance remains in the runbook; herdr opener is deferred separately. |

Removal commit: not committed. This worktree contains the reviewable migration changes.

## 2026-11-02 — Retain detailed proof history and unfinished plans

- Decision: retain the feasibility report, accepted proof report, immutable evidence archives, and historical handoffs. Keep the broad privilege spec, eight partial integration/component plans, and physical runbook live.
- Rationale: exact source hashes, experiment limits, failed attempts, and unresolved contracts must remain recoverable. Retiring completed implementation checklists must not erase physical or product requirements.
- Evidence: the [current-state digest](current-state.md), partial delivery plan (`docs/plans/2026-10-29-remote-privilege-parallel-delivery.md`, removed 2026-11-14; in Git at `ce94c33`), and [physical runbook](../_archive/retired-privilege-20261201/plans/ssh-seat-signing-live-validation.md).
- Remaining work: the [intent map](intent-map.md). Older authentication-policy decisions remain unresolved; this migration does not decide them.

## Migration check scope

The initial default docgraph index held 29 documents and reported six orphan advisories, zero blocking issues, and no legacy-unverified findings. There was no `docgraph.toml` or configured workflow. This is an evidence-based remote documentation reconciliation, not a completed repository-wide legacy-verification migration.

A future full governance migration needs explicit document includes for `plans/**` and `machines/**`, plus an enabled workflow and legacy checks. The current default discovery omits those trees. This pass therefore also checks local Markdown link targets directly across the affected files. No config or enforcement policy changed.

## 2026-11-02 — Keep inbox authority in root enrollment and process evidence

- Decision: new runtime composition requires root-rendered public enrollment v3 with a positive policy generation. The installed filename remains `public-enrollment-v2.json` for path compatibility. Legacy v1/v2 documents still load, but cannot supply generation to the new runtime.
- Decision: root-rendered `seat-inbox-v1.json` supplies the exact route, key, generation, broker pins, SSH host, selected public key, and connection-record locator. The root seat service independently checks live process and file evidence before issuing SIC. A user's connection record never authorizes the master.
- Decision: the original requester retains submission, the actual turn descriptor, output readers, and receipt queries. The same frontend uses a separate bounded PIF socket and a new session nonce for each command. Neither a lost result nor detached status recovery resubmits a command.
- Rationale: challenge bytes, cached records, display labels, and caller-selected processes cannot become authority. These decisions preserve the reviewed ownership and freshness boundaries while composing the production entry points.
- Evidence: enrollment renderer, root master checks, original-requester runtime, and integration plan (`docs/plans/2026-11-02-inbox-cli-integration.md`, removed 2026-11-14; in Git at `ce94c33`).

## 2026-11-02 — Upgrade existing root enrollment before activating the full feature

The owner approved building and testing the root upgrade path, followed by the full installation. Initial enrollment keeps its no-overwrite behavior. The upgrade preserves existing keys, identities, route grants, outcomes, and monotonic generations; it does not add routes or participants.

The [architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) records the implemented source contracts. The active upgrade plan (`docs/plans/2026-11-02-remote-privilege-root-upgrade.md`, removed 2026-11-14; in Git at `ce94c33`) retains exact legacy compatibility guests, matched artifacts, and supervised installation as acceptance gates. An inventory capture or passing source test cannot substitute for those results.

The earlier documentation migration was committed in `411946f2cc7760a61f083559292c7eeb5d64e679`. The earlier “not committed” line records its draft checkpoint; it no longer describes the current migration state. The new upgrade work remains separate from that commit and has not been deployed.

## 2026-11-03 — Preserve verified authority across upgrade publication

Native upgrade closure retains the original process and mount-namespace descriptors until replacement proof completes. Stale listener removal follows confirmed process and cgroup death and a locked zero-job outcome audit. Reactivation may rebuild policy at the same epoch only after native cold-runtime and owned-mask proof. Ordinary preparation cannot tear down authority.

Historical runtime-mask transitions bind the approved plan, completed native receipt and evidence, old and target policy, and exact mask ownership. Cached recovery accepts only verified old or target publication bytes. Mask release remains retryable through a durable release journal. It rejects substituted or unowned masks. These choices preserve the existing admission and zero-job checks across policy publication. They do not accept an upgrade guest or authorize premature activation.

The executable size limit is separately bounded at 64 MiB. Report limits remain 4 MiB. Both policy preparer invocation paths execute a retained verified file descriptor, so increasing the executable bound does not reopen pathname substitution.

The isolated paired fixture uses the approved main/main/laptop topology and an anonymous QEMU socketpair. It uses no host network bridge, NAT, or listener. Actual software-key enrollment remains fixture evidence. It remains separate from PAP2, committed-job conservation, physical-key acceptance, and deployment. Phase1 transport collection alone does not prove guest success. Both guest scripts failed before publishing public facts. The active upgrade plan (`docs/plans/2026-11-02-remote-privilege-root-upgrade.md`, removed 2026-11-14; in Git at `ce94c33`) keeps those gates open.

## 2026-11-03 — Separate completed root-upgrade cases from paired feature acceptance

The matched `819ffca0` candidate completed all 12 tested root-upgrade cases, including modern retirement and recovery publication boundaries. The earlier same-day entries retain their failed checkpoints as history. The active plan still requires actual paired PAP2 approval, positive committed-job refusal, generation mismatch and alignment, unchanged-profile reuse, final release gates, and installation.

Modern retirement without a prior COLD pointer requires closed old-runtime reconciliation, the complete advance chain, strict current mask ownership, and modern cold-runtime proof. A present malformed or incorrect pointer refuses. Native code retains one opaque ownership-directory lock across cached repair, proof selection, retirement, receipt publication, and transition publication. Pointer publication and mask release use the same lock and compare the exact verified transition identity.

The paired feature fixture will use the current runtime on both main and laptop. The captured legacy Broker lacks PICV, so it cannot serve the new CLI before upgrade. Legacy adoption remains covered by the separate root-upgrade matrix. The paired fixture preserves existing guest keys and routes but does not claim combined legacy paired-migration acceptance.

Later phase1 guest success is supported by actual public facts and exit 0, not the transport collector alone. Its original host exit 65 remains preserved. A separate read-only revalidation binds the original serial, public facts, failed semantic record, and corrected parser source. This supplements the record without rewriting the earlier failure or granting feature acceptance.

## 2026-11-03 — Accept disabled-runtime upgrade evidence without widening route claims

Candidate `8422cc2a` completed all 13 tested root-upgrade cases. The added disabled case invokes the captured old lifecycle, advances counter 1 to 2 without replacing the Broker, then performs a real upgrade to 3. Stock authority is strictly pinned when no owned authority record exists. The old policy generation binds to the verified CLOSE receipt rather than an assumed equal counter.

The laptop's public 37-artifact runtime inventory has its own validated matched-candidate compatibility profile. Its full-upgrade guest completed in synthetic main topology with `accepted:false`. That result establishes runtime-artifact compatibility, not the actual laptop's root state or route acceptance.

All 130 candidate user artifacts match the unchanged full `fb2b2dd` release. Unchanged user bytes keep the same version. This compatibility check does not activate either user or root installation.

Both screens are now confirmed available for authorized root dialogs. Main's read-only inspection found disabled mode at epoch 6; the failed and dismissed laptop inspection established no root state. Neither changed host state. Actual paired PAP2, committed-job refusal, generation mismatch, physical acceptance, and live installation remain unfinished. The expanded generation helper stopped after duration concerns; its parked unfinished tests do not establish implementation.

## 2026-11-04 — Use manual deployment and restart without policy replacement

The owner replaced the earlier upgrade direction with supervised manual deployment. The simplification plan (`docs/plans/2026-11-04-remote-privilege-simplification.md`, removed 2026-11-14; in Git at `ce94c33`) and [operating architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) supersede that operational choice. Earlier dated entries remain historical evidence. Do not build an upgrader or reinstall tool for normal operation.

Keep the existing broker, enrollment, physical keys, checked transport, and reviewed policy. Restart preserves the policy epoch. A root-only broker check refuses busy replacement before changing mode or scopes; idle replacement closes admission before proceeding. This preserves the original caller of a committed command.

The accepted live scope is main approving laptop requester/target commands with key 0407. Repeated approvals, output and exit status, cancellation, close/reopen, busy refusal, and post-restart approval passed. This does not accept the broader key/target, onward, crash/reboot, or rollback matrix.

## 2026-11-06 — Consolidate delivered behavior and prioritize normal SSH

- Decision: architecture owns the installed protocol, shared card, topology, artifacts, startup fixes and bounded acceptance. The [roadmap](../../plans/README.md) owns remaining delivery order; the [current state](current-state.md) is a short digest. The [checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md) preserves prior candidate hashes and failed experiments.
- Evidence: all four user installations verified release `20261106-turn-runtime-17c82a26ffc2`; generation-two enrollment has four targets and three approval seats. Main approved ordinary installed CLI root `id -u` requests on Legion and basement with key 0407. The final basement call returned `0`, exit zero, and left the route closed and queue empty.
- Decision: plain SSH entry without manual `privilege-seat open` is the next product task. Automatic entry and seat selection remain unbuilt. Do not confuse an enrolled target-local request reached over SSH with onward execution through a separate requester.
- Decision: keep optional agent context as presentation only. It is not required for authentication; full agent metadata has not been added to the remote root protocol.
- Decision: the November 4 manual-deployment choice still supersedes the upgrade and reinstall-tool directions. Retain historical source and bounded evidence without putting those tools back on the critical path.
- Limits: Asus live root acceptance, physical root approval from Legion/Asus, key 0406, a fresh Legion local password dialog, cached basement/Asus local UI checks, wider status/lifecycle/reboot and rollback acceptance remain open. The simplification plan remains partial for its one outstanding local password check.
- Governance: this is a scoped migration without a configured repository-wide docgraph workflow. Unrelated historical freshness warnings remain. At preflight, the old upgrade spec lacked its required Adversarial Review record. The actual scoped documentation review is now recorded there; it supports supersession, not implementation or deployment acceptance. The historical design is retained.


### 2026-11-07 Retired: docs/plans/2026-11-04-shared-auth-ui.md

- Plan ID: `e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3`
- Retired: `docs/plans/2026-11-04-shared-auth-ui.md`
- Action: `retire_with_decision`
- Replacement: `docs/architecture/authentication-ui.md`
- Decision: Shared UI is implemented and promoted to architecture. Later release closes the obsolete pending-laptop checkbox.
- Residual intent: Broader physical acceptance is in plans/README.md.
- Retained evidence: `docs/architecture/authentication-ui.md`


### 2026-11-07 Retired: docs/plans/2026-11-02-remote-privilege-root-upgrade.md

- Plan ID: `e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3`
- Retired: `docs/plans/2026-11-02-remote-privilege-root-upgrade.md`
- Action: `retire_with_decision`
- Replacement: `docs/architecture/remote-privilege.md`
- Decision: Owner replaced upgrader operation with manual deployment on November4. Retain historical source/guest evidence, not an active build queue.
- Residual intent: General recovery acceptance is in plans/README.md; further upgrader work is deferred.
- Retained evidence: `docs/architecture/remote-privilege.md`


### 2026-11-07 Retired: docs/plans/2026-11-03-supervised-feature-reinstall.md

- Plan ID: `e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3`
- Retired: `docs/plans/2026-11-03-supervised-feature-reinstall.md`
- Action: `retire_with_decision`
- Replacement: `docs/architecture/remote-privilege.md`
- Decision: Owner rejected a reinstall tool and selected manual installation. This plan was not implemented.
- Residual intent: No reinstall tooling needed for normal SSH integration.
- Retained evidence: `docs/architecture/remote-privilege.md`


### 2026-11-07 Retired: docs/specs/2026-11-02-remote-privilege-root-upgrade-design.md

- Plan ID: `e6743f747918cd5ce57f1e2cde136f127dc720ee940089230e03641385e44da3`
- Retired: `docs/specs/2026-11-02-remote-privilege-root-upgrade-design.md`
- Action: `retire_with_decision`
- Replacement: `docs/architecture/remote-privilege.md`
- Decision: Owner manual-deployment decision supersedes this operating design. Actual scoped lifecycle review is recorded; retain historical design, source contracts and guest evidence.
- Residual intent: No upgrader delivery prerequisite. General recovery acceptance is retained in plans/README.md.
- Retained evidence: `docs/architecture/remote-privilege.md`

### 2026-11-07 Promoted: local authentication and ordinary SSH behavior

- Outcome: Present behavior promoted to `docs/architecture/local-authentication.md` and `docs/architecture/ordinary-ssh.md` on coordinator base `e8b9c37`.
- Supersedes: The earlier checkpoint's claim that ordinary SSH entry and seat selection are unbuilt. Source entry is now installed; wider acceptance remains open. Its other authority and manual-deployment constraints still apply.
- Rationale: C1/C2 source is implemented, and the November 7 ordinary-SSH release has bounded live acceptance. Stale roadmap and intent text must not recreate completed implementation work.
- Retained evidence: Original C1/C2 designs, plans and reviews, ordinary-SSH design/plan, and deployment records. No new retirement or deletion occurred.
- Remaining work: Physical and recovery acceptance remains in `plans/README.md` and `docs/context/intent-map.md`. Legacy metadata/review provenance and workflow coverage remain incomplete; see `docs/_archive/context/2026-11-07-documentation-review.md`.

## 2026-11-14 — Retired built specs and plans

- Decision: remove every spec and plan whose behavior is built or replaced, after promoting what is still true into the architecture docs. Open items moved to the [intent map](intent-map.md) and the [roadmap](../../plans/README.md). Proof records, research reports, physical runbooks and unbuilt plans stay.
- Correction: the four docs recorded as retired on 2026-11-07 were never removed from the tree. They are removed now.
- Evidence: source and test inspection on 2026-11-14 by three reviewers, one per area. Their promotions are in [local authentication](../architecture/local-authentication.md), [authentication UI](../architecture/authentication-ui.md), [ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md), [seat signing](../_archive/retired-privilege-20261201/architecture/seat-signing.md), [remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) and [deployment](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md).
- Spec review gate: a spec retires only with a real review record. The C1, C2 and prompt-queue designs have separate review files, retired with them. The ordinary SSH design and the root-upgrade design have an in-file Adversarial Review section. The remote privilege approval design's review is in Git: `4e8f489` "Resolve Astra findings in remote privilege design", with owner approval in `d4729fa`. Three built specs have no review record and stay live: the unified SSH touch design and the two seat-signing designs.
- Bytes: every removed file is in Git at parent `ce94c33`. Removal commit: the commit that adds this entry on branch `docs/cleanup-20261114`.

| Old path | Outcome | Superseded by | Remaining work |
| --- | --- | --- | --- |
| `docs/superpowers/specs/2026-10-05-auth-prompt-queue-design.md` | Superseded by C1/C2 (says so itself). Review file below. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/specs/2026-10-05-auth-prompt-queue-review.md` | Review record; its Quickshell finding is promoted. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/specs/2026-10-05-c1-ssh-turns-design.md` | Implemented, merge `5be83d2`. Reviewed in the file below (`2b475fc`, `182744f`). | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/specs/2026-10-05-c1-ssh-turns-review.md` | Review record. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md` | Implemented, merge `ae16d83`. Reviewed in the file below (`8b4b630`); addendum review recorded in `880972b`. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/specs/2026-10-06-c2-key-busy-turns-review.md` | Review record. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/plans/2026-10-05-c1-ssh-turns.md` | Implemented. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md` | Implemented. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/plans/2026-10-07-c2-fingerprint-addendum.md` | Implemented; the 300 ms hold-back became 1000 ms. | [Local authentication](../architecture/local-authentication.md) | None |
| `docs/superpowers/plans/2026-10-23-remote-privilege-approval.md` | Implemented; its 600 s default and two-seat topology are outdated. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Physical matrix, recovery: intent map |
| `docs/plans/2026-10-29-remote-privilege-parallel-delivery.md` | Superseded coordination plan; tasks A–E built. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Physical matrix, onward (deferred), recovery: intent map |
| `docs/plans/2026-10-29-privilege-entry-runtime.md` | Implemented in `lib/privilege_entry_runtime.py`. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Keep-or-remove decision: intent map |
| `docs/plans/2026-10-29-privilege-interactive-scope.md` | Implemented; the explicit subshell was replaced by the per-command scope. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | VM proof: intent map |
| `docs/plans/2026-10-29-privilege-native-integration.md` | Tasks 1–3 built; task 4, onward output relay, not built. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Onward relay: deferred in intent map |
| `docs/plans/2026-10-29-privilege-lifecycle-recovery.md` | Implemented. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Crash, reboot, handoffs, rollback, onboarding: intent map |
| `docs/plans/2026-10-29-privilege-native-lifecycle.md` | Implemented. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | As above |
| `docs/plans/2026-10-29-privilege-prompt-consistency.md` | Superseded by the shared card. | [Authentication UI](../architecture/authentication-ui.md) | None |
| `docs/plans/2026-10-29-privilege-status-recovery.md` | Implemented in `lib/privilege_status_runtime.py`. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | Replacement-process status: intent map |
| `docs/plans/2026-11-02-inbox-cli-integration.md` | Implemented; fresh-guest acceptance overtaken by installed tests. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `docs/plans/2026-11-02-remote-privilege-root-upgrade.md` | Retired 2026-11-07; file removed now. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `docs/plans/2026-11-03-supervised-feature-reinstall.md` | Retired 2026-11-07; file removed now. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `docs/specs/2026-11-02-remote-privilege-root-upgrade-design.md` | Retired 2026-11-07; file removed now. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `docs/plans/2026-11-04-remote-privilege-simplification.md` | Implemented. | [Deployment](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md) | Fresh Legion password dialog: intent map |
| `docs/plans/2026-11-04-shared-auth-ui.md` | Retired 2026-11-07; file removed now. | [Authentication UI](../architecture/authentication-ui.md) | None |
| `docs/specs/2026-11-06-ordinary-ssh-root-approval-design.md` | Implemented; its separate root-identity carrier was replaced by the borrowed connection. | [Ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md) | None |
| `docs/plans/2026-11-06-ordinary-ssh-entry-implementation.md` | Implemented; two unticked test boxes were done in practice. | [Ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md) | Asus target, Legion/Asus seats, key 0406: intent map |
| `docs/plans/2026-11-07-post-pin-cancellation.md` | Implemented and accepted on main to Legion. | [Ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md) | Queue, disconnect, expiry, locked seat: intent map |
| `docs/plans/2026-11-13-unified-ssh-touch.md` | Implemented and installed. | [Ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md) | Other seats, cold login, `c9bcbf4` rollout: intent map |
| `plans/remote-privilege-approval-design.md` | Implemented; durable rules promoted. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `plans/remote-ssh-auth.md` | Superseded by remote privilege approval. | [Remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) | None |
| `plans/ssh-login-keys.md` | Superseded; option 1 was chosen on 2026-10-08. | [SSH mesh plan](../../plans/ssh-mesh-design.md) | Mesh steps: intent map |
| `plans/dialog.md` | Implemented or superseded. | [Authentication UI](../architecture/authentication-ui.md) | Timeout and second-key wording, root-owned patch: intent map |
| `handoffs/2026-10-05-quickshell-polkit-queue-patch.md` | Implemented; build 0.3.1-1.4 installed. | [Local authentication](../architecture/local-authentication.md) | Third-helper anomaly: intent map |
| `handoffs/2026-10-06-polkit-dialog-flow-change-guard.md` | Implemented in `723039a`; live-tested 2026-10-07. | [Local authentication](../architecture/local-authentication.md) | None |

Also archived, not deleted: the [November 7 documentation review](../_archive/context/2026-11-07-documentation-review.md) and the November 2 direct-queued handoff, now under `docs/_archive/handoff/`.

## 2026-11-16 — Promoted the five-second begin window

- Superseded for the install claim by [the same day's install entry](#2026-11-16--installed-the-five-second-window-on-mains-root-seat). The source-rule text below stays.
- Decision: The source begin-to-probe limit of five seconds is protocol behavior. It now lives in [remote privilege](../_archive/retired-privilege-20261201/architecture/remote-privilege.md). Installed release `1343a9f` still uses two seconds. Deployment, current state, the roadmap and the intent map say that. They no longer ask to install `9122e4b` or `74efb15`.
- Evidence: source inspection on 2026-11-16 of `maximum_begin_to_probe_age`, the seat's pending-begin prune, and the seat's admit check of the target probe. The target does not apply this cutoff. Commit `5344538` is a descendant of installed `1343a9f`. It is not installed. `docgraph check --strict` before these edits reported 4 stale warnings and no errors. Index health reported no field conflicts and no abandonment candidates. The same check after these edits reported the same 4 stale warnings and no errors.
- Not retired:
  - `docs/specs/2026-11-13-unified-ssh-touch-design.md` has no Adversarial Review section. Its built behavior is already in [ordinary SSH](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md).
  - `plans/ssh-seat-signing-design.md` and `plans/ssh-seat-signing-reuse-design.md` have no review record. The 2026-11-14 decision already kept them.
  - `docs/specs/2026-11-14-vendor-neutral-key-identification-design.md` stays a draft. A 2026-11-14 review covered the previous draft. Phase 1 is in source. It is not installed. Phases 2 and 3 are not built.
  - `docs/plans/2026-11-14-key-choice-phase-1.md` stays. Its task boxes are open. The owner rollout has not been done. A status note points at the architecture section. The checklist still names `9122e4b` as its comparison baseline.
  - The M4 boot design and plan, proposals, research, proof, handoffs and the other `plans/` runbooks stay. Docgraph marks the M4 files as misplaced. They were not moved.
- Removed files: none.

## 2026-11-16 — Installed the five-second window on main's root seat

- Decision: Main's root broker and seat run the five-second begin window. Legion, basement and Asus stay on their last recorded release `1343a9f`. Main's user release stays `1343a9f`. Key choice stays off. The three unknown main-to-Asus checks are not replayed and are not accepted.
- Evidence: the installer exited 0 at 14:49 EST on 2026-11-16. It printed generation 4, an unchanged profile, `routes_raised` 0, quiesced with no committed jobs, and key choice off. Broker process 1904297 and seat process 1904329 started at 14:49:43 EST. Capsule SHA-256 `1a02b12285a531dd477d4ae9bd011e65fe9fc1000266942d23640224409ea3e7`. Candidate manifest SHA-256 `a4cbb103feba7ae46739fcc0c53056b8ef9be231aaed0465d73133815b2f349b`. Source `7838fd7`. The user release file on main still reads `1343a9f`. The change was not pushed.
- This entry follows [the same day's promotion](#2026-11-16--promoted-the-five-second-begin-window). That entry recorded the source rule before this install.

### 2026-12-05 Moved: remote-approval designs and plans to the remote-approval repository

- Old paths: `docs/specs/2026-11-22-remote-approval-design.md`, `docs/specs/2026-11-24-seat-key-service-design.md`, and the eight plans `docs/plans/2026-11-22-remote-approval-spike-and-core.md`, `2026-11-23-remote-approval-modularize.md`, `2026-11-23-remote-approval-slice3.md`, `2026-11-23-remote-approval-slice4.md`, `2026-11-23-remote-approval-slices-5-6.md`, `2026-11-23-remote-approval-slice-9.md`, `2026-11-24-remote-approval-slices-7-10.md`, `2026-11-24-seat-key-service.md`.
- Outcome: moved; the code they describe lives in remote-approval. The seat key service design is marked built there.
- Superseded by: `/mnt/work/projects/remote-approval/docs/specs/` and `/mnt/work/projects/remote-approval/docs/plans/` (remote-approval commit `5231eab`).
- Removal commit: the `docs/cleanup-20261205` merge.
- Rationale kept: the moved files, unchanged apart from their spec links and the seat key service status line.
- Remaining work: none here; remote-approval's `docs/open-items.md` owns its open items.

### 2026-12-05 Retired: broker-era plan and proof

- Old paths: `docs/plans/2026-11-18-approval-verification.md` (draft, never needed after the broker was removed) and `docs/proof/2026-11-01-direct-queued-software-seat-proof.md` with its `.sha256` manifest and source-commit record.
- Outcome: superseded; the privilege broker they describe was removed in `9955e36`.
- Superseded by: `docs/plans/2026-11-29-legacy-privilege-retirement.md`.
- Removal commit: the `docs/cleanup-20261205` merge.
- Rationale kept: archived under `docs/_archive/retired-privilege-20261201/` (`plans/` and `research/`) with a retirement banner, beside the approval-verification spec.
- Remaining work: none.

### 2026-12-05 Retired: two finished handoffs

- Old paths: `docs/handoff/2026-11-28-150611-seat-key-service-next-steps.md` and `docs/handoff/2026-12-03-132526-card-fixes-merge-and-four-host-install.md`.
- Outcome: implemented. Card waits are configurable (remote-approval `c64b370`), the local card was rebuilt, the old signer was retired on 1 December, and release `323aa3d` runs on all four machines.
- Superseded by: `docs/context/current-state.md`.
- Removal commit: the `docs/cleanup-20261205` merge.
- Rationale kept: archived under `docs/_archive/handoff/`.
- Remaining work: none. Still open from the 3 December handoff and tracked in `docs/open-items.md`: the locked-host live checks and the missing "timed out" notice.

### 2026-12-05 Retired: broker-era specs, plans, proofs and pictures

- Old paths: `plans/ssh-seat-signing-design.md`, `plans/ssh-seat-signing-reuse-design.md`, `plans/ssh-seat-signing-feasibility.md`, `plans/ssh-seat-signing-live-validation.md`, `docs/plans/2026-11-14-key-choice-phase-1.md`, `docs/specs/2026-11-13-unified-ssh-touch-design.md`, `docs/specs/2026-11-14-vendor-neutral-key-identification-design.md`, `docs/proof/2026-11-13-unified-ssh-touch-rollout.md`, `docs/proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md`, and `docs/diagrams/ordinary-ssh/`, `docs/diagrams/remote-privilege/`, `docs/diagrams/seat-signing/`.
- Outcome: superseded. Their code was removed in `9955e36`; seat signing and remote approval live in remote-approval.
- Superseded by: `/mnt/work/projects/remote-approval/docs/architecture/README.md` and, here, [neighbours](../architecture/three-repositories.md).
- Removal commit: the `docs/architecture-20261205` merge.
- Rationale kept: archived under `docs/_archive/retired-privilege-20261201/` (`plans/`, `specs/`, `research/`, `diagrams/`) with a retirement banner. Residual key-identification intent is in the [intent map](intent-map.md).
- Remaining work: none.

### 2026-12-05 Deleted: stale task reports and copied pictures

- Old paths: `.superpowers/sdd/` (six subagent task reports for the broker and seat signer) and `docs/diagrams/remote-approval/`, `docs/diagrams/auth-cards/` (rendered copies with no source here).
- Outcome: deleted. The reports had no inbound links and described removed code. The copies had diverged from the live pictures, which remote-approval and auth-cards keep in their own `docs/diagrams/`.
- Superseded by: N/A. History keeps the files.
- Removal commit: the `docs/architecture-20261205` merge.
- Rationale kept: none needed.
- Remaining work: none.

### 2026-12-05 Retired: implemented or finished plans

- Old paths: `docs/plans/2026-12-01-lib-package.md` (implemented), `plans/dialog-live-test.md` (finished test record), `plans/2026-11-18-leftover-tracks.md` (superseded), and `docs/diagrams/system/activity-release-rollout.puml` (a procedure, not architecture).
- Outcome: implemented or superseded.
- Superseded by: [local authentication](../architecture/local-authentication.md) for the package layout and the live-test results; [the roadmap](../../plans/README.md) for the leftover tracks.
- Removal commit: the `docs/architecture-20261205` merge.
- Rationale kept: archived under `docs/_archive/plans/` and `docs/_archive/diagrams/system/`.
- Remaining work: the companion packaging spec is abandoned; whether to delete its worktree is in the intent map.

### 2026-12-05 Promoted: built behavior into the architecture pages

- `local-authentication.md` gained the fifth PAM shape (`fido2+system-auth`), the merged locked hold, the polkit file split, the `pkexec.lock` mode, the contention wording, pam_u2f logging, the module charters and a PAM stack picture.
- `authentication-ui.md` gained the 30 s touch countdown, the held request and the SSH card's wording and reply path, and lost the v4 seat-card texts of the removed broker.
- `three-repositories.md` became the neighbours page: contracts only, with links to remote-approval's and auth-cards' own architecture pages.
- New `boot-unlock.md` draws the planned M4 shape; no code exists.
- Evidence: the code and test paths named in each section, read 2026-12-05.
