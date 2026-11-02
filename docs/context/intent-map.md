---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Remaining authentication and remote privilege work

Inbox/PICV and ordinary CLI source integration now exists and passes project and native verification. Fresh runtime acceptance is the next gap. The accepted software-seat proof remains bounded to its older frozen source and does not establish full product readiness.

## Active bets

| Order | Remaining work | Completion evidence required |
| --- | --- | --- |
| 1 | Accept native inbox/PICV registration, controller freshness, and PIF handling | Native gates pass. Fresh genuine registration must confirm absent, stale, substituted, and disconnected-controller refusals. No synthetic success. |
| 2 | Accept ordinary `privilege-seat` and `pkexec-queued` dispatch | The enrolled default runtime, classifier, original-requester output, and honest exit mapping now have source and component tests. Fresh runtime evidence must confirm them. Classification loss refuses before local authentication. |
| 3 | Accept interactive shell and detached status behavior | Source now composes launch/release/exit and independently pinned status relays. Fresh runtime evidence must cover terminal/descendant isolation, replacement-process recovery, and no command resubmission. |
| 4 | Real SSH and onward execution | Fresh transport acceptance and native role/grant/mediator/output composition, including laptop approval of main-to-basement execution. No direct SSH shortcut. |
| 5 | Lifecycle and recovery acceptance | Concurrent handoffs, successful-reply dispatch ordering, crash/reboot, epoch/replacement/rollback boundaries, committed-job conservation, and automated fresh-onboarding prerequisite order. |
| 6 | Full physical and installed UI acceptance | Eight seat/key/target combinations with two distinct approved invocations each, onward approval with both keys, actual prompt labels/cancellation, and preserved local authentication. |
| 7 | Candidate freeze and supervised release | Matched user/native artifacts, refreshed source-generation and role pins, appropriate complete gates, per-machine version reconciliation, and verified rollback. |

The [parallel delivery plan](../plans/2026-10-29-remote-privilege-parallel-delivery.md), [native integration plan](../plans/2026-10-29-privilege-native-integration.md), and [native lifecycle plan](../plans/2026-10-29-privilege-native-lifecycle.md) retain exact requirements. The ordinary-SSH entry amendment and reviewed interfaces remain prerequisites for changed product behavior. This docs migration supplies no rollout approval.

## Deferred work

- Complete the separate delegated SSH-signing [physical runbook](../../plans/ssh-seat-signing-live-validation.md). Its direct baselines, four delegated routes, transfers, observed cards, negatives, and rollback are distinct from privilege approval.
- Reconcile the older `remote-auth-bridge` and `auth-plugin-spec` proposals selectively. Preserve their dirty worktrees; do not merge overlapping authority protocols wholesale.
- Build M4 boot unlock after its USB-first/PIN proposals are reconciled. The key-helper and scratch-LUKS proof precede boot service, remote client, rehearsal, and machine rollout.
- Finish the key-manager/profile, root-owned dialog distribution, and upstream tracks recorded by the [roadmap](../../plans/README.md).
- Handle the herdr desktop connection opener separately from supervised SSH-signing sessions and ordinary master ownership.

## Rejected directions

- Do not replace the production Broker, expose public output/result setters, fabricate PICV success, or use a dummy transport to close an acceptance gap.
- Do not promote uncertain execution to NotStarted, replay it, or fall back to local authentication after remote routing failure.
- Do not treat software-seat guests, sequential duplicate refusal, or one narrow live path as full hardware, concurrency, onward, or reboot acceptance.

These boundaries come from the [accepted proof](../proof/2026-11-01-direct-queued-software-seat-proof.md) and [current architecture](../architecture/remote-privilege.md).

## Blocked (waiting on)

The owner chose the full root upgrade and installation. Candidate `be628e7` is built but inactive. The root installer cannot upgrade existing enrollment. Full deployment needs the [tested upgrade path](../specs/2026-11-02-remote-privilege-root-upgrade-design.md), including real native settlement and legacy adoption, before activation.

## Needs owner decision

The [roadmap](../../plans/README.md) retains older unresolved decisions: the private lock-screen finding's disposition, remote-session PAM policy, final authentication profile/PIN policy, restoring `system-auth`, and the second-key PIN placeholder. This migration found no evidence to decide them.

## Legacy-unverified sweep

The initial docgraph check reported no legacy-unverified findings. This repo has no `docgraph.toml` workflow configuration, so that result is not a completed repository-wide legacy verification sweep. This migration reconciles the remote privilege and seat-signing documentation from explicit source and proof evidence.
