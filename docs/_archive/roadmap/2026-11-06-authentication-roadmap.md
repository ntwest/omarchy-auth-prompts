---
kind: plan
status: retired
last_verified: 2026-11-02
---

# Historical authentication roadmap

This is the November 2 roadmap retained as historical evidence. Its branch counts, release markers, unfinished installation claims and priorities describe that checkpoint. Read the [current roadmap](../../../plans/README.md) and [installed-state architecture](../../architecture/remote-privilege-deployment.md) for current truth.

Local prompt serialization and delegated SSH signing are implemented. The largest remaining work is integrating the separate remote-privilege build, completing its acceptance, and building boot unlock. The old September roadmap understated C2 and omitted the privilege work.

The remote sections now include proof source `982306a` and the November 2 documentation reconciliation. The earlier local audit covered master `363c859`, coordinator `eef71f7`, connection notices `dbf0d8d`, and the dated machine-config records below. Read the [architecture](../../architecture.md) for component boundaries. Existing checkbox plans preserve their original task detail; unchecked boxes alone are not evidence that code is missing.

## Delivery status on 2026-11-02

| Work | Evidence and status | Remaining gate |
| --- | --- | --- |
| M1: polkit key/PIN dialog | Implemented and used through release-installed user plugins. Dialog history (`plans/dialog.md`, removed 2026-11-14; in Git at `ce94c33`). | Root-owned dialog patch/pacman hook and upstream distribution remain undelivered. |
| C1: shared queue and SSH gate | Implemented on master. Plan (`docs/superpowers/plans/2026-10-05-c1-ssh-turns.md`, removed 2026-11-14; in Git at `ce94c33`). | Preserve login, reuse and cleanup behavior through later integration. |
| C2: polkit/key contention coordination | Implemented, including PAM waiter, companion and system installer. Legion's machine note records live C2 installation. Plan (`docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md`, removed 2026-11-14; in Git at `ce94c33`), fingerprint addendum (`docs/superpowers/plans/2026-10-07-c2-fingerprint-addendum.md`, removed 2026-11-14; in Git at `ce94c33`). | Reconcile per-machine versions and outstanding physical cases; do not repeat the old claim that C2 is unbuilt. |
| Delegated seat signing | Production implementation and simulated evidence on master. [Implementation](../../architecture/seat-signing.md), [acceptance](../../../plans/ssh-seat-signing-live-validation.md). | Reconcile later branch rollout records with the full seat/key/target acceptance matrix. |
| SSH connection-pending notices | Built on `fix/ssh-connection-notices`, `dbf0d8d`; machine-config records approved activation on Oct 24. | Coordinator `748c542` already carries the same three runtime modules; retain them during integration. Ordinary requester/purpose prompt text remains a proposal. |
| Remote privilege approval | Inbox/PICV, ordinary CLI and shell/status source integration now exists and passes native gates. Five older same-source Broker-owned software-seat guests prove bounded approval, execution, original-requester output, and durable settlement. [Architecture](../../architecture/remote-privilege.md), [accepted proof](../../proof/2026-11-01-direct-queued-software-seat-proof.md). | Fresh inbox/CLI runtime acceptance, real SSH/onward, fault/reboot and physical acceptance, candidate freeze, and supervised release. |
| M2: key manager and authentication profiles | [Key manager](../../../plans/key-manager.md), [key-only failures](../../../plans/key-only-failures.md), [PAM proposal](../../proposals/omarchy-pam-profiles.md). No complete key-management product established by this review. | Profile decisions, recovery and two-key testing, management UI/CLI and acceptance. |
| M3: distribution and upstream | Draft investigations and reports exist. [pam-u2f](../../../plans/pam-u2f.md), [lock asymmetry](../../../plans/upstream-lock-asymmetry.md), Quickshell handoff (`handoffs/2026-10-05-quickshell-polkit-queue-patch.md`, removed 2026-11-14; in Git at `ce94c33`). | Verify present upstream/package state and report disposition before treating drafts as sent or patches as upstreamed. |
| M4: boot unlock | Design and phase-1 tasks exist; no `boot/` implementation in the reviewed master or coordinator. [LUKS overview](../../../plans/luks.md), [build plan](../../superpowers/plans/2026-10-10-m4-boot-unlock.md). | Helper implementation and scratch-LUKS proof, then boot service, remote client, rehearsal and machine rollout. |

## Work elsewhere that must fold in

The initial audit found the privilege coordinator 765 commits ahead of master and one master commit behind, with common ancestor `33dd196`. This is a substantial integration project. Master's `363c859` process-group cleanup test correction has now been ported into the coordinator candidate. Preserve that correction without applying it twice.

The archived October 29 privilege handoff (`/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design/docs/_archive/handoff/2026-10-29-190237-parallel-build-paused.md`) records the earlier checkpoint. PAHT source from `a85c039`, `0e12a45` and `cf51f79` is now ported and reviewed in the coordinator candidate. Most other listed worker outputs were already integrated. Source ports do not merge worker ancestry; inspect current diffs before selecting further commits.

The resumed checkpoint is recorded in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design/docs/handoff/2026-11-01-100130-native-direct-execution-next.md`. Its proof limits and resume steps take precedence over the archived pause instructions.

Three dirty worktrees contain additional authored tracks:

- `auth-plugin-spec` proposes companion packaging. Reconcile its older research-only privilege claims with the current architecture before importing its text. The inputs are `docs/authentication-workflows.md` and `docs/superpowers/specs/2026-10-23-companion-authentication-design.md` in that worktree.
- `remote-auth-bridge` holds an older Python remote-approval implementation with overlapping protocols, installer and UI. Preserve it separately rather than merging it wholesale. Its `remote-auth/README.md` describes that alternative.
- `plan/unlock-ux-20261025` adds USB-first boot and screen-unlock policy proposals, including a ten-second USB-first bound. Its `docs/superpowers/plans/2026-10-25-screen-and-boot-unlock.md` leaves PIN decisions unresolved and contains no boot implementation.

The initial audit found 88 local branches, 88 worktrees and no stashes. On the owner's later cleanup request, the guarded tool removed four master-merged worktrees and their branches: `c1-ssh-turns`, `c2-key-busy-turns`, `c2-live-fixes` and `m4-boot-unlock`. No live herdr pane used those paths. The remaining count is 84 branches and 84 worktrees, with no stashes. Dirty worktrees remain, including the primary checkout and the earlier roadmap-reconciliation checkout.

C1 and C2 contained authored ignored review records. Their verified archives are committed in the coordinator at `7d48cb4`, under `docs/_archive/worktree-records/`, with a SHA-256 inventory. C2 live fixes contained only identified tooling caches; the old M4 worktree had no reported ignored files. No dirty or unmerged worktree was removed.

The SSH incident plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-24-basement-down-notifications.md`) records the connection-notice fix and deployment evidence. Its monitor, herdr retry, dashboard and caller-purpose proposals have separate owners and approval boundaries.

The machine boot plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`) owns boot behavior and rollout. Update rollout plan 4 (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-29-update-rollout-plan-4-design.md`) adds follower deployment and shell-restart handling. It requires the root auth helper before PAM files that reference it. Main's unattended reboot waits on boot unlock.

## What to do next

1. Continue final verification and fresh runtime acceptance for the inbox and CLI build (`docs/plans/2026-11-02-inbox-cli-integration.md`, removed 2026-11-14; in Git at `ce94c33`). Its source now composes registration, freshness, ordinary dispatch, interactive entry, and detached status. The older Broker-owned original-requester execution/output/settlement proof remains bounded to its frozen source. Complete installed prompt acceptance against the [remaining-work list](../../context/intent-map.md). Preserve the integrated master cleanup correction, connection notices, unrelated dirty files, and retained evidence.
2. Complete the remaining lifecycle acceptance: concurrent handoffs, internal reply/dispatch ordering, crash/reboot recovery and live committed-job conservation. Automate the fresh-onboarding prerequisite order. Finish onward role/grant/output barriers separately. Do not add a Main → Basement SSH shortcut.
3. Freeze the complete candidate and refresh its source, generation and release pins. Run Python, JavaScript, shell and native gates; then complete approved physical acceptance across seats, keys and targets. Keep unknown execution outcomes unknown and never replay completed requests.
4. Reconcile machine records and release contents before another rollout. Preserve the primary checkout's unrelated work during source integration.
5. Separately schedule M4's key-helper and scratch-LUKS proof. Reconcile its USB-first/PIN proposals, then finish the key-manager/profile and upstream tracks against explicit requirements.

The owner authorized resumed source builds and subagents on October 31. Work remains isolated from live installation, shell restarts and physical authentication. Disposable VM evidence does not establish hardware acceptance or complete fresh-machine onboarding.

## Evidence limits

The bounded lifecycle proof passed five fresh guests on runtime source `001b200be6e988821da8af26833905c3a50b963493c62664125777bcc9742e14` and candidate `0d29c5f27c3f5003078c24e063b0a4ddb2842eed6407c3a9d02dd0e87f905b9c`. It covers real producers, preparation, closed witness/pending state, enabled-only refusal, root-peer acknowledgement, sequential duplicate refusal, three artifact-drift refusals and actual `PAHA` reply `EPIPE` recovery. Native epoch and acknowledgement remain intact; only the validated empty outcome-store lock is added. No committed job existed.

That proof does not cover concurrent handoffs, internal success-reply ordering, crash/reboot or live-job outcomes. The fixture stages the approved recovery-policy artifact before capture; fresh production onboarding must still automate that order. Its native gate passed strict lint across 155 files and all 74 tests. Exact reports and raw evidence are retained under the coordinator's `.privilege-build/resume-20261031/activation-final-five/`.

The later direct queued proof supersedes the failed Launcher/component output experiment as the current execution checkpoint. Five fresh guests at source `982306a7b43d096fc28d775c78c94888e4164117` proved true exit 0, exact nonempty stdout/stderr with expected ls exit 2, two precommit loss refusals, and postcommit frontend death with the same root child surviving to truthful settlement. The installed Broker remained the sole OutcomeStore owner.

The [proof report](../../proof/2026-11-01-direct-queued-software-seat-proof.md) owns the A–K decision. Its committed manifest pins 5,440 files across 25 retained attempts plus final gate records. Every collection still says `accepted:false`. The source gate passed 3,745 Python tests with 171 skips, JavaScript and shell checks, and zero Ruff/basedpyright findings; each final guest passed 75 native tests. Earlier failed attempts remain failed evidence.

This bounded software-seat proof establishes neither complete inbox/CLI composition nor real SSH, physical keys, onward, crash/reboot, or deployment acceptance. The manifest detects later changes but cannot detect malicious same-UID host tampering before sealing. No new runtime or hardware test ran during the docs migration.

The earlier audit recorded installed-release marker `df471d8`; this documentation pass did not recheck it. The privilege handoff records that baseline with a narrow live laptop path, while master still contains older pre-rollout seat documentation. This review did not run a full installed drift check or inspect root-only state on every machine. Treat dated rollout reports as evidence for their exact tests, not blanket production acceptance.

The initial docgraph check reported nine dangling directory references. Replacing those directory links with inline paths cleared the dangling-reference gate; six orphan advisories remained at that check. Existing uncommitted handoffs, the Legion note and SSH mesh edits were read as working evidence and left untouched.

## Older decisions still need a disposition

The September roadmap left several decisions open. This review found no basis to close them:

- Confirm the disposition of the private lock-screen finding. Stock-dialog reproduction was completed; the old record says the report was not sent. Confirm current-version behavior before reporting; see [locked and remote sessions](../../../plans/security-locked-and-remote.md).
- Reconcile remote-session PAM handling with the newer seat and privilege designs. The earlier alternatives were on hold; see remote authentication (`plans/remote-ssh-auth.md`, removed 2026-11-14; in Git at `ce94c33`).
- Decide whether and how to restore `system-auth` in polkit, choose the final authentication profile and PIN policy, and close the proposed second-key PIN placeholder. The [PAM profiles proposal](../../proposals/omarchy-pam-profiles.md) and dialog plan (`plans/dialog.md`, removed 2026-11-14; in Git at `ce94c33`) supply the earlier context.

These are recorded decisions to resolve, not authorization to change live PAM or send a report.
