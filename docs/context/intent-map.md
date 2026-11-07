---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-06
---

# Remaining authentication work

Normal SSH entry without manual route setup is next. The [roadmap](../../plans/README.md) owns delivery order and completion criteria. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns installed state and accepted tests.

## Active work

| Priority | Need | State |
| --- | --- | --- |
| 1 | Normal SSH followed by a root request approved at an enrolled seat. | Automatic entry is unbuilt. Explicit checked connection/open/run works. The [draft ordinary-SSH design](../specs/2026-11-06-ordinary-ssh-root-approval-design.md) proposes per-request scopes while keeping the login shell ordinary; the behavior choice remains pending. |
| 2 | Four-machine live acceptance. | Asus target, physical root approvals from Legion/Asus, key 0406, fresh Legion local password, and basement/Asus cached UI checks remain open. Twelve enrolled routes are not twelve verified routes. |
| 3 | Clear failures and proven queue advancement. | Missing requester directory fixed on all four. Retain receipt IDs and distinguish pre-queue refusal, waiting, cancellation, expiry and unknown execution. Test two sequential approvals. |
| 4 | Recovery and release acceptance. | Interactive descendants, replacement-process status, controller loss, concurrent lifecycle work, crash/reboot and integrated rollback remain incomplete. Freeze matching source/runtime manifests. |

## Completed bounded work

- Shared UI, inline Details, keyboard controls, process provenance and optional agent text: [UI architecture](../architecture/authentication-ui.md).
- Native inbox/CLI composition, command output ownership and repeatable direct approval: [protocol architecture](../architecture/remote-privilege.md).
- Main-seat root approval on Legion and basement with key 0407, generation-two installation, startup repairs and retained history: [deployment architecture](../architecture/remote-privilege-deployment.md).
- Main-to-Legion and delegated Legion-to-main SSH demonstrations: [SSH-signing architecture](../architecture/seat-signing.md). Its [physical runbook](../../plans/ssh-seat-signing-live-validation.md) remains open.

## Deferred and rejected directions

Onward root execution through a requester distinct from the target is deferred. Normal SSH into a target followed by a target-local root request does not require that separate feature. Broader SSH-signing cases, full two-key/twelve-route coverage, crash/reboot and rollback need their own results.

An upgrader or reinstall tool is not a delivery prerequisite. The owner chose manual deployment. Existing upgrade source is retained; wholesale deletion is deferred. Preserve older dirty `remote-auth-bridge` and `auth-plugin-spec` worktrees and reconcile them selectively.

Boot unlock, key-manager/PAM profiles, root-owned dialog distribution, upstream reporting and the herdr connection opener remain [separate product tracks](../../plans/README.md).

## Needs owner decision

For normal SSH entry, settle approval-seat selection and behavior when a seat is locked, unavailable or competing with another seat. Preserve per-command approval and the original requester's output. An SSH environment variable cannot establish root authority.

Older unresolved policy choices remain: disposition of the private lock-screen finding, remote-session PAM policy, final authentication profile/PIN policy, restoring `system-auth`, and the second-key PIN placeholder. This migration does not decide them.

## Legacy-unverified sweep

The scoped migration began with ten stale warnings, zero errors and no legacy-unverified findings. Default docgraph discovery omits some `plans/` and `machines/` material, and no `docgraph.toml` workflow is configured. This is not a completed repository-wide legacy audit. Historical stale warnings outside this migration remain separate debt.
