---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-07
---

# Remaining authentication work

Ordinary SSH entry is implemented on all four machines. Main-to-Legion post-PIN cancellation and a fresh approved request now pass in one surviving shell. Concurrent queue progression and the wider failure matrix remain next. The [roadmap](../../plans/README.md) owns delivery order and completion criteria. The [deployment architecture](../architecture/remote-privilege-deployment.md) owns installed state and accepted tests.

## Active work

| Priority | Need | State |
| --- | --- | --- |
| 1 | Complete ordinary SSH approval acceptance. | The installed main-to-Legion repair passed post-PIN cancellation and a following approved `/usr/bin/true` request in one surviving shell. Main is generation three and Legion generation two. Concurrent queue progression, expiry, disconnect, locked-seat and wider matrix cases remain open. The cold connection/key dialog can continue to timeout after disconnect. |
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

The [local authentication architecture](../architecture/local-authentication.md) captures implemented C1/C2 behavior. Its remaining local product work is:

| Track | Remaining work and evidence |
| --- | --- |
| Lock-screen authentication | Design and implement the key/PIN flow, password fallback, shared UI and queue participation. The [lock-screen request](../../plans/lock-screen.md) is still a proposal. |
| Recovery and profiles | Resolve retry gating, two-key recovery, profile/PIN policy and key-manager requirements. The [key-only investigation](../../plans/key-only-failures.md) predates the implemented fallback notice. |
| Manual USB reset | Verify physical voltage cutoff and recovery of an actively wedged applet. Existing restricted reset source alone does not establish either. |
| Distribution and upstream | Decide whether to finish root-owned dialog packaging; recheck current upstream versions and report disposition. The [lock-asymmetry draft](../../plans/upstream-lock-asymmetry.md) is not evidence of submission. |

Optional timeout explanations and second-key PIN wording need requirement confirmation before becoming delivery blockers. The [dialog history](../../plans/dialog.md) retains their earlier context.

## Needs owner decision

The implemented ordinary-SSH default selects the root-enrolled source seat and configured enrolled key. A selected remote request refuses if setup fails; it never switches silently to local authentication or another seat. Different selection or fallback behavior would require an explicit policy decision. An SSH environment variable cannot establish root authority. The [ordinary-SSH architecture](../architecture/ordinary-ssh.md) records these boundaries.

Older unresolved policy choices remain: disposition of the private lock-screen finding, remote-session PAM policy, final authentication profile/PIN policy, restoring `system-auth`, and the second-key PIN placeholder. This migration does not decide them.

## Legacy-unverified sweep

The scoped migration began with ten stale warnings, zero errors and no legacy-unverified findings. Default docgraph discovery omits some `plans/` and `machines/` material, and no `docgraph.toml` workflow is configured. This is not a completed repository-wide legacy audit. Historical stale warnings outside this migration remain separate debt.

## November 7 cancellation acceptance findings

The [post-PIN cancellation plan](../plans/2026-11-07-post-pin-cancellation.md) tracks the installed repair and remaining cases. The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) retains exact terminal markers and their limits. In the initial tests, two ordinary-SSH root requests completed in one surviving Legion shell. A cancelled card returned status 69. On a subsequent request, the owner reported only a waiting notification and no approval popup before a key touch. Later terminal results alone do not establish correct approval presentation or cancellation recovery.

Source review confirmed that the installed candidate's pre-repair reply listener closed after receiving the PIN, while the card still offered Cancel during touch wait. The installed repair retains cancellation through signing. Later main-to-Legion tests passed post-PIN cancellation and a fresh approved request in the same shell. A separately reproduced QML null-details error has a source fix and an isolated regression test; it is not yet the established cause of the missing popup. The queue and route list were empty when the final test session closed.
