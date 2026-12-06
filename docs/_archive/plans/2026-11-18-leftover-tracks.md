---
kind: plan
status: superseded
owner: ntw
created: 2026-11-18
last_verified: 2026-11-25
---

# Three leftover documents, in order

> **Superseded 2026-12-05.** The handoff pictures are done. The companion packaging spec was abandoned, because it assumed the seat signer removed in 9955e36. The screen and boot draft lives at `docs/plans/2026-10-25-screen-and-boot-unlock.md`. Open work: `plans/README.md`.

The handoff pictures are on master.

On 25 November 2026 the screen and boot draft was copied onto master with a review note.

The companion spec was reviewed the same day and left off master.

1. The handoff pictures were copied, checked, and linked on 18 November 2026. That check was not repeated on 25 November.
2. Rewrite the companion packaging spec against current remote privilege before importing it. The 25 November review found the October text still stale, so it stays off master.
3. The screen and boot draft is on master and still waits behind ordinary SSH approval. The copy does not authorize implementation.

This plan authorizes those writing steps. It does not authorize enrollment, PAM edits, installation, reboot, or boot code.

## Agent Index

- Read when: deciding whether the companion spec can be imported, or reading the screen and boot draft now on master.
- Evidence: the worktrees named below, [the screen and boot draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md), [the delivery roadmap](README.md), [remote privilege](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege.md), [the lock-screen request](lock-screen.md), and [the LUKS overview](luks.md).
- Remaining work: rewrite the companion spec. Revise lock-screen and M4 only after ordinary SSH approval and the middle PIN answer. Ordinary SSH approval stays the blocking delivery work in the roadmap.
- Boundary: copying pictures and revising these documents is separate from implementing lock, boot, or a companion installer.

## The worktrees still hold text that is not this copy

The primary checkout is master. The picture worktree was removed after its pictures were copied. Its older `docs/architecture.md` was discarded.

The companion files are still only in their worktree. The screen and boot worktree remains because its copy has no 25 November review note.

| Track | Branch | Worktree |
| --- | --- | --- |
| Companion packaging | `auth-plugin-spec` | `/mnt/work/worktrees/omarchy-auth-prompts/auth-plugin-spec` |
| Screen and boot unlock | `plan/unlock-ux-20261025` | `/mnt/work/worktrees/omarchy-auth-prompts/unlock-ux-plan` |

Both remaining tips are `33dd196`.

## The handoff pictures are on master

The pictures are in [docs/diagrams](../docs/diagrams/README.md). They were checked against the named source on 18 November 2026.

The set has the original eight pictures plus five sequences.

These claims in the copied pictures were wrong, and the pictures now say this instead.

- The seat signs `approval-v2`, or `approval-v4` when the route flag is on. The copied picture said `approval-v1`.
- The target entry lists the current route with PRPC, then enters the inbox. The copied picture called that whole step PRPC.
- Exit 0 from the PAM waiter skips the prompting shape and can only reach a password prompt. The copied picture sent that skip into `pam_u2f`.
- Output is bound before approval. That step is not a request-reply channel.
- An error after registration removes the SSH entry and leaves ssh unchanged.
- Every watchdog ending removes the turn entry. The activity now loops while the action is wait.

The unknown-outcome icon remains the dead-letter sprite. The code has no dead-letter queue, and an unknown result is not submitted again.

The picture worktree's `docs/architecture.md` was not imported. Master's architecture page still carries the five-second begin window verified on 16 November 2026.

## Rewrite companion packaging before import

Reviewed on 25 November 2026.

The spec still calls `yubikey-remote` research only, and it says privilege on the target remains unimplemented.

The workflow guide still says the project does not have a working remote pkexec approval bridge.

Those sentences describe October 2026 research, not the broker that is built. The three files were not copied onto master. The README link staged in that worktree was not applied.

The companion spec is uncommitted in the second worktree.

The spec was last verified on 23 October 2026.

The uncommitted files are `docs/superpowers/specs/2026-10-23-companion-authentication-design.md`, `docs/authentication-workflows.md`, and the review record beside the spec.

It proposes four selectable modules over one companion core: `yubikey-local`, `ssh-local`, `yubikey-remote`, and `ssh-remote`.

Its remote-privilege claims are stale. It calls `yubikey-remote` research only, and it says privilege on the target is unimplemented.

The workflow guide beside it says the project has no working remote pkexec approval bridge.

Master's remote privilege architecture is the built broker, enrollment, inbox, direct path, lifecycle, and status recovery.

Rewrite the spec and that guide against that architecture before copying either onto master.

Leave the 23 October review record as dated history.

Seat signing is built. In the spec it is `ssh-remote`.

Its live runbook is still open on the roadmap.

The spec's remaining owner choices are:

- password fallback versus key-only policy
- refusing remote pkexec versus supporting a method
- manual FIDO versus a forwarded-agent PAM method or TOTP
- PIN and presence requirements
- whether to accept another PAM dependency

Mark each one settled by the current architecture, or still open.

Do not treat the October research notes as the decision.

The spec also recommends two UI repositories, one companion artifact with module manifests, and no new daemon. Those are author recommendations, not an approved install shape.

This stays a separate track. It does not block ordinary SSH approval.

It does not become an installer change in this plan.

## The screen and boot draft is on master and still waiting

The 25 October proposal is [the screen and boot draft](../docs/plans/2026-10-25-screen-and-boot-unlock.md). The 25 November review copied it with a note.

That note records four limits. "What works today" and the UUID table stay the 25 October record. Serial REDACTED-NANO-A is absent from the proposal's key list. Super+K and Super+P are unapproved. The middle PIN answer is still open.

The worktree copy remains at `docs/superpowers/plans/2026-10-25-screen-and-boot-unlock.md` in `/mnt/work/worktrees/omarchy-auth-prompts/unlock-ux-plan`. That copy has no review note.

It was last verified on 25 October 2026.

It adds the following.

- A security-key flow beside lock-screen password.
- A USB keyfile wait of at most 10 seconds.
- Three key policies: touch only, PIN once per boot, and PIN every time.

[The lock-screen request](lock-screen.md) is still the 9 October 2026 note. It has no design.

[The LUKS overview](luks.md) points at the 9 October design and the 10 October M4 plan.

The roadmap says only M4 phase 0 is done and no boot code exists.

The 25 October proposal does not add that code.

One owner question is still open. For the middle policy, the proposal says a successful disk PIN satisfies that boot's first screen-key PIN requirement. The screen unlock stays separate. That answer is not confirmed.

Password unlock would not count as that PIN proof.

After USB or passphrase boot, the first screen-key unlock would still require PIN and touch.

When this track opens, revise the lock-screen request and the M4 documents so they include the 10-second USB stage and the three policies.

The 25 November copy left the 25 October "What works today" prose in place. That prose records laptop USB reboots on that date, main's USB enrollment, the boot-image checks, and that main had not been reboot-tested. Check it again before anyone treats it as the current machine state.

The machine table on that page is only USB filesystem and root LUKS UUIDs. The 25 November copy left that table in place. Check those UUIDs again before anyone uses them.

Do not start this track ahead of ordinary SSH approval.

Do not enroll keys, change initramfs, or reboot under this plan.

## Rewrite the spec, then revise lock-screen and M4

1. Done on 18 November 2026: the handoff pictures are on master, linked, and checked. The picture worktree is removed.
2. Rewrite the companion spec and the workflow guide against current remote privilege, then decide whether to import the revised text. Leave the 23 October review record as history.
3. After ordinary SSH approval, and after the middle PIN answer, revise the lock-screen request and the M4 documents from the 25 October proposal.

Remove a surviving worktree only after its text is on master or explicitly discarded. The screen draft is on master, and its worktree stays because the copy there has no review note. The companion worktree stays because those files were left off master.
