---
kind: architecture
status: active
last_verified: 2026-11-25
---

# Authentication prompts and remote approval architecture

The project has four built layers: local authentication turns, a shared authentication card, delegated SSH signing and remote root approval. Ordinary SSH ties the last one to a plain `ssh` login. Boot unlock is a planned fifth layer with no code yet. The [roadmap](../../plans/README.md) holds delivery order; the [current state](context/current-state.md) holds what is installed today.

The [three-repository map](architecture/three-repositories.md) names the seat and the card that live in remote-approval and auth-cards, the contracts between the three repositories, and which plan is the cutover. The layers below are the path this repository still installs.

The [handoff pictures](diagrams/README.md) draw the SSH and polkit turns, ordinary SSH, seat signing, and one broker command, with a sequence for each. The shared card has no picture in that set.

The [agent context](../CLAUDE.md) records the development and authentication rules.

## Local prompts share an authentication turn

Every SSH login, `pkexec-queued` call and polkit request that may use a security key takes a turn, so two programs never wait on the key at once. The SSH gate runs from the SSH config before any key is touched. A login over a live ControlMaster takes no turn, and neither does one whose server does not answer. A root PAM waiter holds `pam_u2f` until its turn comes.

Discovery reads sysfs and process and lock state; it never probes a key during authentication. Arbitrary FIDO programs do not take turns. User and root parts install separately through `install.py`, which builds versioned releases and restores replaced files on uninstall.

Details: [local authentication architecture](architecture/local-authentication.md).

## One card for polkit, SSH and remote root

Polkit, SSH and remote root share short process and action titles, keyboard controls, inline Details and process attribution. Optional agent text is presentation only. Sharing the card does not merge SSH signing with root authority.

Details: [authentication UI architecture](architecture/authentication-ui.md).

## Delegated SSH signing is a separate constrained service

Seat signing lets the owner approve an onward SSH authentication at the machine where they sit. A local supervisor owns a per-job signing agent with pinned requester and destination policy, expiry, a signature budget and an authentication turn. Lock, expiry, disconnect and cancellation end the signer. They do not revoke a shell that already logged in. Initial policy covers `ntw`, not delegated root.

Details: [seat-signing architecture](architecture/seat-signing.md). Physical acceptance is open in the [live runbook](../../plans/ssh-seat-signing-live-validation.md).

## Remote root approval has its own root authority

A root Broker binds one privileged command to reviewed policy, the caller's kernel identity, a fresh approval signed at the seat, and a durable outcome.

A reused SSH connection carries the request but grants no command authority.

The original requester keeps its output streams.

An uncertain command is never replayed.

In source, a pending begin stays open for five seconds.

Main's root seat uses five seconds.

Legion, basement and Asus still use two seconds.

Details: [remote privilege architecture](architecture/remote-privilege.md).

Installed versions, generations and accepted routes: [deployment architecture](architecture/remote-privilege-deployment.md).

## Ordinary SSH reaches root approval without extra steps

After a plain `ssh ntw@target`, a root request on the target asks the enrolled source seat for approval. SSH keeps the configured login identity and borrows the persistent connection to carry the approval. The login shell stays outside the approval scope, and a failed remote setup refuses rather than falling back to local authentication.

Details: [ordinary SSH architecture](architecture/ordinary-ssh.md).

## Boot unlock cannot depend on the desktop

M4 plans a Rust key helper and boot coordinator, a Plymouth interface, initramfs integration and a remote-unlock client. They must work before the user session exists. Only phase 0 is done. Sources: the [M4 design](superpowers/specs/2026-10-09-m4-boot-unlock-design.md), the [M4 plan](superpowers/plans/2026-10-10-m4-boot-unlock.md) and the machine boot plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`).

## Adjacent projects own rollout and reconnect behavior

The machine-config repository owns boot deployment, update rollout, monitoring and machine recovery. Its rollout must install this project's root helper before dependent PAM files. Reconnect purpose and retry policy belong to callers such as herdr. The SSH "connection pending" notice belongs here.
