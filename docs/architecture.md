---
kind: architecture
status: built
owner: ntw
last_verified: 2026-12-05
---

# Authentication prompts and remote approval architecture

This repository builds two layers: local authentication turns and the shared authentication card. Remote root approval and seat SSH logins moved to remote-approval, and the delegated SSH signer and root broker that used to live here were removed on 2026-12-01. Boot unlock is a planned layer with no code yet. The [roadmap](../../plans/README.md) holds delivery order; the [current state](context/current-state.md) holds what is installed today.

The [neighbours page](architecture/three-repositories.md) lists the contracts with remote-approval and auth-cards, and links to their own architecture pages. The layers below are the path this repository installs.

[![This repository and its neighbours](diagrams/system/context.svg)](diagrams/system/context.svg)

The [diagram index](diagrams/README.md) lists every picture and the page that explains it; the [system pictures](diagrams/system/README.md) are the place to start. The [open items](open-items.md) page lists what is left.

The [agent context](../CLAUDE.md) records the development and authentication rules.

## Local prompts share an authentication turn

Every SSH login, `pkexec-queued` call and polkit request that may use a security key takes a turn, so two programs never wait on the key at once. The SSH gate runs from the SSH config before any key is touched. A login over a live ControlMaster takes no turn, and neither does one whose server does not answer. A root PAM waiter holds `pam_u2f` until its turn comes.

Discovery reads sysfs and process and lock state; it never probes a key during authentication. Arbitrary FIDO programs do not take turns. User and root parts install separately through `install.py`, which builds versioned releases and restores replaced files on uninstall.

Details, including the PAM stack, the locked hold and the module charters: [local authentication architecture](architecture/local-authentication.md).

## One card, from auth-cards, for polkit and SSH

The polkit and SSH askpass plugins show the same card, `AuthCard.qml`, which lives only in auth-cards. The installer copies it into both plugins as `AuthUi/AuthCard.qml`. remote-approval's seat card is the same component in its own plugin. They share short process and action titles, keyboard controls, inline Details and process attribution. Optional agent text is presentation only. Sharing the card does not merge SSH signing with root authority.

Details, including the touch countdown and the SSH card's wording: [authentication UI architecture](architecture/authentication-ui.md).

## Remote approval and seat SSH logins live in remote-approval

The remote-approval seat key service now signs seat SSH logins, and its `approve-pam` helper asks a seat to approve a root request on the target. This repository supplies the local turn and card those requests fall back to. remote-approval documents itself in `/mnt/work/projects/remote-approval/docs/architecture/README.md`; the [neighbours page](architecture/three-repositories.md) lists the contracts.

The delegated SSH signer, the root broker, the patched OpenSSH and their QEMU lab were removed from this repository on 2026-12-01, in commit `9955e36`. Their architecture is kept as dated history: [seat signing](_archive/retired-privilege-20261201/architecture/seat-signing.md), [remote privilege](_archive/retired-privilege-20261201/architecture/remote-privilege.md), [its deployment](_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md) and [ordinary SSH](_archive/retired-privilege-20261201/architecture/ordinary-ssh.md). The [retirement plan](plans/2026-11-29-legacy-privilege-retirement.md) records the cutover.

## Boot unlock cannot depend on the desktop

M4 plans a Rust key helper and boot coordinator, a Plymouth interface, initramfs integration and a remote-unlock client. They must work before the user session exists. Only phase 0 is done and no boot code exists. The planned shape and its picture: [boot unlock](architecture/boot-unlock.md). Sources: the [M4 design](specs/2026-10-09-m4-boot-unlock-design.md), the [M4 plan](plans/2026-10-10-m4-boot-unlock.md) and the machine boot plan (`/mnt/work/projects/machine-configuration-omarchy-main/docs/plans/2026-10-09-systemd-boot-unlock.md`).

## Adjacent projects own rollout and reconnect behavior

The machine-config repository owns boot deployment, update rollout, monitoring and machine recovery. Its rollout must install this project's root helper before dependent PAM files. Reconnect purpose and retry policy belong to callers such as herdr. The SSH "connection pending" notice belongs here.
