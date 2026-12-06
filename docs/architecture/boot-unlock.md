---
kind: architecture
status: draft
owner: ntw
created: 2026-12-05
last_verified: 2026-12-05
---

# Boot unlock is planned and has no code

Boot unlock (M4) is planned and has no code. Only phase 0, repository housekeeping, is done. It would open omarchy-main's encrypted root at boot with either YubiKey and its PIN, the password or the recovery key, at the keyboard or from another machine. This repository has no `boot/` workspace, no initramfs hooks, no Plymouth theme and no `remote-unlock` client. This page draws the planned shape so later work starts from one picture. The [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md) holds the detail.

## Agent Index

- Read when: starting boot unlock, the lock screen, or any change that would read a key outside a desktop session.
- Evidence: the [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md), the [M4 plan](../plans/2026-10-10-m4-boot-unlock.md), the [25 October screen and boot draft](../plans/2026-10-25-screen-and-boot-unlock.md), and `git ls-files` showing no boot code on 2026-12-05.
- Remaining work: phases 1A to 5 of the M4 plan, and the open questions in the [intent map](../context/intent-map.md).
- Boundary: planning only. Nothing here authorizes enrollment, initramfs changes, installation or a reboot.

## The planned parts

[![Planned boot unlock containers](../diagrams/boot/container-boot-unlock.svg)](../diagrams/boot/container-boot-unlock.svg)

- **`auth-prompts-unlock`**, Rust, runs in the initrd as one process. It owns the Plymouth questions, PIN accounting, the password fallback and opening the volume. Its `--remote` mode, run as dropbear's forced command, relays a remote session's frames to `/run/auth-prompts-unlock.sock`.
- **`auth-prompts-fido2`**, Rust over libfido2, handles one device per call with JSON in and out. It finds devices from sysfs only and never calls `fido_dev_info_manifest`, which opens every hidraw node without the lock. It runs in the initrd and on a client machine.
- **The Plymouth card** draws the same card look as the polkit card.
- **`remote-unlock`**, stdlib Python, runs on a laptop or basement. It reaches the locked machine over SSH to the initrd's dropbear. It never does key work itself. Every key step goes through `auth-prompts-fido2` with the key plugged in at the client. It holds an auth turn only around its own key steps.
- **machine-configuration-omarchy-main** owns the boot image, its deployment and the behaviour plan; where the plan and the design disagree, the plan wins.

## Boundaries that hold before any code exists

- The boot side has no Python and no desktop shell, so it cannot use the auth-turn queue or the polkit card. The screen lock and boot unlock share wording and policy ideas, but use separate credentials and runtimes.
- Never put `rd.luks.*` on the kernel line. Never wipe slot 0 or the password slot. Never run `--wipe-slot=fido2`; wipe a numbered FIDO2 slot only when its secret may be exposed. These rules come from [the LUKS notes](../../plans/luks.md).
- The 25 October draft adds a 10-second USB-first stage and three PIN policies that the M4 design does not yet include. Whether a successful disk PIN also satisfies that boot's first screen-key PIN is an open owner question.
