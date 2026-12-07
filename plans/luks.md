---
kind: plan
status: draft
owner: ntw
created: 2026-09-16
last_verified: 2026-12-05
---

# M4: unlock the disk (LUKS) with the same keys

Status: **planned, not started (checked 2026-12-05): only M4 phase 0 is done, and no boot code exists.** The design and the build are elsewhere; **this file's
"How FIDO2 unlock works", "Blockers" and "Plan sketch" sections below are history (2026-09), kept
for the reasoning, and are superseded where they differ:**

- Build plan: [`docs/plans/2026-10-10-m4-boot-unlock.md`](../docs/plans/2026-10-10-m4-boot-unlock.md)
  (phases 0–5); spec: [`docs/specs/2026-10-09-m4-boot-unlock-design.md`](../docs/specs/2026-10-09-m4-boot-unlock-design.md).
- Behaviour and rollout: machine-configuration-omarchy-main `docs/plans/2026-10-09-systemd-boot-unlock.md`.
- Our own unlock service replaces systemd's FIDO2 attempt: PIN slots on both keys, Enter at the
  PIN prompt (or P during the touch wait) for the password, remote unlock with the key at the
  other machine, recovery key.
- **Never put `rd.luks.*` on the kernel line** (it brings back `systemd-cryptsetup@root`, which
  races our service); the "sd-encrypt with `rd.luks.*`" route below is not used.
- **Never wipe slot 0 or the password slot**: setup 2a below (passphrase wiped) is not planned;
  the password stays as the fallback. Wiping one numbered FIDO2 slot is only for a suspected
  secret exposure (spec), never `--wipe-slot=fido2`.

## Why it matters here

The tower's root is LUKS2 on `nvme1n1p2` (it was `nvme0n1p2` until the second NVMe was fitted
on 2026-09-20 — address it by UUID), and SDDM logs `ntw` in automatically
(`/etc/sddm.conf.d/autologin.conf`). The disk passphrase at boot is effectively the login, so the
boot unlock should use the same setup as `sudo` and polkit.

## How FIDO2 unlock works

`systemd-cryptenroll --fido2-device=PATH|auto` stores a credential on the key and binds a LUKS
keyslot to its `hmac-secret`. Each key gets its own keyslot, and any one slot unlocks the disk.
Options (systemd 261 man page): `--fido2-with-client-pin` (default yes),
`--fido2-with-user-presence` (default yes), `--fido2-with-user-verification` (default no).
`--recovery-key` adds a long random key; `--wipe-slot=password` removes the passphrase.

| Setup | On LUKS | Possible? |
| --- | --- | --- |
| 1. touch or passphrase | touch-only slot per key, passphrase kept | yes |
| 1b. PIN + touch or passphrase | PIN slot per key, passphrase kept | yes |
| 2a. key + PIN only | PIN slot per key, recovery key, passphrase wiped | yes |
| 2b. key + passphrase | needs two slots together | **no**: slots cannot be combined |

## Blockers on Omarchy 4.0.4

1. Omarchy's `/etc/mkinitcpio.conf.d/omarchy_hooks.conf` uses the busybox `encrypt` hook with
   `cryptdevice=` on the kernel command line. That hook has no token or FIDO2 support. FIDO2 needs
   the `systemd` and `sd-encrypt` hooks with `rd.luks.*` options.
2. Omarchy's `btrfs-overlayfs` hook (booting read-only snapshots from Limine) is busybox only:
   `add_runscript`, no systemd unit. Switching the initramfs breaks snapshot boot until it has a
   systemd version.
3. The Omarchy Plymouth theme (`/usr/share/plymouth/themes/omarchy/omarchy.script`) draws the lock
   and bullets but ignores the prompt text, so a PIN prompt looks like the passphrase prompt, and
   messages such as "touch the key" appear as small text at the top left.
4. Omarchy owns the hooks file and the kernel command line, so local edits may be undone by updates.

## Not verified

- The exact prompts `systemd-cryptsetup` sends through Plymouth for PIN and touch.
- Whether Omarchy's `plymouth` hook works unchanged in a systemd initramfs.
- `resume` (hibernation) under `sd-encrypt` on this tower.

## Plan sketch

1. A systemd version of `btrfs-overlayfs`; propose upstream.
2. Plymouth theme: show the prompt text, and a key state like the polkit dialog's.
3. Switch the initramfs with the passphrase slot kept; test normal boot, snapshot boot, resume.
4. Enroll both keys (`--fido2-device=/dev/hidrawN`, one per key).
5. Only for 2a: recovery key stored offline, then wipe the passphrase slot.

Recovery if boot breaks: the Omarchy 4.0.4 installer on the PNY stick, plus the passphrase.

## Separate question

Wake-on-LAN cannot unlock the disk without someone at the machine, with a passphrase or a key.
TPM2 auto-unlock would allow unattended boots but protects less if the whole tower is stolen. Not
planned.
