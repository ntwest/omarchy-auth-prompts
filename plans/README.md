# FIDO2 security keys on Omarchy: plan

Status: **stub**, started 2026-09-16. Facts here were checked on the tower (Omarchy 4.0.4,
pam-u2f 1.4.0, systemd 261); anything not checked says so.

The goal is security keys that work well on Omarchy for everyone, not just this tower: a key
prompt instead of a password prompt, more than one key, a choice between convenience and real
two-factor login, and later disk unlock. Work starts on the tower, then goes upstream.

## Where things stand on the tower

- Omarchy's built-in Setup > Security > Fido2 (`omarchy-setup-security-fido2`) is live for `sudo`
  and polkit. It wrote `auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2` to both, and
  replaced `/etc/pam.d/polkit-1` with a bare stack that skips `system-auth`.
- Both keys are registered, touch only, no PIN: credential 1 is `0407` (5 NFC, serial REDACTED-NFC-A),
  credential 2 is `0406` (5C Nano, serial REDACTED-NANO-C). Verified 2026-09-16 with a silent assertion
  per key (`fido2-assert -G -t up=false`).
- The polkit dialog is still stock: it shows "Enter password" while waiting for a touch.

## The setups people want

| Setup | You do | Fallback | Two factors? |
|---|---|---|---|
| 1. Key unlocks | touch | password | no: key or password |
| 1b. Key unlocks, PIN on | PIN, touch | password | no: the password alone still works |
| 2a. Two-factor, no password | PIN, touch | another registered key | yes: have the key, know the PIN |
| 2b. Two-factor, key + password | touch, password | another registered key | yes |

A password fallback cancels two-factor: whatever the password alone opens is only as strong as
the password. In 2a and 2b the fallback is a second key, and the last resort is booting a
snapshot or a live USB.

## Milestones

| | Work | Plan | Status |
|---|---|---|---|
| M1 | Polkit dialog understands security keys | [dialog.md](dialog.md) | built and previewed, not live |
| M2 | Key manager: add, name, remove, order, test keys; pick a setup | [key-manager.md](key-manager.md) | stub |
| M3 | Ship it: plugin for others, Omarchy PRs, pam-u2f `--device` | [key-manager.md](key-manager.md), [pam-u2f.md](pam-u2f.md) | stub |
| M4 | Disk unlock (LUKS) with the same keys | [luks.md](luks.md) | stub; blocked on Omarchy's initramfs |

## Where each piece belongs

| Piece | Runs as | Home |
|---|---|---|
| Dialog | shell plugin code (QML) | tower: root-owned patch + pacman hook; others: plugin; later an Omarchy PR |
| Key manager | terminal script, needs root | tower repo first, then a PR to `omarchy-setup-security-fido2` |
| Device selection in `pamu2fcfg` | C | PR to Yubico/pam-u2f |
| LUKS unlock | initramfs, Plymouth | Omarchy core: hooks and theme |

## Decisions so far

- Dialog on the tower ships as a patch to the built-in plugin, re-applied by a pacman hook, so the
  code that sees the password stays root-owned (2026-09-14, reaffirmed 2026-09-16).
- The dialog follows what PAM asks for (PIN prompt, password prompt, waiting) rather than guessing
  the setup from config files, so one dialog covers all four setups.
- Two-factor setups require at least two registered and tested keys.

## Open

- Restore `system-auth` in `/etc/pam.d/polkit-1`: explained, not yet approved.
- Which setup the tower ends on, and PIN on or off.
- Second PIN prompt placeholder "PIN for your next key": proposed, not yet approved.
- The key's touch timeout (how long before the password fallback): not measured.
