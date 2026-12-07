---
kind: plan
status: draft
last_verified: 2026-10-09
---

# Lock screen: security key, key + PIN, or password

Status: **requested 2026-10-09, not designed.** Brainstorm and spec here before building.

## What the user wants

Unlock the Omarchy lock screen with a YubiKey touch, or touch + PIN (a setting, switchable like
`auth-prompts-apply --pin`), with the password always available. It must **look and behave exactly
like the other omarchy-auth-prompts dialogs** (`ntw.polkit`, `ntw.ssh-askpass`): the card, accent
label, key glyph and its pulse, PIN field and tries line, wording, `shell.toml` settings.

## Starting point (read 2026-10-09, Omarchy 4.0.4)

- The lock screen is the shell plugin `omarchy.lock` (`/usr/share/omarchy/shell/plugins/lock/`:
  `Service.qml`, `LockView.qml`): "Quickshell session lock with separate password and fingerprint
  PAM flows". The password flow uses `/etc/pam.d/omarchy-lock-password` (faillock + `pam_unix`).
- Likely shape: a clone `ntw.lock` (as `ntw.polkit` clones `omarchy.polkit`) with a third flow on
  its own PAM service (`pam_u2f`, `cue`, `+presence`, PIN per setting), shown as the same card.

## Constraints

- [security-locked-and-remote.md](security-locked-and-remote.md): a touch at the lock screen once
  approved a hidden polkit request. The lock-screen key flow must take its turn like every other
  prompt (C2), so a touch there can never answer anything else, and vice versa.
- Device contention with SSH and polkit (one libfido2 user at a time): the same turn rules.
- Quickshell's session-lock fix (`wayland-lock` patch 0003 in omarchy-main's `quickshell-arch`)
  and the Obsidian note "quickshell-session-lock-unlock".
- Password must keep working with no key plugged in, and after wrong PINs (never lock the user out
  by blocking the YubiKey's FIDO PIN, which the `sk-ssh` keys share).
