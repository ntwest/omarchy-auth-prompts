# M1: security keys in the polkit dialog

Status: **built and previewed, not live.** Code: [`../polkit-dialog/`](../polkit-dialog/), with the
unmodified Omarchy 4.0.4 files in `stock/` to diff against.

## Problem

Omarchy 4.0.4's polkit dialog (`shell/plugins/polkit/PolkitAgent.qml`) knows fingerprint and
password. While `pam_u2f` waits for a touch, PAM asks for no input, yet the dialog shows "Enter
password", and typing into it does nothing. When PIN verification is on, the PIN prompt looks
exactly like the password field, so people type their account password into it and use up the
key's PIN attempts (8, then the PIN blocks).

## What pam-u2f 1.4.0 does (from `util.c`, `do_authentication`)

1. Silently checks which plugged-in keys hold a registered credential; none: fails at once.
2. Works through credentials in authfile order, one key at a time. Only the key being asked
   blinks.
3. PIN on: asks `Please enter the PIN: ` first, then sends the cue
   `Please touch the FIDO authenticator.` (once per request, as info text), then waits.
4. A wrong PIN or a timeout fails that key with no retry and moves to the next credential, so a
   second PIN prompt is always for a different key.
5. Every key failed: the next PAM module (the password) runs.

## Behaviour

- Waiting on a key: square card with the key icon (like fingerprint mode). Escape cancels.
- After a PIN is submitted: back to the key icon while the touch is pending.
- PIN prompt: key icon, placeholder "Security key PIN".
- Anything else PAM asks: the stock password field.

## Settings (`[polkit]` in shell.toml)

A theme's `shell.toml` can set these; `~/.config/omarchy/shell.toml` overrides the theme.

| Key | Values | Default |
|---|---|---|
| `security-key-icon` | `"U+XXXX"` or a pasted glyph | `U+F43D` (outline key) |
| `security-key-hint` | text, or `none` | "Touch your security key"; "Touch the blinking key" with 2+ FIDO devices plugged in |
| `security-key-icon-blink` | `always`, `multiple`, `never` | `multiple`: pulse the icon when 2+ FIDO devices are plugged in |

The tower sets `security-key-hint = none`.

Device count comes from `fido2-token -L` when the dialog opens. It counts plugged-in FIDO devices,
not registered ones; the "blinking key" wording is right either way.

## Checks done

- Node tests for the model functions (PAM detection, PIN prompt, icon and hint settings).
- Compiles in Quickshell on Wayland without instantiating (no second polkit agent); a deliberate
  typo inside the card is caught, so the check covers the whole file.
- Offscreen previews of every state with Omarchy's own components and the current theme.

## Still to do

- [ ] Live test through a plugin clone: touch; no key (password at once); no touch (password
      after timeout, measure it); Escape; wrong password; both keys plugged in.
- [ ] PIN tests (needs `pinverification=1` in `/etc/pam.d/polkit-1`): right PIN; wrong PIN falls
      through; two keys with PIN.
- [ ] Decide on "PIN for your next key" for a second PIN prompt.
- [ ] Export as a patch; pacman hook that re-applies it after `omarchy` upgrades and notifies when
      it no longer applies; installer run once through pkexec.
- [ ] Offer upstream to omacom/omarchy.
