# YubiKey login for pkexec and sudo

Status as of 2026-09-14: **planned, not enabled.** This file is the plan and the to-do list.

The goal is fewer password prompts. Claude Code's shell has no terminal, so `sudo` cannot prompt
there, and every root step goes through `pkexec`, which opens the Omarchy password dialog each
time. A touch of this machine's YubiKey should stand in for the password.

## Current state

- `pam-u2f` and `libfido2` are installed. Nothing uses them: no `pam_u2f.so` line is in any PAM
  file, `/etc/pam.d/polkit-1` does not exist, and there is no key registration.
- `install-yubikey-auth.sh` in this directory ran once on 2026-09-14 and was rolled back with
  `--uninstall`. It is superseded by the plan below and should be deleted (see to-dos).
- There are two keys. Both get registered everywhere a key is used, so either can stand in for the
  other:
  - **`1050:0407`, YubiKey OTP+FIDO+CCID:** this machine's key.
  - **`1050:0406`, YubiKey FIDO+CCID:** the laptop's key, and this machine's backup. GitHub and a
    few web logins already require it.
- `fido2-token -L` and `lsusb -d 1050:` show which keys are plugged in.

## What went wrong on the first attempt

1. **Wrong key registered.** `pamu2fcfg` (pam-u2f 1.4.0) cannot choose a device; its `-d` is
   debug output. With both keys plugged in it registered `0406`, the laptop's key, instead of
   `0407`. Register one key at a time, with only that key plugged in, `0407` first.
2. **The Omarchy polkit dialog cannot do security keys.** In omarchy 4.0.3,
   `/usr/share/omarchy/shell/plugins/polkit/PolkitAgent.qml` has only a fingerprint mode and a
   password mode. While `pam_u2f` waits for a touch, PAM asks for no input, yet the dialog shows
   "Enter password"; `submitResponse()` returns early because `flow.isResponseRequired` is false,
   so typing a password and pressing Enter does nothing. The `cue` text ("Please touch the
   device.") arrives as `flow.supplementaryMessage`, is stored in `currentSupplementary`, and is
   never drawn. Upstream `quattro` has the same code.
3. Not the cause: the polkit helper's systemd sandbox. `pam-u2f` ships
   `polkit-agent-helper@.service.d/pam-u2f.conf`, which allows `char-hidraw`.
4. Not a risk: `nouserok`. Since pam-u2f 1.3.1 (CVE-2025-23013) a user with no credentials gets
   `PAM_IGNORE`, so a `sufficient` line falls through to the password.

## Decisions

- **Use Omarchy's own FIDO2 setup** (Setup > Security > Fido2, `omarchy-setup-security-fido2`,
  authfile `/etc/fido2/fido2`) instead of a custom installer. Remove > Fido2 undoes it.
- **Fix the dialog with a patch to the built-in plugin, re-applied by a pacman hook**, not with
  `omarchy plugin clone`. A clone lives in `~/.config/omarchy/plugins/`, so the code that reads
  the password would be user-writable. Patching `/usr/share` keeps it root-owned. The patch
  failing to apply leaves the stock dialog, which still works.
  - Background: a clone would work. Clones inherit the source's host capabilities through
    `omarchy.clonedFrom` (`stampHostCapabilities` in `shell/services/PluginRegistry.qml`), so a
    polkit clone stays an isolated authentication service. It is still the right way to develop
    the patch, because plugin files hot-reload.
- **Harden in two stages.** First the key or the password (`sufficient`). Later, once both keys
  are registered and tested, require the touch for `sudo` and polkit so a phished password alone
  cannot get root.
- **Undecided:** the shared sudo timestamp (`Defaults timestamp_type=global`, 15 minutes). With it,
  one `sudo -v` lets Claude Code run `sudo -n` silently, and this machine runs Claude Code with
  `bypassPermissions`, so the agent gets root with no prompt for that window. Try touch-only
  prompts first and add the cache only if they are still too many.

## To-dos

### 1. Develop the dialog patch

- [ ] `omarchy plugin clone omarchy.polkit` to get a hot-reloading copy at
      `~/.config/omarchy/plugins/ntw.polkit/`. It enables the clone and adds `omarchy.polkit` to
      `disabledPlugins[]`. The agent is `keepLoaded`, so edits need `omarchy restart shell`.
- [ ] In `PolkitModel.js`, add `securityKeyConfiguredFromPamConfig(raw)`, true when an `auth`
      line contains `pam_u2f.so`, beside `fingerprintConfiguredFromPamConfig`.
- [ ] In `PolkitAgent.qml`:
  - [ ] Load `securityKeyConfigured` from the existing `FileView` on `/etc/pam.d/polkit-1`.
  - [ ] Refresh `securityKeyPresent` per request with a `Process` running `fido2-token -L`, like
        `laptopClosedProc`, so an unplugged key goes straight to the password field.
  - [ ] Add `securityKeyMode`, shaped like `fingerprintMode`: configured, present, dialog
        visible, and not `responseRequired`, `submitted`, or `errorFlash`. Show a key glyph and
        "Touch your security key" in the square card. Escape still cancels.
  - [ ] When `responseRequired` turns true (wrong key, timeout, no key), show the password field.
  - [ ] Draw `currentSupplementary`, and use `currentPrompt` as the placeholder when PAM asks for
        something other than a password, so a FIDO2 PIN prompt never receives the account password
        and burns PIN retries.
  - [ ] Comment every change so the diff is easy to rebase.
- [ ] Check with `omarchy plugin validate`,
      `/usr/lib/qt6/bin/qmllint -I /usr/share/omarchy/shell <file>`, and
      `qs log -p /usr/share/omarchy/shell --tail 100`.

### 2. Ship it root-owned

- [ ] Export the change as a patch against omarchy 4.0.3 into this repo, for example
      `yubikey/polkit-u2f.patch`, with the upstream base version recorded.
- [ ] Add `yubikey/omarchy-polkit-u2f.hook` for `/etc/pacman.d/hooks/`: trigger on install and
      upgrade of package `omarchy`, `When = PostTransaction`, run a script that does
      `patch --dry-run` and applies only if that passes, otherwise sends a notification.
- [ ] An installer, run through pkexec, that copies the patch, script, and hook to root-owned
      paths and applies the patch once.
- [ ] Remove the dev clone: `omarchy plugin remove ntw.polkit`, which re-enables the built-in.
      Then `omarchy restart shell`.
- [ ] Record that `pacman -Qkk omarchy` will report the two patched files.

### 3. Enable the key

- [ ] Unplug `0406`. Only `1050:0407` in `fido2-token -L`.
- [ ] `cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1` first. Without it, Omarchy's setup writes a
      bare `pam_unix` stack that drops `system-auth` and its faillock.
- [ ] Run Setup > Security > Fido2. Batch the root steps into one pkexec prompt.

### 4. Test

| Case | Expected |
|------|----------|
| `pkexec true` with `0407` plugged in | key mode; a touch completes it |
| `0407` unplugged | password field at once |
| plugged in, no touch | password field after the key's timeout; measure it |
| touch `0406` only | nothing, then the password field |
| Escape in key mode | cancelled, `pkexec` exits 126 |
| wrong password after fallback | shake and "Wrong" |
| `sudo -v` in a terminal | touch works; password works with the key unplugged |
| no `pam_u2f` in `polkit-1` | identical to the stock dialog |
| after an omarchy upgrade | hook re-applied the patch, or notified that it could not |

### 5. Later hardening

- [ ] Register `0406` as the backup: with only `0406` plugged in, append `pamu2fcfg -n` output to
      the user's line in `/etc/fido2/fido2`. Test it, then take it back to the laptop, where it
      lives.
- [ ] Switch `sudo` and `polkit-1` to require the touch. Recovery if both keys are lost: boot a
      Limine snapshot or a live USB.
- [ ] Optionally disable the OTP interface on `0407` (`ykman config usb --disable OTP`, needs
      `yubikey-manager`) so a stray touch cannot type an OTP string into a focused field.
- [ ] Decide on the shared sudo timestamp (see Decisions).
- [ ] Offer the dialog change upstream to omacom/omarchy, together with the bare `polkit-1` stack
      in `omarchy-setup-security-fido2`. If it lands, drop the patch and hook.

### 6. Clean up this repo

- [ ] Delete `install-yubikey-auth.sh` and `tests/test-install-yubikey-auth.bash`.

### 7. Register both keys everywhere else

These don't depend on the steps above. Do them whenever both keys are at hand; the tower is the
easiest place. In a browser the key you touch is the one that gets registered, so both keys can
stay plugged in. For `pamu2fcfg` and `ssh-keygen`, plug in one key at a time.

- [ ] GitHub: sign in with `0406`, then add `0407` under Settings › Password and authentication.
      Keep the recovery codes somewhere safe.
- [ ] Every other web login that uses `0406`: add `0407` as a second security key.
- [ ] SSH from the laptop to the tower, once `sshd` is enabled (Phase 3 of the Tower to Omarchy
      plan): make one resident key per YubiKey with
      `ssh-keygen -t ed25519-sk -O resident -C "<key> to tower"`, and add both public keys to the
      tower's `~/.ssh/authorized_keys`. A resident key needs a FIDO2 PIN set on the YubiKey.
      `ssh-keygen -K` loads a resident key onto any machine, so `0407`'s key can be made on the
      tower and used from the laptop later.

## Rollback

- Dialog: remove the hook, then `pacman -S omarchy` to restore the stock files, then
  `omarchy restart shell`.
- Key: Remove > Fido2 (`omarchy-remove-security-fido2`). Delete `/etc/pam.d/polkit-1` if what
  remains matches `/usr/lib/pam.d/polkit-1`.
- If the dialog breaks, `pkexec` fails with "No authentication agent found" while `sudo` in a
  terminal still works.

## References

- Omarchy plugin docs: <https://plugins.omarchy.org/develop.html>,
  <https://github.com/omacom/omarchy/blob/quattro/manual/32-shell-plugins.md>, and locally
  `/usr/share/omarchy/shell/README.md` and
  `/usr/share/omarchy/default/agents/skills/omarchy/plugins.md`.
- Capability inheritance and auth isolation: `/usr/share/omarchy/shell/services/PluginRegistry.qml`
  (`stampHostCapabilities`), `/usr/share/omarchy/shell/shell.qml` (`isAuthenticationService`),
  `/usr/share/omarchy/shell/services/AuthServiceStore.js`.
- pam-u2f options: `man pam_u2f`; release notes: <https://github.com/Yubico/pam-u2f/blob/main/NEWS>.
- Clone routing bug to watch: <https://github.com/omacom/omarchy/issues/10661>.
