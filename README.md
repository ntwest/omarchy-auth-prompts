# YubiKey login for pkexec and sudo

Status 2026-09-16: **enabled with Omarchy's built-in FIDO2 setup** for `sudo` and polkit, both keys
registered (touch only). The current plan is [`plans/README.md`](plans/README.md); the rest of this
file is the 2026-09-14 plan and history, to be trimmed.

The goal is fewer password prompts. Claude Code's shell has no terminal, so `sudo` cannot prompt
there, and every root step goes through `pkexec`, which opens the Omarchy password dialog each
time. A touch of this machine's YubiKey should stand in for the password.

## Current state

- ~~`pam-u2f` and `libfido2` are installed. Nothing uses them for login yet: no `pam_u2f.so` line
  is in any PAM file, `/etc/pam.d/polkit-1` does not exist, and there is no PAM key
  registration.~~ **Superseded 2026-09-16** — Omarchy's built-in FIDO2 setup is live for `sudo` and
  polkit, both keys registered. This section describes the 2026-09-14 state and is kept as history;
  [`plans/README.md`](plans/README.md) is current. Since 2026-09-20 the polkit line also carries
  `debug debug_file=syslog` for diagnosis — see
  [`plans/key-only-failures.md`](plans/key-only-failures.md), and turn it off once it has caught
  something.
- `yubikey-manager` (`ykman`) and `ccid` were installed on 2026-09-14, and `pcscd.socket` was
  enabled by hand. `install-packages.sh` installs both packages but does not enable the socket.
  Yubico Authenticator is not installed; it is only in the AUR.
- `install-yubikey-auth.sh` in this directory ran once on 2026-09-14 and was rolled back with
  `--uninstall`. It is superseded by the plan below and should be deleted (see to-dos).
- There are two keys. Both get registered everywhere a key is used, so either can stand in for the
  other. `ykman list --serials` shows which are plugged in; `ykman info` and `ykman fido info` show
  the rest. The names `0407` and `0406` are the keys' original USB product IDs. Since Yubico OTP
  was turned off on `0407` (2026-09-14), both keys report `1050:0406`, so `lsusb` can no longer
  tell them apart. Use the serial.

| | `0407`, serial REDACTED-NFC-A | `0406`, serial REDACTED-NANO-C |
|---|---|---|
| Role | This machine's key | The laptop's key, and this machine's backup. GitHub and a few web logins require it. |
| Model | YubiKey 5 NFC, USB-A keychain, serial REDACTED-NFC-A | YubiKey 5C Nano, USB-C, serial REDACTED-NANO-C |
| Firmware | 5.7.4 | 5.7.4 |
| Applications | All enabled over USB and NFC except Yubico OTP and PIV | All enabled over USB except Yubico OTP and PIV; no NFC |
| FIDO2 PIN | Set 2026-09-14 | Set |
| Discoverable credentials | 1, `ssh:tower` (added 2026-09-14) | 6, including `ssh:tower` (94 free) |

Read on 2026-09-14 with `ykman`, before `0407`'s `ssh:tower` key was made.

More on `0407`, read on 2026-09-14 with `ykman --device REDACTED-NFC-A`:

- USB-A keychain with NFC on. No configuration lock reported.
- Yubico OTP: turned off over USB and NFC on 2026-09-14. Slot 1 still holds the credential Yubico
  programs at the factory; slot 2 is empty.
- OATH: no password.
- PIV: turned off on 2026-09-14, and empty. Its PIN and PUK are still the defaults.
- OpenPGP 3.4: 3 PIN and 3 Admin PIN tries left, no reset code, KDF off. There's no way to see
  whether the PINs are still the defaults without trying them.
- YubiHSM Auth 5.7.4 is present.

More on `0406`, read on 2026-09-14 with `ykman --device REDACTED-NANO-C`:

- USB-C Nano, meant to stay in the laptop. It has no NFC.
- Yubico OTP is disabled, so its slots can't be read.
- OATH: no password.
- PIV: turned off on 2026-09-14, and empty. Its PIN and PUK are still the defaults.
- OpenPGP 3.4: 3 PIN and 3 Admin PIN tries left, no reset code, KDF off.
- YubiHSM Auth 5.7.4 is present.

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
- **PIV stays off until signed email is wanted** (decided 2026-09-14). FIDO2 covers logins,
  passkeys, SSH, `pam-u2f`, disk unlock and git commit signing. It can't sign email: that needs
  S/MIME through PIV, or the OpenPGP app, plus a mail client with IMAP/SMTP such as Thunderbird.
- **Undecided:** the shared sudo timestamp (`Defaults timestamp_type=global`, 15 minutes). With it,
  one `sudo -v` lets Claude Code run `sudo -n` silently, and this machine runs Claude Code with
  `bypassPermissions`, so the agent gets root with no prompt for that window. Try touch-only
  prompts first and add the cache only if they are still too many.

## To-dos

### 0. Prepare the keys

Do each step with only the key it names plugged in. Steps that don't name a key are for `0407`.

- [x] Set a FIDO2 PIN: `ykman fido access change-pin`. The resident SSH key (to-do 7) needs it.
      Done 2026-09-14.
- [x] Turn off Yubico OTP, so a stray touch cannot type an OTP string into a focused field. Done
      2026-09-14 over USB and NFC, after a stray touch typed a code into a chat. Nothing used it.
      The factory credential stays in slot 1, and
      `ykman --device REDACTED-NFC-A config usb --enable OTP` (and `nfc`) turns it back on. With OTP off
      the key's USB product ID is `1050:0406`, the same as the Nano's.
- [x] Turn off PIV on both keys, because nothing uses it. Done 2026-09-14: USB and NFC on `0407`,
      USB on `0406`. To turn it back on, run `ykman --device <serial> config usb --enable PIV`
      (and `nfc` for `0407`). Then change the defaults straight away with
      `ykman piv access change-pin`, `change-puk` and `change-management-key --generate --protect`.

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

- [ ] Unplug `0406`. `ykman list --serials` shows only REDACTED-NFC-A, and `fido2-token -L` lists one
      device.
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
- [ ] SSH from the laptop to the tower. Each YubiKey gets a resident key that asks for its PIN on
      every login. Make it on the tower with only that key plugged in:

      ```bash
      ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:tower \
        -C "<key> to tower" -f ~/.ssh/tower_<key>
      printf 'verify-required %s\n' "$(cat ~/.ssh/tower_<key>.pub)" >> ~/.ssh/authorized_keys
      rm ~/.ssh/tower_<key>
      ```

      Leave the passphrase empty. It would only protect the key-handle file, which the tower
      deletes, and the PIN already guards the key. The `verify-required` prefix makes `sshd` refuse
      a login made without the PIN. Making the key again with the same `application` replaces the
      old one on the YubiKey, after a prompt. On the laptop, `ssh-keygen -K` fetches the handles
      from the YubiKey.
  - [x] `0406`, 2026-09-14: `SHA256:ukHldJmJsLl6fKbDlHa5F6G5+GLuV9sSqJziwSpjtxk`.
  - [x] `0407`, 2026-09-14: `SHA256:8Us2nhMh+3aU3rm+ZXHlKkkcjYdwIFqV/jMgw+T/HKg`. A login to
        `localhost` with it worked.
  - [x] Enable `sshd` for key-only login, and allow port 22 on `tailscale0` in `ufw`. Done
        2026-09-14; see `../ssh/README.md`.
  - [x] On the laptop: `ssh-keygen -K`, a `Host tower` entry, then `ssh tower` over Tailscale.
        Done 2026-09-14 with `0406`. The laptop repo's `ssh/` installs the entry. It needs
        `IdentityAgent none`, because gnome-keyring on Mint loads the key handle but cannot sign
        with it.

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
