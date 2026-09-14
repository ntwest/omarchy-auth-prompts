# YubiKey login for pkexec and sudo

`install-yubikey-auth.sh` lets a touch of the YubiKey stand in for the password when `pkexec` or
`sudo` asks. The password still works, so a missing key locks nothing out. The lock screen and
login still take only the password.

The reason is Claude Code. Its shell has no terminal, so `sudo` cannot prompt there, and every
root step goes through `pkexec` instead, which opens an Omarchy password dialog each time.

## How it works

- `pam-u2f` from the Arch repos provides the PAM module and `pamu2fcfg`.
- The key is registered for the origin `pam://office-tower-omarchy`, so the registration is
  useless on any other machine. It lives in `/etc/u2f_mappings`, owned by root, rather than
  `~/.config/Yubico/u2f_keys`, which any process running as the user could edit.
- A `sufficient` `pam_u2f.so` line goes above the first `auth` line of `/etc/pam.d/sudo` and
  `/etc/pam.d/polkit-1`. The second file is a copy of the packaged `/usr/lib/pam.d/polkit-1`,
  which a file in `/etc` overrides. `nouserok` sends users with no registered key on to the
  password.
- `/etc/sudoers.d/10-timestamp` sets `timestamp_type=global` with a 15 minute timeout. After one
  `sudo -v` in any terminal, `sudo -n` works from Claude Code's shell with no dialog. Anything
  else running as the user gets the same window.

This machine's key is the YubiKey OTP+FIDO+CCID, USB ID `1050:0407`. `pamu2fcfg` registers
whichever FIDO key it finds first, so unplug any other key, such as the FIDO+CCID `1050:0406`,
before running the installer.

## Usage

```bash
yubikey/install-yubikey-auth.sh              # install, register the plugged-in key, enable it
yubikey/install-yubikey-auth.sh --add-key    # register a backup key for the same user
yubikey/install-yubikey-auth.sh --uninstall  # remove the pam_u2f lines and the sudo cache
```

Each run asks for the password once, through pkexec. `--uninstall` removes every `pam_u2f.so`
line from both PAM files and deletes `/etc/pam.d/polkit-1` if what is left matches the packaged
file. It leaves `/etc/u2f_mappings` and the `pam-u2f` package in place.

## Testing

```bash
sudo -k; sudo -v    # touch the key
pkexec true         # touch the key
```

Then unplug the key and run `sudo -k; sudo -v` again to confirm the password still works.

The edit logic runs against scratch copies of the PAM files without root:
`bash tests/test-install-yubikey-auth.bash`.

## Notes

The key needs only a touch, not its FIDO2 PIN. Adding `pinverification=1` to the PAM line would
require the PIN too, which makes a stolen key useless on its own.
