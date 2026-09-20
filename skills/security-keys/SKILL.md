---
name: security-keys
description: >
  YubiKey / FIDO2 authentication on this tower: how pam_u2f, the polkit dialog and the custom
  ntw.polkit plugin fit together, and the rules for not breaking them. Use BEFORE running any
  libfido2 tool (ykman, fido2-token, fido2-assert, fido2-cred, ssh-keygen -K, systemd-cryptenroll),
  before editing /etc/pam.d/*, and whenever a pkexec or sudo prompt asks for a password instead of
  a key touch. Also covers batching pkexec so the user gets fewer dialogs. Triggers: YubiKey,
  security key, FIDO2, U2F, pam_u2f, polkit, pkexec, "asked for password", "no key icon", touch,
  authfile, hidraw, key didn't work, ykman.
---

# Security keys on office-tower-omarchy

Load `office-tower-omarchy` for the machine, `my-machines` for the cross-machine rules. The
plans and history live in `~/machine-configuration-omarchy-tower/yubikey/`; this skill is the
operating manual.

## The one rule that matters

**Never run a libfido2 tool anywhere near a `pkexec` or `sudo` call.**

`ykman`, `fido2-token`, `fido2-assert`, `fido2-cred`, `ssh-keygen -K`, `systemd-cryptenroll` and
anything else that speaks to a FIDO device opens `/dev/hidraw*` and takes an exclusive `flock`.
While it holds that lock, `pam_u2f` cannot open the key — so the dialog shows no key icon and
drops straight to the password field. libfido2 waits up to 21 s for a locked key before failing.

This happened on 2026-09-20: `ykman list --serials` ran five seconds before a `pkexec` in the same
shell command, while diagnosing why the key wasn't working. It broke the thing being measured.

If a FIDO tool genuinely must run, do it in its own command, well away from any privileged call,
and tell the user why.

**Do not try to read which key is plugged in.** The USB descriptor carries no serial
(`SerialNumber=0`), so `lsusb` and sysfs cannot tell the two keys apart, and `ykman` costs a device
open. It also does not matter: both keys are registered in the authfile, so either works.

## Batch root work

Every `pkexec` is a dialog and a touch. The user has said the goal is fewer prompts.

- **One `pkexec` per phase**, not per command. Write a script to the scratchpad and run
  `pkexec bash /path/script.sh`. A twelve-minute burn-in suite should be one dialog.
- Put only the privileged part inside. Reads that don't need root stay outside.
- `pkexec sh -c '...'` inline works and does *not* affect the key (tested 2026-09-20 — the command
  shape is irrelevant to PAM), but a script file is easier to read, review and re-run.

## How it is wired

| Piece | What |
|---|---|
| PAM | `auth sufficient pam_u2f.so cue debug authfile=/etc/fido2/fido2` first in `/etc/pam.d/polkit-1`, and the same without `debug` in `/etc/pam.d/sudo`, then `pam_unix` |
| Authfile | `/etc/fido2/fido2`, two credentials for `ntw`, both `es256` and `+presence` (touch only, no PIN) |
| Keys | `0407` serial REDACTED-NFC-A (this machine's) and `0406` serial REDACTED-NANO-C (the laptop's, also registered here). Both report USB `1050:0406` |
| Device | `/dev/hidraw0` when nothing else is plugged in — confirm by the FIDO usage page `06 d0 f1` in `report_descriptor`, not by number |
| Dialog | `ntw.polkit`, a user-writable clone of `omarchy.polkit`, in `~/.config/omarchy/plugins/ntw.polkit/`. Canonical source is `yubikey/polkit-dialog/` in the repo |

`sufficient` means a touch ends authentication; if `pam_u2f` fails for any reason, PAM falls
through to `pam_unix` and the password field appears. **A broken `pam_u2f` line degrades to a
password prompt, not a lockout.**

## Why the key icon sometimes does not appear

The dialog only draws the key **after `pam_u2f` speaks** — with `cue`, after its touch message or
PIN prompt. `pam_u2f` says nothing when it fails early, so the dialog has nothing to show and
falls to the password field. That is correct behaviour, and from the outside it is
indistinguishable from a bug.

Causes, in rough order of likelihood:

1. Another libfido2 tool holds the device (see the rule above).
2. A browser has a security-key request open — Brave keeps the device open without a `flock`, which
   makes the check fail at once.
3. An orphaned helper from a cancelled request still holds the lock, for up to ~30 s.
4. No registered key plugged in.

**Not causes** (all tested and eliminated 2026-09-20):

- The `pkexec sh -c` command shape. Both `pkexec /usr/bin/true` and `pkexec sh -c 'true'` show the
  key normally.
- `security-key-hint = none` in `~/.config/omarchy/shell.toml`. That setting only suppresses the
  "Touch your security key" *text*; the status lines and the glyph still show.
- `pcscd` starting. It claims the key's CCID interface; FIDO runs over the separate HID interface.

## Diagnosing a silent failure

`pam_u2f` `debug` is on in the polkit stack, and **stays on** — it costs six journal lines per
authentication and logs no credential material. It installs with the dialog (`swap-in.sh` checks
for it), and the reader ships in the plugin directory:

```bash
~/.config/omarchy/plugins/ntw.polkit/pam-u2f-trace.py --since "-2 h"
```

It groups the debug lines by helper PID — one PID is one attempt — and says what each one reached.

**Do not use `debug_file=`.** It looks like the right way to keep the journal clean and it fails
silently: `polkit-agent-helper@.service` runs `ProtectSystem=strict` with no `ReadWritePaths`, so
`pam_u2f` cannot write any file and falls back to `stderr`, which that unit sends to the journal
anyway. The target file just stays empty. Volume is cut with `LogFilterPatterns` on the helper unit
instead (32 lines → 6), via `install-pam-u2f-logging.sh`. That filter is a **deny**-list on
purpose: an allow-list would also drop `pam_unix` authentication failures from the same unit.

Verdicts: `KEY_OK`, `KEY_SEEN` (found but timed out or refused), `NO_DEVICE` (never opened one —
the "held by another program" case), `NO_MATCH`, `NO_CREDS`, `INCOMPLETE`. It prints only the
attempts that did not reach a touch and exits non-zero if there are any; `--all` lists everything.

**Leave debug on.** With the filter it is cheap and carries nothing sensitive, and the failure it
exists to catch is intermittent — turning it off between occurrences is exactly how the 2026-09-20
pair went undiagnosed. To remove it anyway:
`pkexec bash yubikey/polkit-dialog/install-pam-u2f-logging.sh --uninstall`.

Also useful, and read-only: `~/.config/omarchy/plugins/ntw.polkit/security-key-status.py` prints
which processes hold, wait for, or have open a FIDO device right now.

## Editing PAM safely

1. **Back up first**, as `/etc/pam.d/<file>.bak-$(date +%Y%m%d-%H%M%S)`, matching the monitoring
   convention.
2. **Change `polkit-1` only.** `/etc/pam.d/sudo` is the way back: it is a separate file, and the
   user can run `sudo` in their own terminal to repair polkit even if `pkexec` stops working.
   Never break both in one change.
3. Module *options* (like `debug`) are low risk — no control flow changes. Control values
   (`sufficient`, `required`, `[success=done default=die]`) are not; think them through against
   `pam.conf(5)`.
4. **Test immediately** with a trivial `pkexec` and confirm the key still works.
5. Say the dialog is coming before running it, as the `pkexec` rule requires.

## Gotchas

- **Plugin QML edits need `omarchy-restart-shell`.** Hot reload serves stale code, so a change that
  appears to do nothing may simply not be loaded.
- The dialog's key glyph is configurable: `polkit.security-key-icon`, `security-key-icon-blink`
  (`always|multiple|never`), `security-key-hint` (text or `none`), `security-key-orphan-notify`,
  all in `~/.config/omarchy/shell.toml`.
- `pam-u2f` has an `authpending_file` FIFO (default `/var/run/user/0/pam-u2f-authpending`, under
  **root's** runtime dir because the helper runs as root) that signals the touch moment directly.
  It is not wired up; the dialog infers the moment from the `cue` message instead. Noted as a
  possible improvement, not a bug.
- With no password module in the stack, a failed key check makes Quickshell retry instantly and
  without limit. See `yubikey/plans/key-only-failures.md` before building any key-only setup.

## Where things are

| | |
|---|---|
| Plans, milestones, decisions | `yubikey/plans/README.md` |
| Dialog design and settings | `yubikey/plans/dialog.md` |
| Silent-failure diagnosis, the 2026-09-20 incident | `yubikey/plans/key-only-failures.md` |
| Dialog source (canonical) | `yubikey/polkit-dialog/` |
| Keys, history, the 2026-09-14 rollback | `yubikey/README.md` |
| LUKS unlock plan | `yubikey/plans/luks.md` |
