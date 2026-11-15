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

# Security keys on the Omarchy machines

Load the machine's own skill (for example `omarchy-main`) for hardware and mounts. Current
behavior is in `docs/architecture/local-authentication.md` and `docs/architecture/authentication-ui.md`
in this repository; this skill is the operating manual.

## The one rule that matters

**Never run a libfido2 tool anywhere near a `pkexec` or `sudo` call.**

Two different mechanisms, both fatal to an authentication in flight:

- **libfido2 tools take an exclusive lock.** `fido2-token`, `fido2-assert`, `fido2-cred`, `ssh`,
  `ssh-keygen -K`, `systemd-cryptenroll` go through libfido2, which opens `/dev/hidraw*` and takes
  an exclusive `flock` (`fido_hid_open`, `src/hid_linux.c`). While one holds it, `pam_u2f` retries
  for **21 s** — 20 retries backing off 100 ms at a time — then gives up.
- **`ykman` takes no lock, and is still dangerous.** It uses python-fido2, which takes no `flock`
  at all. But `ykman list` opens *every* `/dev/hidraw*` and talks CTAPHID on the key, and it wakes
  socket-activated `pcscd` onto the CCID interface. Concurrent CTAPHID use is enough.

Either way the dialog shows no key icon and drops to the password field.

**Worse: concurrent access wedges the applet outright.** Reproduced 2026-09-20 — `ykman` against
`fido2-assert` wedged the key in **ten seconds**; the polkit dialog's own `fido2-token -L` against
an assertion did it in **five**. It clears itself in about thirty. Sequential access is harmless
(400 probes and 200 assertions did nothing): **overlap is the problem, not volume**, so any test
for it must run callers concurrently.

Which caller is dangerous is decided by the `flock`, not the library: `ykman` (python-fido2) and
`fido2-token -L` both take none, while `fido2-token -I`, `fido2-assert` and `pam_u2f` do. Lockless
callers interleave CTAPHID conversations with one that believes it is protected.

**The dialog was doing this to itself on every authentication** until 2026-09-20 and now counts
devices from sysfs instead — see `yubikey/plans/device-contention.md`.

This happened on 2026-09-20: `ykman list --serials` ran in the same shell command as a `pkexec`,
and the journal shows the polkit helper starting in the *same second* that `ykman` woke `pcscd` —
they overlapped. It broke the thing being measured, to read a serial number that was not needed.

If a FIDO tool genuinely must run, do it in its own command, well away from any privileged call,
and tell the user why.

**Read which key is plugged in only where the code already does.** The USB descriptor carries no
serial (`SerialNumber=0`), so `lsusb` and sysfs cannot tell the two keys apart, and `ykman` costs a
device open. The launcher and the login helper do read it, but each does so once, inside its own
authentication turn, so the read cannot overlap another FIDO caller. Never add a read of your own. Protocol v4 removes the need for
the guess on root approval: the seat tries each allowed key handle on the one plugged key instead.
Its sysfs-only census counts FIDO devices without opening one. Either key works, because both are
registered in the authfile.

## One pkexec at a time: `pkexec-queued`

**Run root commands as `pkexec-queued <command>`**, not bare `pkexec`. Quickshell 0.3.1's polkit
agent does not queue: a second request that arrives while one is open replaces it, and when the
first finishes the second is deleted and its `pkexec` hangs (the "lost request"; see
`docs/architecture/local-authentication.md`). `pkexec-queued` (`bin/` here,
installed as `~/.local/bin/pkexec-queued`) takes a turn in the shared turn list for the
authentication only (pkexec's close-on-exec sweep releases it when the command starts). It prints
a waiting line when another request or an ssh login is open, and exits 75 after 10 min without
running anything.
It covers our own callers; D-Bus polkit clients (udisks, systemctl) can still overlap until
Quickshell is fixed.

A caller waiting for the lock has no dialog and has not reached polkit: cancel it by stopping the
process (Ctrl-C, or kill the command); it exits and runs nothing, and the queue carries on. Or let
its dialog come up and press Escape. The ssh dialog shows a "Next: ..." line for waiting callers.
The polkit card says when another program holds the key ("Key in use by ssh — waiting"); see
`docs/architecture/local-authentication.md`.

## ssh logins take turns (C1)

`auth-turn list` shows the queue: one active entry (`ssh` or `pkexec`), the rest waiting. Every ssh
that may use a security key registers a turn from the `Include` in `~/.ssh/config` before it touches
the key, and waits (up to 2 min, then it is stopped with a notification) while another prompt is
live. A login over an existing ControlMaster takes no turn, and neither does a login whose server
does not answer a direct TCP connect within its ConnectTimeout (at most 10 s).

- Still run `ssh -O check old-tower` before any `ssh old-tower`, and never start a security-key
  login (`yk-ssh -fN old-tower`) without telling the user a dialog is coming, or while a `pkexec`
  may be waiting. `ssh -G` and `ssh -O check` never touch the key.
- Check `auth-turn list` (and `pgrep -x pkexec`) before restarting the shell or running a libfido2
  tool; an `ssh` entry means a login is using or about to use the key.
- To test a fresh login, `ssh -O exit old-tower` first: `-o ControlPath=none` does not bypass
  `yk-has-cred`.
- The PIN card wants the YubiKey PIN, not the account password; a wrong one costs a PIN try (three
  in a row need a replug).
- Installed tools change only through `install.py` (`make install`, `make uninstall`). Never edit
  `~/.local/bin/*` or the plugin copies in `~/.config/omarchy/plugins/` by hand: the next install
  overwrites them and `install.py status` reports the drift.
- C2 is installed: the wrong-PIN notification, polkit waiting behind an ssh login's key use, and the
  root PAM waiter all work.

## Batch root work

Every `pkexec` is a dialog and a touch. The user has said the goal is fewer prompts.

- **One `pkexec` per phase**, not per command. Write a script to the scratchpad and run
  `pkexec bash /path/script.sh`. A twelve-minute burn-in suite should be one dialog.
- Batching is for the user's sake, not the key's. A hypothesis that dialog volume wedges the key
  was tested on 2026-09-20 and **refuted**: 400 probes, including 200 full CTAPHID opens, left the
  applet healthy. Don't re-derive it.
- Put only the privileged part inside. Reads that don't need root stay outside.
- `pkexec sh -c '...'` inline works and does *not* affect the key (tested 2026-09-20 — the command
  shape is irrelevant to PAM), but a script file is easier to read, review and re-run.

## How it is wired

| Piece | What |
|---|---|
| PAM | `auth sufficient pam_u2f.so debug cue authfile=/etc/fido2/fido2` first in `/etc/pam.d/polkit-1`; `/etc/pam.d/sudo` carries the same line without `debug` (since 2026-09-16), then `include system-auth` (faillock `deny=10 unlock_time=120`, then `pam_unix`) |
| Authfile | `/etc/fido2/fido2`, **mode 0600 since 2026-09-20**, three credentials for `ntw`, all `es256` and `+presence` (touch only, no PIN; enrollment checked 2026-11-14) |
| Keys | `0407` serial REDACTED-NFC-A on main and `0408` serial REDACTED-NANO-A on Asus each report USB `1050:0407` (sysfs checked 2026-11-14). `0406` is serial REDACTED-NANO-C; its current USB ID was not rechecked in this session. The labels remain names. 0408 is a USB-A YubiKey 5 Nano, firmware 5.8.0, AAGUID `0a3571579b184c8a920ed156e972b2f8`. |
| Device | usually `/dev/hidraw0`, but the number tracks plug order (a keyboard, mouse and UPS hold 1–5 here) — confirm by the FIDO usage page `06 d0 f1` in `report_descriptor`, never by number |
| Dialog | `ntw.polkit`, a user-writable clone of `omarchy.polkit`, in `~/.config/omarchy/plugins/ntw.polkit/`. Canonical source is `yubikey/polkit-dialog/` in the repo |

`sufficient` ≡ `[success=done new_authtok_reqd=done default=ignore]`, so a `pam_u2f` that *fails*
— or one whose `.so` cannot even be loaded — is ignored and PAM moves on to the password.
**A failing module degrades to a password prompt.**

**A typo in the *control* field does not.** An unrecognised control defaults to action `bad`, so
the line behaves as `required` and the stack fails even with the correct password — a real
`pkexec` lockout. A deleted `/etc/pam.d/polkit-1` is worse: PAM falls back to `/etc/pam.d/other`,
which here is `auth required pam_deny.so`. That distinction is why only *options* are safe to edit
casually, and why `sudo` stays untouched as the way back.

## Why the key icon sometimes does not appear

The dialog only draws the key **after `pam_u2f` speaks** — with `cue`, after its touch message or
PIN prompt. `pam_u2f` says nothing when it fails early, so the dialog has nothing to show and
falls to the password field. That is correct behaviour, and from the outside it is
indistinguishable from a bug.

Causes, in rough order of likelihood:

1. Another libfido2 tool holds the device (see the rule above).
2. A browser has a security-key request **in flight**. An open Brave window alone is harmless —
   it holds the device open but takes no lock, and `pam_u2f` still reaches the key (live test
   T11b). Once Brave's request is actually on the key, the check fails in ~0.1 s.
3. An orphaned helper from a cancelled request still holds the lock, for up to ~30 s.
4. No registered key plugged in.
5. **The key's FIDO applet is wedged** — see below. Distinctive, and the only one of these that a
   replug fixes.

**Not causes** (all tested and eliminated 2026-09-20):

- The `pkexec sh -c` command shape. Both `pkexec /usr/bin/true` and `pkexec sh -c 'true'` show the
  key normally.
- `security-key-hint = none` in `~/.config/omarchy/shell.toml`. That setting only suppresses the
  "Touch your security key" *text*; the status lines and the glyph still show.
- `pcscd` starting. It claims the key's CCID interface; FIDO runs over the separate HID interface.

## A wedged FIDO applet

Seen 2026-09-20, twice in one day. The key is present, opens fine, and answers **immediately** —
with "I don't have that credential":

```
Authenticator path: /dev/hidraw0
Key not found in authenticator 0
Device for this keyhandle is not present
```

`pam-u2f-trace.py` calls this **`NO_MATCH`**. Repeated `NO_MATCH` on a key you know is registered
is the signature.

**Telling wedged apart from wrong-key.** This is the one time running `ykman` is justified — do it
with no `pkexec` in flight:

```bash
ykman info        # does it list FIDO2 as Enabled over USB?
ykman fido info   # does the applet actually answer?
```

| `ykman info` | `ykman fido info` | Meaning |
|---|---|---|
| FIDO2 **Enabled** | `CTAP2: Not supported`, "CTAP channel busy" | **Wedged.** Replug the key |
| FIDO2 **Disabled** | — | Turned off: `ykman config usb --enable FIDO2` |
| FIDO2 Enabled | answers normally (AAGUID, PIN count) | Applet is fine — a different key, or the credential really is not registered |

**Remedy: unplug and replug.** That power-cycles the applet. It also cleared on its own once,
after about 25 minutes, so a recovered key does not mean it was never wedged.

**It is not a flaky USB port, and the journal can prove it.** A bad port produces `USB disconnect`
/ re-enumeration / `error -110` / `device descriptor read`, all of which the kernel logs. On
2026-09-20 there were **none**: the key stayed enumerated as the same device number across the
whole wedge. Check before blaming hardware:

```bash
journalctl -k -b | grep -E "usb 1-[0-9]+"          # any disconnect during the failure window?
journalctl -k -b | grep -icE "error -[0-9]+|device descriptor read|not responding"
```

The dialog now reports repeated silent password fallback after the request ends.
Two failures on the same plugged-in FIDO device produce a replug notification,
rate-limited to once every five minutes. It detects fallback, not a proven wedge;
a touch/PIN prompt clears the count. No FIDO probe runs for this detection.

On omarchy-main's tested hub port only, clicking the notification requests a
manual USB-port reset through `pkexec-queued`. The root phase rechecks the exact
plug-in identity, hub IDs, empty USB3 companion port and idle FIDO devices, holds
the authentication queue lock, and restores both port controls in `finally`.
Other ports get replug advice only. No automatic resets. Recovery of an actively
wedged applet and physical voltage cutoff still need confirmation.

## Diagnosing a silent failure

`pam_u2f` `debug` is on in the polkit stack, and **stays on** — it costs six journal lines per
authentication and logs no credential material. It installs with the dialog (`swap-in.sh` checks
for it), and the reader ships in the plugin directory:

```bash
~/.config/omarchy/plugins/ntw.polkit/pam-u2f-trace.py --since "-2 h"
```

It groups the debug lines by helper PID — one PID is one attempt — and says what each one reached.

**`debug` is bigger than it looks: it also sets `FIDO_DEBUG`**, so libfido2 hexdumps every CTAP
frame. One authentication is **264 lines from the helper unit, 191 of them hex dumps** — and those
frames carry the credential ID in hex, complete, while the labelled base64 line pam_u2f prints is
truncated to 68 characters. A first attempt at filtering used a deny-list, counted only
`debug(pam_u2f)` lines, grepped for `KeyHandle|publicKey`, concluded "6 lines, nothing sensitive",
and was wrong on both counts.

**So the filter is an allow-list** — log nothing unless whitelisted. A deny-list is the wrong shape
for "a message nobody anticipated contains a secret": it fails open. The objection that an
allow-list would drop `pam_unix` failures is answered by allowing them explicitly. Measured after:
**264 lines → 6, and the credential bytes absent in every encoding.**

**Verify a log filter against everything the unit logs, and grep for the secret itself, not its
label:**

```bash
journalctl -u 'polkit-agent-helper@*' --since '-2 min' | grep -c .
journalctl -u 'polkit-agent-helper@*' --since '-2 min' -o cat | tr -d ' \n' | grep -c '<first 8 bytes of the handle, hex>'
```

**Do not use `debug_file=`.** Two reasons, and the second is decisive: `polkit-agent-helper@.service`
runs `ProtectSystem=strict`, so every real path is read-only and pam_u2f (which never creates the
file itself) falls back to `stderr`, which the unit journals — the target file just stays empty.
And even if it worked it would not help, because libfido2's output is 98% of the volume and
bypasses `debug_file=` entirely. (`PrivateTmp=yes` does leave `/tmp` writable, so a `debug_file`
there would be written — into a tmpfs that vanishes.)

Verdicts: `KEY_OK`, `KEY_SEEN` (found but timed out or refused), `NO_DEVICE` (never opened one —
the "held by another program" case), `NO_MATCH`, `NO_CREDS`, `INCOMPLETE`. It prints only the
attempts that did not reach a touch and exits non-zero if there are any; `--all` lists everything.

**Leave debug on.** With the filter it is cheap and carries nothing sensitive, and the failure it
exists to catch is intermittent — turning it off between occurrences is exactly how the 2026-09-20
pair went undiagnosed. To remove it anyway:
`pkexec bash yubikey/polkit-dialog/install-pam-u2f-logging.sh --uninstall`.

Also useful, and read-only: `~/.config/omarchy/plugins/ntw.polkit/security-key-status.py` prints
which processes hold, wait for, or have open a FIDO device right now — openers carry
`"locked": false` when they are the dangerous lockless kind. `--count` counts keys from sysfs
without opening one.

**`fido-contention-watch` runs as a root service** and logs every time two things hold the key at
once: `journalctl -u fido-contention-watch -f`. Sampling cannot catch this (a `fido2-token -L`
open lasts microseconds), so it counts inotify events and only names processes best-effort.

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
| Dialog design and settings | `docs/architecture/authentication-ui.md` |
| Silent-failure diagnosis, the 2026-09-20 incident | `yubikey/plans/key-only-failures.md` |
| Dialog source (canonical) | `yubikey/polkit-dialog/` |
| Keys, history, the 2026-09-14 rollback | `yubikey/README.md` |
| LUKS unlock plan | `yubikey/plans/luks.md` |
| Device contention: the wedge mechanism, what the dialog can say about it, and what is still open | `yubikey/plans/device-contention.md` |
