# M1: security keys in the polkit dialog

Status: **live test complete; in daily use on the tower** (2026-09-16) as the plugin clone
`ntw.polkit` without test logging, with `security-key-hint = none` and
`security-key-orphan-notify = on`. The clone is user-writable, so the root-owned patch and pacman
hook are next. Code:
[`../polkit-dialog/`](../polkit-dialog/), with the unmodified Omarchy 4.0.4 files in `stock/`.
Procedure and results: [dialog-live-test.md](dialog-live-test.md).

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

Measured on the tower: the cue arrives about 0.3–0.6 s after the dialog opens (helper start,
device listing, ~170 ms silent check per credential per key); the key's touch timeout is about
29 s.

## Behaviour

The dialog shows only what it knows:

| Moment | Card |
|---|---|
| Request opened, nothing known yet | dimmed screen, label, keyboard grabbed; card transparent (Escape works) |
| pam_u2f's cue or PIN prompt arrived (proof a registered key is plugged in) | bright key icon, hint if enabled |
| PIN prompt | key icon, placeholder "Security key PIN" |
| Password prompt | stock password field |
| Password prompt without a cue while another program uses the key | password field with "Security key in use by *name*" under it |
| Another program holds the key's device lock | dimmed key, "Key in use by *name*" (no touch suggestion) |
| An orphaned polkit request holds the key | dimmed key, "Key busy: touch it to clear" |
| Key plugged in, no cue after 1.5 s | dimmed key, "Waiting for security key" |
| No key plugged in, PAM silent after 400 ms | "Waiting for authentication" |
| Session locked (checked on open and every 500 ms) | request cancelled; after unlock "Privileged request blocked", plus "Security key still waiting" if the key is still held (dismissed on release) |

- Without `cue` on the pam_u2f line, a counted device (`fido2-token -L`) is the proof instead.
- After a PIN is submitted the key icon stays while the touch is pending.
- Status lines show even with `security-key-hint = none`; the hint setting only covers the touch
  hint.

## Settings (`[polkit]` in shell.toml)

A theme's `shell.toml` can set these; `~/.config/omarchy/shell.toml` overrides the theme.

| Key | Values | Default |
|---|---|---|
| `security-key-icon` | `"U+XXXX"` or one pasted character; anything else falls back to the default | `U+F43D` (outline key) |
| `security-key-hint` | text, or `none` | "Touch your security key"; "Touch the blinking key" with 2+ FIDO devices plugged in |
| `security-key-icon-blink` | `always`, `multiple`, `never` | `multiple`: pulse the icon when 2+ FIDO devices are plugged in |
| `security-key-orphan-notify` | `on`, `off` | `off`. When on, a cancelled request that leaves pam_u2f waiting on a key sends "Security key still waiting: Clear the key with a press if you need it right away. Nothing will be approved; it stops on its own within about 30 s per key." Dismissed through `omarchy-shell notifications dismiss` once the key is released (Omarchy's notification service keeps a toast on screen after a freedesktop `CloseNotification`); not sent for lock-screen cancels, which have their own notice |

The tower sets `security-key-hint = none`.

## Cancelling while a key waits

**Escape cannot stop the key's wait.** polkit's helper runs as root (systemd socket activation);
cancelling only closes its connection, while pam_u2f stays blocked in libfido2 until the touch or
the key's ~29 s timeout. The helper keeps libfido2's exclusive flock on `/dev/hidrawN` meanwhile,
so the key blinks and a new request's helper waits silently behind the lock (seen live in T4b
before the fix: an empty card for 10 s).

What was tried (2026-09-16, NFC key, own `fido2-assert` as a stand-in):

| Approach | Result |
|---|---|
| `CTAPHID_CANCEL` from another process (its own channel) | ignored: cancel only applies to the channel that made the request |
| USB reset (`USBDEVFS_RESET`) alone | key resets, but libfido2 keeps waiting forever: would hang the helper permanently |
| Detach the HID driver (`USBDEVFS_DISCONNECT` on the FIDO interface), reattach | ends the host-side wait in 16 ms (`FIDO_ERR_RX`), no root needed; the key's firmware keeps waiting and blinking |
| Detach, wait for exit, USB reset, reattach | key refused FIDO requests until about its own timeout; the user could not confirm the blink stopped |
| **Touch the key** | **ends the wait at once; polkit refuses the late result ("No session for cookie"), nothing is authorized or run** (T4t) |

So the dialog does not touch hardware. It detects the situation read-only and tells the user:
`security-key-status.py` lists processes holding or waiting for a key's lock (from `/proc/locks`,
with process name and age on the boot clock). A polkit helper holding the lock that is older than
the current request is an orphan: "Key busy: touch it to clear". The detach script is kept in
[`../polkit-dialog/research/`](../polkit-dialog/research/) for the upstream write-up.

**A cancel works when the request's owner sends it.** Cancelling Brave's security-key prompt
stopped the key blinking at once (2026-09-16): Brave sends the cancel on the channel its request
uses, which the key honours, unlike a cancel from another process. So the fix has to come from
inside the process running pam_u2f, and a helper that merely exits is not enough: exiting frees the
device lock but sends no cancel, so the key would keep blinking until its timeout.

Upstream shape (not proposed yet; details in [pam-u2f.md](pam-u2f.md)): pam_u2f lets a termination
signal interrupt the touch wait through libfido2's `fido_dev_set_sigmask()` and then calls
`fido_dev_cancel()`; polkit's helper signals itself when the agent disconnects. Background:
pam-u2f issue [#108](https://github.com/Yubico/pam-u2f/issues/108) (open since 2018, "Handle Ctrl+C
to abort") and the closed proof of concept #315, which changed signal handlers inside the module.

## Requests while the screen is locked

Cancelled, with a notification after unlock: a touch at the lock screen otherwise approved a hidden
request (T8b). Details, evidence and the upstream and Omarchy drafts:
[security-locked-and-remote.md](security-locked-and-remote.md).

## A key held by something other than polkit

**A touch approves whatever the key is waiting for.** An orphaned polkit request is harmless to
touch; a browser login, an `ssh` connection or `systemd-cryptenroll` is not. So "touch it" is only
ever shown for a polkit orphan, and any other holder is checked first.

| Holder | libfido2 flock? | Expected pam_u2f behaviour | Verified |
|---|---|---|---|
| libfido2 programs: `ssh`, `ssh-keygen -K`, `fido2-*`, `systemd-cryptenroll` | yes (seen for `fido2-assert`) | waits up to 21 s for the lock, then gives up on the key (password, or a failed round without one); card: "Key in use by *name*" | yes: T10 |
| Brave (Chromium) | no: has `/dev/hidrawN` open, no lock | while Brave waits for PIN entry nothing is sent to the key, so pam_u2f reaches the key normally (T11). Once Brave's request is on the key, pam_u2f's check fails within ~0.1 s and PAM moves to the password; Brave's request is not disturbed and times out on its own (T11b, T11c) | yes, Brave on the tower; Firefox not tested |

**Browsers.** Brave keeps the key's device open for as long as its security-key window is on
screen, including while it shows an error, so an open handle means "Brave's security-key window is
open", not "a request is waiting on the key". The status script can list same-user processes with
a key open (`/proc/<pid>/fd`), read-only, to explain a fast drop to the password: "Security key in
use by brave" under the field (built; T11b re-run). Only FIDO devices count: hidraw nodes whose
report descriptor declares usage page 0xF1D0, so keyboards, mice or a UPS opened by other software
are ignored. A touch during the overlap could only reach Brave, since polkit never
got as far as asking for one.

**How long a request waits for a locked key.** libfido2 1.17.0 (`src/hid_linux.c`,
`fido_hid_open`) does not block on the lock: it retries `flock(LOCK_EX|LOCK_NB)` 20 times, sleeping
0.1 s, 0.2 s … 2.0 s, then logs `flock timeout` and fails to open the device, 21.0 s in total
(reproduced: a queued `fido2-assert` failed with `FIDO_ERR_INTERNAL` after 21.0 s). A key's touch
timeout is about 29 s, so a holder nobody touches always outlasts the wait: the new request gives up
on the key and PAM moves on. A touch on the holder within 21 s lets the new request continue on the
key (T4b). The key's firmware accepts a new request 7 ms after the old one times out.

Possible later refinement: in fallback setups the busy card could say "or your password in about
N s", counting down from when the wait began.

## Checks done

- Node tests for the model functions (`test-model.js`, 91 checks): PAM detection, `cue`, PIN
  prompt, icon, hint, blink, status JSON, orphans, other holders, openers, status text, password
  note.
- Compiles in Quickshell on Wayland without instantiating (no second polkit agent); deliberate
  typos in the card and in handlers are caught.
- Offscreen previews of the early states.
- Live: T0, T2, T5, T5c, T1, T4, T4t, T4b, T3, T3b, T10, T11, T11b, T11c, S1–S4, T7, T6 passed; see
  the test log.

## Still to do

- [x] Live test complete (T0–T11c, S1–S4, T8–T8d, T9), 2026-09-16.
- [ ] Password state after a key timeout says nothing about why the key icon went away; consider a
      short "Key timed out" line (T3).
- [ ] PIN tests (needs `pinverification=1` in `/etc/pam.d/polkit-1`).
- [ ] Key-only and key + PIN setups: [key-only-failures.md](key-only-failures.md).
- [ ] Decide on "PIN for your next key" for a second PIN prompt.
- [ ] Export as a patch; pacman hook that re-applies it after `omarchy` upgrades; installer.
- [ ] Offer upstream: the dialog to omacom/omarchy; helper-exits-on-disconnect to polkit.
