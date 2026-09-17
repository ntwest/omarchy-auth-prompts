# M2: failed key checks when the password is not a fallback

Status: **stub**, 2026-09-16. Nothing built. Applies to setups 2a (key + PIN, no password) and a
key-only variant of setup 1 (touch, no password); see [README.md](README.md).

## Problem

In setups 1 and 1b a failed key check falls through to the password prompt, which stops and waits
for the user. Without a password module nothing stops:

- **Quickshell retries at once, without limit.** `AuthFlow::completed` (Quickshell 0.3.1,
  `src/services/polkit/flow.cpp`) emits `authenticationFailed` and immediately calls
  `setupSession()` for any failure that is not a cancel. There is no delay, no attempt counter,
  and nothing the dialog can set to hold it.
- **pam_u2f fails instantly** when no registered key is plugged in (and, probably, when a browser
  has the key busy). So each round starts a polkit helper, fails, logs `FAILED to authenticate`,
  and starts again: a tight loop until Escape, with "Wrong" flashing if the dialog treats it like a
  password failure.
- **The dialog cannot tell the user why.** pam_u2f sends no message on failure (its `debug` output
  goes to a root-owned file or syslog).
- **Lockout counters.** If the stack includes `system-auth`, `pam_faillock` counts each round (10
  in a row locks the account for 2 minutes here, `sudo` and the lock screen included). The key's own
  PIN counter (8 attempts) counts wrong PINs regardless.

**A key busy with a browser request** (Brave, T11b): pam_u2f's check fails within ~0.1 s, so a
key-only round fails at once and Quickshell's instant retry spins until the browser's request ends
(about 30 s if nobody touches it). Worst case for the loop.

**A key in use elsewhere.** pam_u2f's libfido2 waits at most 21 s for a locked key, then fails to
open it (see [dialog.md](dialog.md)). Without a password module that round fails; Quickshell's
instant retry opens the device again and waits another 21 s, so repeated rounds effectively wait for
the holder to finish (about 29 s if nobody touches it). Not tested with a key-only stack.

## Failure reasons the dialog can infer

| Reason | Evidence the dialog already has |
|---|---|
| No key plugged in | `fido2-token -L` counted 0 devices |
| Key held by another program | `security-key-status.py` names a non-polkit holder |
| Key held by an orphaned polkit request | status shows an older polkit helper holding the lock |
| Plugged-in key not registered for this user | devices counted, no cue, round failed within ~1 s |
| Touch timed out | cue seen, round failed ~29 s later |
| Wrong PIN | PIN submitted, round failed without a cue |

These are inferences, not messages from PAM; the plan is to verify each one live before relying on
it.

## Options

1. **Gate retries in PAM with pam_u2f's `interactive` option.** pam_u2f then asks "Insert your FIDO
   authenticator, then press ENTER." before looking for a key (`prompt=` changes the text). The
   dialog would show a "Plug in your key and press Enter" state; each retry waits for Enter, which
   also covers plugging the key in after the dialog opened. Cost: one extra keypress per request.
   Needs checking: the prompt's PAM message type and how it combines with `cue`.
2. **Hold retries in Quickshell.** Propose an upstream option on `AuthFlow` (for example
   `retryOnFailure: false` plus a `retry()` method) so the dialog can show the reason and retry on
   Enter. Cleanest for users, depends on Quickshell accepting it.
3. **Cancel from the dialog after a failure.** Works today, but the request is gone: pkexec exits
   126 and the user must run the command again.
4. **Throttle in PAM.** A short delay module before pam_u2f (for example `pam_faildelay` or
   `pam_exec` sleeping) would slow the loop but not stop it; a poor experience on its own.

Whatever the retry mechanism, the dialog should show the inferred reason with a dimmed key and
never a password field in these setups (there is no password prompt to show).

## Testing (needs root, plan before running)

Only `/etc/pam.d/polkit-1` changes; `sudo` keeps its own stack as the way back.

1. Before: a root shell open through `sudo`, and the current `polkit-1` copied aside.
2. Key-only stack for polkit, for example
   `auth [success=done default=die] pam_u2f.so cue authfile=/etc/fido2/fido2` (exact control
   values to be checked against `pam.conf(5)`).
3. Record with the live-test watcher: no key, unregistered key, busy key, touch timeout, wrong PIN
   (2a), and the loop rate without any gating.
4. Restore `polkit-1` from the copy.

## Open

- [ ] Which option: 1 works today; 2 needs an upstream change; 3 as a fallback.
- [ ] Whether key-only stacks should exist for polkit at all, or only 2a (key + PIN).
- [ ] How the key manager ([key-manager.md](key-manager.md)) writes these stacks, and its safety
      checks (two registered keys, tested, before removing the password).
