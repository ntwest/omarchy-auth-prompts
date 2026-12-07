---
kind: plan
status: draft
last_verified: 2026-09-16
---

# M3: device selection in pamu2fcfg (Yubico/pam-u2f)

Status: **stub.** Nothing proposed upstream.

## Problem

`pamu2fcfg` has no way to choose which key to register. After listing devices it opens index 0:

```c
/* XXX loop over every device? */
...
di = fido_dev_info_ptr(devlist, 0);
```

Checked in tag `pam_u2f-1.4.0` (the latest tag on 2026-09-16) and on `main`, where it is line 519.
The options string is `"ho:i:t:rPNVdvu:n"`; `-d` is debug output, not a device. A search of the
repo's issues for "pamu2fcfg device" found nothing about selection.

With several keys plugged in, registration picks whichever device libfido2 lists first. On the
tower on 2026-09-14 that registered the wrong key.

## Proposal

- `--device=PATH` (for example `/dev/hidraw6`), opening that device instead of index 0.
- Maybe also: with no `--device` and more than one device, wait for a touch on any and register
  that one, as browsers do. Needs a look at libfido2 for waiting on several devices.

## Related behaviour worth knowing (from `util.c`, `do_authentication`)

pam_u2f asks keys one at a time in authfile order, and a wrong PIN or timeout moves on to the next
credential with no retry. A "touch any plugged-in key" mode would shorten the wait with two keys
plugged in. Not proposed yet; check upstream interest first.

## Proposal 2: cancel the touch wait

Today nothing can stop pam_u2f waiting for a touch: `sudo` ignores Ctrl+C
([#108](https://github.com/Yubico/pam-u2f/issues/108), open since 2018) and a cancelled polkit
request leaves its helper waiting until the key times out (~29 s), holding libfido2's device lock
and keeping the key blinking. Findings on the tower, 2026-09-16:

- A cancel sent by another process on its own channel is ignored by the key.
- A cancel sent by the request's owner works at once: cancelling Brave's security-key prompt stopped
  the key blinking immediately.
- libfido2 1.17 already provides the pieces: `fido_dev_set_sigmask()` (the signal mask libfido2's
  `ppoll` uses while waiting on the key, so an unblocked signal interrupts the wait),
  `fido_dev_cancel()` (sends `CTAP_CMD_CANCEL` on the request's channel) and
  `fido_dev_set_timeout()`. pam_u2f 1.4.0 uses none of them.

Shape:

1. pam_u2f: during device waits, pass a sigmask that lets SIGTERM (and perhaps SIGINT, SIGHUP)
   through; when a wait is interrupted, call `fido_dev_cancel()` and fail the authentication. The
   module installs no signal handlers, which was the objection to proof of concept
   [#315](https://github.com/Yubico/pam-u2f/pull/315); the calling program decides what the signal
   does.
2. polkit (`polkit-agent-helper-1`): watch the agent connection and signal itself when the agent
   goes away, so a cancelled request ends at once and frees the key.
3. sudo (for #108) would need its own handling of Ctrl+C during PAM; out of scope here.

## Open

- [ ] Check upstream contribution rules and whether a PR or an issue comes first.
- [ ] Look at libfido2 for multi-device waits before proposing "touch any".
- [ ] Proposal 2: check how libfido2 reports an interrupted wait (the error code after EINTR in
      `fido_hid_unix_wait`) and prototype the pam_u2f change against a local build.
