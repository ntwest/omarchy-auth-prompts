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

## Open

- [ ] Check upstream contribution rules and whether a PR or an issue comes first.
- [ ] Look at libfido2 for multi-device waits before proposing "touch any".
