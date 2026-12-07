---
kind: research
status: draft
last_verified: 2026-09-20
---

# Upstream: python-fido2 takes no lock where libfido2 takes an exclusive one

Status: **drafted 2026-09-20, not sent.** Two reproductions in hand. Target: Yubico, since both
libraries are theirs — [Yubico/python-fido2](https://github.com/Yubico/python-fido2) and
[Yubico/libfido2](https://github.com/Yubico/libfido2).

## The report, in the form it should be sent

**Summary.** `libfido2` takes an exclusive `flock()` on the HID device when it opens an
authenticator; `python-fido2` takes none. Both are Yubico libraries, routinely installed together
and used against the same key. A `python-fido2` caller therefore opens a device that a `libfido2`
caller believes it has exclusively, their CTAPHID conversations interleave, and the authenticator's
FIDO applet is left unable to serve credentials for roughly thirty seconds. It recovers on its own,
which makes it look like flaky hardware rather than a software fault.

**Impact.** On a machine using `pam_u2f` for login or `sudo`/polkit, any `ykman` invocation — or
anything else built on `python-fido2` — that overlaps an authentication can wedge the key. The
symptom is `Key not found in authenticator`, the user is silently dropped to a password prompt,
and nothing anywhere records why. It is intermittent, correlates with how busy the machine is, and
self-clears, which is close to worst case for diagnosis.

**The lock, in libfido2.** `src/hid_linux.c`, `fido_hid_open()`:

```c
if (flock(ctx->fd, LOCK_EX|LOCK_NB) == -1) { ... }
```

retried 20 times with a 100 ms-per-attempt backoff — about 21 s — before giving up.

**The absence, in python-fido2.** `fido2/hid/base.py`, `FileCtapHidConnection.__init__`:

```python
self.handle = os.open(descriptor.path, os.O_RDWR)
```

and `fido2/hid/linux.py` `get_descriptor()` opens each node read-only for its ioctls. No `flock`
anywhere: `grep -rn flock fido2/` returns nothing.

**Reproduction (Linux, YubiKey 5 NFC, firmware 5.7.4).** Two loops, concurrently:

```bash
while :; do ykman list >/dev/null 2>&1; done &
while :; do printf '%s\n%s\n%s\n' "$CDH" "pam://$(hostname)" "$CRED" \
  | fido2-assert -G -t up=false /dev/hidraw0 >/dev/null 2>&1; done &
```

Within about ten seconds, `ykman fido info` reports `CTAP2: Not supported` and "CTAP channel
busy", while `ykman info` still lists FIDO2 as **Enabled**. Recovery is automatic after roughly
thirty seconds with no replug. Sequential access is harmless: 400 sequential `fido2-token`
invocations and 200 sequential assertions changed nothing. **The failure needs overlap, not
volume** — which is why it does not show up in ordinary testing.

Second, stronger reproduction: `fido2-token -L` (libfido2's own enumeration, which opens the device
but takes no lock) against the same assertion loop wedges it in **five** seconds. So the asymmetry
is not only across the two libraries — it exists *within* libfido2, between its enumeration path
and its open path.

**What would fix it**, in rough order of preference:

1. `python-fido2` takes the same `flock` as `libfido2` on Linux, so the two interoperate.
2. `libfido2`'s enumeration path (`fido_dev_info_manifest`, used by `fido2-token -L`) either takes
   the lock or avoids opening the device — on Linux the FIDO usage page can be read from
   `/sys/class/hidraw/*/device/report_descriptor` without opening `/dev/hidraw*` at all.
3. Failing either, document the asymmetry prominently, because the current behaviour silently
   punishes anyone who uses both libraries on one machine — which Yubico's own tooling encourages.

## Why this is worth sending

It is the only fix that helps anyone but this machine. Locally it has been worked around by not
opening the key: the polkit dialog now counts devices from sysfs, and a bounded `pam_exec` waiter
holds `pam_u2f` back while a lockless opener is present. Both are compensating controls for a
defect in the libraries.

## Before sending

- [ ] Re-check against current `python-fido2` and `libfido2` releases, not just the versions
      installed here (`python-fido2` from `yubikey-manager`'s dependency, `libfido2` 1.17.0).
- [ ] Confirm the behaviour is not YubiKey-firmware-specific by trying the second key
      (`0406`, serial REDACTED-NANO-C), and say so either way in the report.
- [ ] Decide whether to report as a security issue or an ordinary bug. It is a denial of service
      against an authenticator, locally triggerable by an unprivileged process — a browser tab
      doing WebAuthn is enough — but it needs no privilege escalation and self-heals. Yubico's
      security contact is the safer first stop; let them downgrade it.

## Local evidence to attach

- [device-contention.md](device-contention.md) — the full account, both reproductions, and the
  local mitigations.
- [key-only-failures.md](key-only-failures.md) — the diagnosis trail, including the four
  hypotheses that were tested and refuted before the right one, which is useful context for how
  hard this is to find from the outside.
