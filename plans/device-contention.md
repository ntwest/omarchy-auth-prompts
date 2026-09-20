# Device contention: detect it, name it, avoid it

Status: **mechanism reproduced 2026-09-20; detection partly built; classification, event-driven
watching and prevention not built.** The reproduction and the measurements are in
[key-only-failures.md](key-only-failures.md#reproduced-2026-09-20-concurrent-access-in-ten-seconds);
this plan is what to do about it.

## The mechanism, in one paragraph

Two processes talking to the key at once wedges its FIDO applet. Reproduced in **ten seconds** with
one `ykman list` loop against one `fido2-assert` loop; it cleared itself in thirty. Sequential
access is harmless — 400 probes and 200 assertions changed nothing. The asymmetry is the whole
story: **libfido2 takes an exclusive `flock` on the hidraw node, python-fido2 takes none.** So two
libfido2 callers queue politely, while `ykman` walks past a held lock and interleaves CTAPHID
conversations with a caller that believes it is protected. A wedged applet then answers `Key not
found in authenticator`, which `pam-u2f-trace.py` reports as `NO_MATCH` and which is
indistinguishable, from inside the dialog, from an unregistered key.

## What already exists

More than expected. `security-key-status.py` reports three groups, and `PolkitModel.js` already
turns them into words:

| Piece | What it does today |
|---|---|
| `security-key-status.py` | `holders` (hold the `flock`), `waiters` (blocked on it), `openers` (device open, no lock — "Brave keeps it open") |
| `securityKeyOtherHolder()` | names a lock holder that is not the polkit helper |
| `securityKeyInUseBy()` | that, else the first opener that is not the helper or the dialog's own `fido2-token` |
| `securityKeyPasswordNote()` | renders **"Security key in use by `<name>`"** under the password field, when PAM dropped through without asking for a touch |
| `securityKeyStatusText()` | "Key in use by …", "Key busy: touch it to clear", "Waiting for security key" |

So the dialog can already say *someone else has your key*. Four gaps remain.

## The gaps

1. **Safe and dangerous contention look identical.** A libfido2 holder will serialise: the
   authentication is slow, then works. A no-lock opener can leave the key unusable for ~30 s. The
   dialog gives both the same sentence. This is the gap worth closing first — it costs one boolean.
2. **Sampling.** The status script runs on a 1 s timer while the dialog is pending. Ten seconds of
   overlap is needed to wedge the key, so sustained contention is caught; a single brief `ykman`
   run between samples is not.
3. **Reactive, not preventive.** The dialog explains the drop after `pam_u2f` has already collided.
   Nothing holds `pam_u2f` back while the device is busy.
4. **The dialog cannot see its own contribution.** `fido2-token` is filtered out of `inUseBy` as
   "the dialog's own device count", which is right for display and means the dialog cannot notice
   if its own probe ever overlaps `pam_u2f`. (Measured harmless: `-L` is a descriptor scan and
   opens no CTAPHID channel.)

## Phases

### P1 — Classify: does this opener hold the lock?

`security-key-status.py` already reads `/proc/locks` for holders and `/proc/<pid>/fd` for openers.
Add a `locked` boolean to each opener entry: true if that pid also appears in `/proc/locks` for the
node. An opener **without** a lock is the dangerous class.

Small, read-only, no new dependency, and it is the input everything below needs.

### P2 — Say which kind it is

With P1, the dialog can distinguish:

| Situation | Wording |
|---|---|
| libfido2 holder (`ssh`, `fido2-*`, `systemd-cryptenroll`) | "Key in use by `ssh` — waiting" — it will serialise |
| **no-lock opener** (`ykman`, `brave`) | **"`brave` is using your key unsafely — this can leave it unresponsive for about 30 s"** |
| Orphan polkit helper | existing "Key busy: touch it to clear" |

Only the wording and one branch change; the plumbing is P1. Worth doing together.

**Care with the word "unsafely".** It is accurate — no lock, can wedge the applet — but it accuses
a program the user may have deliberately started. Prefer naming the consequence over the verdict:
"this can leave the key unresponsive" beats "unsafe process".

### P3 — Event-driven detection, to build an attribution trail

Sampling cannot prove an overlap after the fact. `inotifywait -m -e open` on the FIDO hidraw node
fires on **every** open; inotify does not report who, so each event triggers the existing
`/proc/*/fd` scan. Log timestamp, pid, comm, and whether the lock was held.

**Decision: root or user?** As the user, the `/proc` scan sees the user's own processes — Brave,
`ykman`, anything they run, which is the population that causes this. As root it additionally sees
`pam_u2f`'s own opens from the polkit helper, which is what allows an *overlap* to be proven rather
than a neighbour merely observed. The overlap is the failure condition, so root is materially more
useful — at the cost of another privileged service on a machine that already has several.

Recommendation: **root, logging only**, with the same tidy-up discipline as
`install-pam-u2f-logging.sh`, and reviewed after a week of data.

### P4 — Prevention (do not build yet)

The dialog could hold `pam_u2f` back while an unlocked opener is present, or warn and let the user
proceed. This is real behaviour change in the authentication path, and the failure mode of a wrong
detection is *cannot authenticate at all*, which is worse than the thing it prevents — the wedge
is self-clearing in thirty seconds. **Do not build this until P3 has produced a week of data**
showing how often unlocked openers actually appear, and whether they cluster around real
authentications or are background noise.

### P5 — Upstream

python-fido2 taking no `flock` where libfido2 takes one is arguably a bug, not a design choice:
the two libraries ship from the same vendor and are routinely used against the same device, and the
asymmetry silently corrupts the applet state. Worth a report to Yubico with the reproduction —
ten seconds, two loops, a self-clearing wedge. This is the highest-leverage item here, because it
fixes the problem for everyone rather than teaching one machine to avoid it.

Related and already noted in [pam-u2f.md](pam-u2f.md): a `--device` option for `pamu2fcfg`.

## Decisions needed

- [ ] P3 as root (sees `pam_u2f`, proves overlap) or as the user (no new privileged service)?
- [ ] Wording for P2: name the consequence, or name the process as unsafe?
- [ ] Is P5 worth the time to write up properly for upstream? The reproduction is already in hand.
- [ ] Does any of this block M1's root-owned patch, or ride along with it?

## What not to do

- **Do not add a lock to the dialog's own probing as a fix.** Measured 2026-09-20: `fido2-token -L`
  is a hidraw descriptor scan that opens no CTAPHID channel, and 200 iterations changed nothing.
  It is not a contributor.
- **Do not treat this as a reason to batch `pkexec`.** That hypothesis was tested and refuted;
  batching stands on its own ground (every dialog is a touch).
- **Do not blame the USB port.** A wedge produces no USB event at all — the device stays enumerated
  throughout. `journalctl -k -b | grep "usb 1-"` distinguishes the two in one command.
