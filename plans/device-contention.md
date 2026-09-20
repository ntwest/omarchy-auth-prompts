# Device contention: detect it, name it, avoid it

Status: **P0 fixed, P1 and P3 done, P2 and P4 open (2026-09-20).** The dialog was wedging the key
itself and no longer does; opener classification and a root contention watcher are installed. What
remains is the dialog wording (P2) and the bounded gate (P4), the latter after a week of watcher
data. The reproduction and the measurements are in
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
3. **Reactive, not preventive — and structurally so.** The dialog explains the drop after
   `pam_u2f` has already collided, and *cannot* do otherwise: it is notified that the request
   started, it does not start it. See P4.
4. ~~**The dialog cannot see its own contribution.**~~ **Fixed 2026-09-20 — and it was the cause.**
   See below.

## Phases

### P0 — DONE: the dialog was wedging the key itself

**The call the dialog made on every authentication was the dangerous one.**

`fido2-token -L` takes no `flock` — measured, 0 sightings on the hidraw inode across 400 runs,
while `fido2-token -I` does take one. And `beginFlow()` fires from `onAuthenticationRequestStarted`,
i.e. *after* PAM has begun, so the probe ran **concurrently with `pam_u2f`'s assertion on every
single request**.

Tested directly, same harness as the `ykman` reproduction but with the dialog's own call:

```
14:06:56  two concurrent loops (fido2-token -L / fido2-assert)
14:07:16  *** WEDGED after ~5 s ***
14:07:46  RECOVERED after 30 s
```

**Five seconds — faster than `ykman`'s ten.** A single request's overlap window is narrow, so it
usually survives; across enough requests the race lands. That is exactly the observed pattern:
intermittent, correlated with heavy use, self-clearing. It explains the 10:02:12 wedge with no
external tool in the story at all.

**Earlier claims in this repo that this probe was harmless were wrong**, and wrong because the
test was sequential: 200 iterations of `-L` on its own changed nothing, because the danger is
overlap, not volume. A sequential test can never find this class of bug.

**The fix**: count devices without opening one. `security-key-status.py` already identifies FIDO
devices by reading the HID report descriptor out of **sysfs** (`is_fido()`), so a `--count` mode
was added and the dialog now calls that. No open, no lock, no CTAPHID traffic — it cannot collide
with anything. `fidoDeviceCount()` accepts both a bare integer and the old `fido2-token -L` format,
so a rolled-back dialog still works.

Verified after the change: authentication succeeds, the key icon still appears, the device count is
correct, and `fido2-token` is not invoked at all.

### P1 — DONE: classify by lock, not by library

`security-key-status.py` openers now carry `"locked": true|false` — true if that pid also holds or
waits on the node's `flock`. False is the dangerous class. Verified live: a `fido2-token -I` loop
reports as a **holder**, and the field is what P2's wording will branch on.

The library is not the discriminator and must not be used as one: `fido2-token -L` and `ykman` are
lockless, `fido2-token -I`, `fido2-assert` and `pam_u2f` are not, and two of those are the same
binary.

### P2 — Say which kind it is

With P1, the dialog can distinguish:

| Situation | Wording |
|---|---|
| libfido2 holder (`ssh`, `fido2-*`, `systemd-cryptenroll`) | "Key in use by `ssh` — waiting" — it will serialise |
| **no-lock opener** (`ykman`, `brave`) | **"`brave` is using your key — this can leave it unresponsive for about 30 s"** |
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

#### DONE 2026-09-20 — `fido-contention-watch.py`, installed as a root service

**Detection is event-counted, not sampled**, and that is the whole design. A `fido2-token -L` open
lasts microseconds: 40 consecutive `/proc` scans during a tight `-L` loop saw *nothing*. So the
depth of concurrent opens is tracked from inotify `OPEN`/`CLOSE`, which cannot be missed, and the
`/proc` scan is used only to put names to them — best-effort, reporting "processes already gone"
rather than dropping the event, because the overlap happened either way.

Verified:

- **Catches what polling cannot.** One long-lived opener plus 20 brief probes → **20 overlaps, all
  flagged `DANGEROUS`**, with the long-lived one named and the microsecond ones correctly reported
  as gone.
- **Root attribution works.** During a real authentication it named `polkit-agent-he[…]` — i.e.
  `pam_u2f` itself. That is the capability root buys, and the reason a user-level watcher would
  have been half-blind: an overlap *with pam_u2f* is the failure condition.
- **Zero overlaps during a normal authentication** now that the dialog no longer opens the key —
  the P0 fix confirmed from the other side.

Survives unplugging: the node vanishes, `inotifywait` exits, and the outer loop rediscovers,
because a replug can hand out a different hidraw number.

Install: `pkexec bash yubikey/polkit-dialog/install-fido-contention-watch.sh` (`--uninstall` to
remove). Read: `journalctl -u fido-contention-watch -f`. The unit is locked down — `ProtectSystem
=strict`, empty `CapabilityBoundingSet`, no write paths — except that `ProtectProc` and
`PrivateUsers` are deliberately **not** set, since full `/proc` visibility is the entire point.

### P4 — Prevention: hold the key check back until the device is free

The obvious design, and the one to want: notice the device is busy, **don't let `pam_u2f` touch
it**, fall through to the password. The fall-through half already works — `pam_u2f` is
`sufficient`, so any failure lands on `pam_unix` and the password field, automatically. The
missing half is holding it back.

**The dialog cannot do this.** Checked 2026-09-20 in `PolkitAgent.qml`:

```qml
PolkitAgent {
  onAuthenticationRequestStarted: root.beginFlow()
}
```

`beginFlow()` is a **notification, not a gate**. Quickshell's `PolkitAgent` owns the PAM
conversation and starts it; by the time the dialog's code runs, `polkit-agent-helper` is already
executing the stack and `pam_u2f` is already opening the key. There is no `beginFlow` return value
that defers anything, and no API on the flow to say "not yet". Anything the dialog does about
contention is therefore **reporting, not prevention** — it is downstream of the collision it would
be trying to avoid.

So the gate has to live somewhere that runs *before* `pam_u2f`, which leaves three options:

| Where | How | Cost |
|---|---|---|
| **PAM stack** | a module before `pam_u2f` that waits for the hidraw node to be free — `pam_exec` calling a small waiter, or `pam_u2f` gaining the option upstream | A script in the auth path of every polkit request. Must be bounded and must fail open |
| **Upstream Quickshell** | an API to defer `setupSession()` until the agent says go | Correct place architecturally; depends on upstream accepting it. Related: the retry-gating request in [key-only-failures.md](key-only-failures.md) needs the same hook |
| **Upstream pam-u2f** | `pam_u2f` itself waits for the lock rather than racing | Best for everyone; slowest path |

**Whichever it is, the wait must be bounded and must fail open.** Hold for a couple of seconds,
then proceed regardless. A hold with no timeout turns a self-clearing thirty-second wedge into
"cannot authenticate at all", which is strictly worse. With a bound the worst case is a short
delay, which makes this much safer than it first looked — that bound is what answers the earlier
objection to building it.

**Still gather P3 data first**, to learn how often unlocked openers actually appear around real
authentications. A gate that fires constantly is a gate nobody will keep.

#### Correction to an earlier claim in this repo

This file and `key-only-failures.md` previously said the dialog's own `fido2-token -L` "runs
before `pam_u2f` reaches the key, not concurrently". **That is wrong.** `beginFlow()` — which
calls `refreshSecurityKeyDevices()` — is triggered by `onAuthenticationRequestStarted`, i.e. after
the PAM conversation has begun. The dialog's probe therefore runs *concurrently* with `pam_u2f`'s
device access on every single request.

It is still harmless, but for a different reason than stated: **both are libfido2**, so they
serialise on the exclusive `flock` instead of interleaving. The danger is only ever a caller that
takes no lock. That is the same mechanism from the other side, and it is worth stating precisely,
because "our probe is safe because it runs first" is a belief that would break silently the moment
the probe were replaced with a python-fido2 one.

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
- [ ] P4's gate: PAM-level waiter (works now, script in the auth path), or hold out for an upstream
      hook in Quickshell (cleaner, and the retry-gating work needs the same one)?

## What not to do

- **Do not reintroduce `fido2-token -L` in the dialog.** It was the cause (P0). An earlier note
  here called it harmless on the strength of a sequential test; the danger is overlap, and the
  dialog overlapped it with `pam_u2f` on every request.
- **Do not treat this as a reason to batch `pkexec`.** That hypothesis was tested and refuted;
  batching stands on its own ground (every dialog is a touch).
- **Do not blame the USB port.** A wedge produces no USB event at all — the device stays enumerated
  throughout. `journalctl -k -b | grep "usb 1-"` distinguishes the two in one command.
