# M2: failed key checks when the password is not a fallback

Status: **stub**, 2026-09-16, plus diagnosis tooling added 2026-09-20. Applies to setups 2a (key +
PIN, no password) and a key-only variant of setup 1 (touch, no password); see
[README.md](README.md). The retry-gating work is still unbuilt; what exists now is ground truth
about *why* a key check failed — see [Ground truth](#ground-truth-pam_u2f-debug-is-on-2026-09-20).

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
| **Wedged FIDO applet** | **Nothing the dialog has today.** Device counted and not held, pam_u2f opens it and gets "Key not found in authenticator" in ~1 s — indistinguishable to the dialog from an unregistered key. Only `pam-u2f-trace.py` sees it, as repeated `NO_MATCH` |

These are inferences, not messages from PAM; the plan is to verify each one live before relying on
it.

## Ground truth: pam_u2f debug is on, 2026-09-20

The row above that says "no cue, round failed within ~1 s" was the whole problem in practice: the
dialog drops to the password field and nothing anywhere records *why*. On 2026-09-20 a request did
exactly that, twice, and it could not be diagnosed afterwards — the state is transient and leaves
no trace. So the polkit stack now logs pam_u2f's own reasoning:

```
auth      sufficient pam_u2f.so cue debug authfile=/etc/fido2/fido2
```

**Installed as part of the dialog**, not as a separate chore: `live-test/swap-in.sh` checks for it
on every install and update and offers to run
[`../polkit-dialog/install-pam-u2f-logging.sh`](../polkit-dialog/install-pam-u2f-logging.sh)
(`--no-pam-logging` skips the check). The dialog and the diagnosis belong together — the dialog is
what goes quiet, and this is what explains it. The installer is the only step needing root, so it
stays a separate `pkexec` that can be declined, keeping `swap-in.sh` itself rootless.

`pam-u2f-trace.py` is deployed into the plugin directory alongside `security-key-status.py`, so it
travels with the dialog:

```
~/.config/omarchy/plugins/ntw.polkit/pam-u2f-trace.py --all
```

The installer backs up the PAM file first, but **only when `debug` is not already on** — otherwise
each run would snapshot the already-debugged file, and the backup chain could never reach a clean
original again. For the same reason `--uninstall` does **not** restore a backup: it strips the
debug options deterministically with an anchored `sed`. Restoring "the newest backup" would have
reinstated `debug` with the filter removed, which is the worst state of the three.

**`/etc/pam.d/sudo` is not changed by this**, but it is not pristine either: it has carried
`auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2` since 2026-09-16, without `debug`. It
remains the way back if the polkit stack breaks — `sufficient` falls through to `system-auth` and
a password — but it is not the *independent* path earlier drafts of this file implied.

### Why not `debug_file=`, and how the volume is controlled

`debug` has no verbosity levels: it is all or nothing, **32 lines per attempt**, five of which
carry credential handles and public keys. The obvious fix is `debug_file=/var/log/...` plus
rotation. **It does not work here**, and the failure is silent:

> `polkit-agent-helper@.service` runs `ProtectSystem=strict` with no `ReadWritePaths`, so
> `pam_u2f` cannot create or write any file. It falls back to its default sink, `stderr`, which
> that unit sends to the journal (`StandardError=journal`) — so the output appears in the journal
> exactly as if `debug_file` had never been set, and the target file stays empty.

Tried on 2026-09-20: the file stayed 0 bytes while 311 lines went to the journal. And it would not
have helped anyway — libfido2's output is 98% of the volume and bypasses `debug_file=` entirely. Relaxing the
helper's sandbox with a `ReadWritePaths=` drop-in would work — Arch already ships a drop-in on
that unit relaxing `PrivateDevices` for hidraw — but weakening an authentication helper's sandbox
to hold a diagnostic log is the wrong trade.

**So the volume is cut at journald instead**, with `LogFilterPatterns` on the helper unit
(systemd ≥ 253; this tower runs 261). The drop-in is
`/etc/systemd/system/polkit-agent-helper@.service.d/pam-u2f-log-filter.conf`.

**Allow-list, after a deny-list failed.** The deny-list was the wrong shape: the threat is "a
message nobody anticipated contains a secret", and a deny-list fails open on exactly that class.
The objection to an allow-list — that it would drop `pam_unix` failures from the same unit — is
answered by allowing them explicitly. (The pkexec audit line turned out not to need it: `pkexec`
logs `Executing command` and the session `pam_unix` record from `user@1000.service`, a unit this
filter cannot reach.)

**A filter typo cannot break authentication.** Verified 2026-09-20 against unclosed groups, bad
character classes and stray quantifiers: systemd warns per pattern, drops only the bad ones, keeps
the rest, and loads the unit — it fails **open**. The unit refusing to load would break every
polkit authentication on the machine, including the one needed to repair it, so this was the main
risk and it does not materialise. The deny patterns cover
the five credential lines, the `cfg_init` configuration dump, and the start-up chatter; anything
not matched still reaches the journal, so unexpected messages survive.

**The first attempt at this filter was wrong, and the error is worth keeping.** It measured
"32 lines → 6, zero credential material" by counting only lines matching `debug(pam_u2f)` and
grepping for the strings `KeyHandle|publicKey`. Both checks were too narrow:

> `pam_u2f`'s `debug` **also sets `FIDO_DEBUG`**, so libfido2 dumps every USB HID frame to and
> from the key. One authentication produced **264 lines from `polkit-agent-helper@.service`, 191
> of them hex dumps** — and those frames carry the credential ID in hex, byte-for-byte the same
> secret the base64 `KeyHandle` lines carry. Filtering only the readable lines left the secret in
> the journal in a different encoding.

Caught by an adversarial review the same day. The lesson generalises: **a filter must be verified
against everything the unit logs, not against the lines you were thinking about.** The check to
use is total line count for the unit, plus a grep for the secret *in every encoding it appears in*:

```bash
journalctl -u 'polkit-agent-helper@*' --since '-2 min' | wc -l
journalctl -u 'polkit-agent-helper@*' --since '-2 min' | grep -cE 'KeyHandle|publicKey|^[0-9]{4}: '
```

The corrected filter inverts to an allow-list. **Measured after: 264 lines → 6, and the credential
bytes absent in every encoding** — checked by searching for the raw bytes, not the label. What
survives is what a verdict needs:

```
Using authentication file /etc/fido2/fido2
Found 2 device(s) for user ntw
Unable to emit 'authentication started' notification: ...
Authenticator path: /dev/hidraw0
Found key in authenticator 0
done. [Success]
```

At six short lines per authentication this is cheap enough to leave on indefinitely, which is the
point: the failure it exists to catch is intermittent, and turning it off between occurrences is
how the 2026-09-20 pair went undiagnosed.

Read it with [`../polkit-dialog/pam-u2f-trace.py`](../polkit-dialog/pam-u2f-trace.py), which groups
the debug lines by helper PID — one PID is one authentication attempt — and says what each attempt
reached:

| Verdict | Meaning |
|---|---|
| `KEY_OK` | touched and accepted |
| `KEY_SEEN` | credential found on the device, but the round failed — timeout or refusal |
| `NO_DEVICE` | pam_u2f never opened a device: nothing plugged in, or another libfido2 user held it |
| `NO_MATCH` | opened a device, found no registered credential on it |
| `NO_CREDS` | the authfile lists nothing for this user |
| `INCOMPLETE` | cancelled, or still running |

It prints only the attempts that did not reach a touch, and exits non-zero if there are any, so it
can gate a test. `--all` lists everything.

**Leave it on.** With the filter it costs six lines per authentication and logs no credential
material, so there is no reason to turn it off between occurrences — which is what would let the
next intermittent failure go undiagnosed again. To remove it anyway:
`pkexec bash yubikey/polkit-dialog/install-pam-u2f-logging.sh --uninstall`.

**On the credential material itself** (checked 2026-09-20): key handles and public keys are not
secrets. `/etc/fido2/fido2` is `0644` and holds the same values, so the journal — `root:systemd-
journal 0640`, ACL for `wheel` and `adm` — was always the *narrower* audience. The handle is the
wrapped credential, unusable without the physical key and a touch (`+presence` on both). No PIN or
password is ever logged; the only line matching those words is the config flag
`pinverification=-1`. `/var/log` is in no restic set, so none of it reaches B2. The filter removes
it regardless, on the principle that auth internals should not accumulate.

Worth doing separately: `/etc/fido2/fido2` is `0644` by Yubico's default. In this stack `pam_u2f`
only runs as root, so `0600` would work and be tighter — but a lock-screen stack running as the
user would then need read access. A key-manager decision, not a drive-by change.

**Verified working 2026-09-20** on a successful request: two credentials read from the authfile,
both `es256` and `+presence`, key found in authenticator 0 on `/dev/hidraw0`, `done. [Success]`
after a two-second touch.

### A separate finding from the same trace

pam_u2f tries to announce the touch through its own channel and cannot:

```
Touch request notifications will be emitted via '/var/run/user/0/pam-u2f-authpending'
Unable to emit 'authentication started' notification: No such file or directory
```

That is pam-u2f's `authpending_file`: a FIFO it writes to when it starts waiting for a touch. The
dialog currently infers the same moment by parsing the `cue` message. A FIFO the dialog creates and
watches would be a direct signal rather than an inference, and it would fire even in setups where
no cue is configured — worth weighing for M1. Note the default path is under **root's**
`/var/run/user/0`, because the helper runs as root, so the dialog would need an agreed path both
can reach. Not today's bug; the cue path works.

### The 2026-09-20 incident, unresolved

Two polkit requests (10:02:12 and 10:02:50) showed no key and went straight to the password field,
with roughly a dozen either side of them working normally on the same key, plugin and stack, with
no restart in between.

- **10:02:50**: `ykman list --serials` ran in the same shell command, and the journal shows the
  polkit helper starting in the *same second* `ykman` woke `pcscd` — they overlapped. `ykman` takes
  no `flock` (it uses python-fido2, not libfido2), so the mechanism is concurrent CTAPHID/CCID use,
  not a lock left behind. Self-inflicted, for a serial number that was not needed since both keys
  are registered.
- **10:02:12**: at the time, unexplained. **A likelier answer arrived at 13:11**, when the key's
  FIDO applet wedged — `ykman fido info` reported `CTAP2: Not supported` and "channel busy" while
  `ykman info` showed FIDO2 *enabled*, and four authentications in a row failed `NO_MATCH` with
  `Key not found in authenticator 0`. Nothing held the device. The applet recovered without a
  replug. A wedged applet produces exactly the 10:02 symptom, and the user replugged the key at
  10:03:08 — which would have cleared it. Not proven for 10:02, since there was no logging then;
  that is the whole reason the logging now stays on.

Ruled out: the `sh -c` command shape (tested, both shapes show the key); `security-key-hint = none`
(that setting only suppresses the touch text, not the status lines or the glyph); the plugin or its
config changing (files untouched since 2026-09-16, shell running since boot); an unregistered key
(the authfile holds both).

The trace tool exists so the next occurrence is not another dead end. **It earned that on the same
day** — see below.

## A fifth failure mode: the FIDO applet wedges, 2026-09-20

At 13:11 four polkit authentications failed in a row, each in about a second:

```
Authenticator path: /dev/hidraw0
Key not found in authenticator 0
Device for this keyhandle is not present
```

`NO_MATCH` — the key opened and denied holding either registered credential. The authfile was
unchanged (mtime 2026-09-16), the plugged key was the right one (serial REDACTED-NFC-A, `0407`), and
`security-key-status.py` reported nothing holding the device. `ykman fido info` reported
**`CTAP2: Not supported`** with "CTAP channel busy", while `ykman info` showed FIDO U2F and FIDO2
both **Enabled** over USB. That combination is the signature: the applet was wedged, not disabled
and not the wrong key.

It recovered without a replug, roughly 25 minutes later. The key was subsequently moved from port
`1-10` to `1-9` and enumerated cleanly.

**Not a flaky port.** The kernel logged no USB errors at all this boot, and the key stayed
enumerated as device number 20 continuously from 10:03:09 to 13:42:40 — straight through the
wedge. A bad port produces a disconnect and re-enumeration, which is always logged. The USB link
was stable while the applet stopped serving credentials.

**This retro-explains 10:02:12**, the failure recorded above as unexplained: a wedged applet
produces exactly that symptom, and the user replugged at 10:03:08, which would have cleared it.
Not proven — there was no logging then, which is the argument for leaving it on.

### Hypothesis tested and largely refuted: CTAPHID channel exhaustion

**Unconfirmed, and cheap to test now.** Every CTAPHID conversation allocates a channel ID on the
key, and abandoned channels expire on a firmware timeout rather than being released. Each polkit
request costs:

- one `fido2-token -L` from the dialog itself (`PolkitAgent.qml`, `securityKeyDevicesProc`, run
  once per request), and
- `pam_u2f` opening the key **once per registered credential** — two here, and on a failure it
  tries both before giving up.

Churn that faster than the expiry and new allocations start failing, which presents as
`CTAP channel busy` → `CTAP2: Not supported` → recovery minutes later, untouched. That matches
every observation: no USB errors, the device stays enumerated, it clears on its own, and it
recurs.

It also fits the day it was noticed. **About twenty authentications went through that key on
2026-09-20** — a burn-in, several commits, the FIDO diagnosis itself and repeated install attempts
— far above a normal day, and it wedged twice. The user reports having seen the same self-clearing
wedge before.

**How to test it, with what is already installed.** `debug` is on and `pam-u2f-trace.py` groups
attempts, so the next wedge can be correlated against the count and spacing of the attempts before
it:

```bash
pam-u2f-trace.py --since "-6 h" --all | grep -c KEY_OK   # attempts before the wedge
```

A wedge after a dense burst supports the hypothesis; one after an idle period refutes it.

#### Result, 2026-09-20: not reproduced

Tested directly rather than waiting. 200 iterations of `fido2-token -L` (the dialog's own call),
then 200 of `fido2-token -I /dev/hidraw0` (a full device open and CTAPHID conversation), health-
checked every 25 with `ykman fido info` — the tool that showed the original signature. **The applet
stayed healthy through all 400.** Probes verified real, not silently failing: `rc=0`, returning
`caps: 0x05 (wink, cbor, msg)` and `version strings: U2F_V2, FIDO_2_0, FIDO_2_1_PRE, FIDO_2_1`.

What that rules out:

- **The dialog's `fido2-token -L` is exonerated.** 200 iterations in 16 s with no effect — and it
  is a hidraw descriptor scan, not a CTAPHID conversation, so it allocates no channel at all.
  Replacing it would buy nothing.
- **Volume of ordinary opens is not the cause.** 200 real CTAPHID info exchanges, far more than a
  heavy day of authentication, changed nothing.

#### Reproduced, 2026-09-20: concurrent access, in ten seconds

**Two callers at once wedges the applet.** One loop running `ykman list` (python-fido2) and one
running `fido2-assert -G -t up=false` against the real credential (libfido2), concurrently:

```
13:52:14  two concurrent loops running
13:52:51  *** WEDGED after ~10 s of concurrent access ***
13:53:22  RECOVERED after 30 s, untouched
```

That matches every observation — no USB error, the device stays enumerated, it clears itself in
about half a minute, and it recurs. It also explains 10:02:50 precisely: `ykman` and `pam_u2f`
reaching for the key in the same second.

**The reason concurrency is even possible is the lock asymmetry.** libfido2 takes an exclusive
`flock` on the hidraw node, so two libfido2 callers serialise safely — which is why 400 sequential
probes and 200 sequential assertions changed nothing. **python-fido2 takes no lock at all**, so
`ykman` walks past a held one and interleaves CTAPHID conversations with whatever else is mid-
transaction. Volume is harmless; overlap is not.

This is the mechanism behind the `security-keys` skill's headline rule, which until now rested on
an assumption. The rule is right and the reason is now measured: **never run a FIDO tool while an
authentication could be in flight** — and `ykman` is the dangerous one precisely because it does
not take the lock that would otherwise protect it.

#### Detecting it, rather than reasoning about it

`security-key-status.py` samples: the dialog polls it once a second while pending, and a brief
`ykman`-style open slips between samples. Event-driven detection is a small change —
`inotifywait -m -e open` on the FIDO hidraw node fires on **every** open, and the existing
`/proc/*/fd` scan then supplies the PID and process name, which inotify itself does not report.

Worth having because the interferers are already installed and running: Brave (WebAuthn, holds
the device without a lock and needs no cooperation from the user), gnome-keyring, pcscd, plus
`ykman`, `fido2-token`, `fido2-assert`, `fido2-cred`, `ssh-keygen` and `systemd-cryptenroll` on
`$PATH`.

#### Remaining candidates, now much weaker



1. ~~**Assertions specifically.**~~ **Tested and refuted**: 200 sequential assertions against the
   real credential (`rc=0`, the key returned assertions), applet healthy throughout.
2. ~~**Concurrency rather than volume.**~~ **Reproduced — see above. This is the cause.**
3. ~~**NFC.**~~ Ruled out by the user. This is a YubiKey 5 NFC with NFC enabled on the FIDO applications. USB and NFC share
   the applet; a stray field from a phone or card reader on the desk is a candidate that has
   nothing to do with software load, and would explain wedges with no correlated activity.
4. Nothing to do with usage at all — in which case only the logging will tell us, on the next
   natural occurrence.

**The negative result is itself useful**: it means the fix is not "make the dialog poke the key
less", which was the obvious remedy and would have been wasted work.

**Consequence for the pkexec batching rule: none, as it turns out.** The second justification
proposed here — that fewer dialogs means less CTAPHID churn — did not survive the test above.
Batching stands on its original ground: every dialog is a touch the user has to get up for.

**Note the dialog is itself a libfido2 caller.** `fido2-token -L` runs on every request, which is
the class of tool the `security-keys` skill tells everyone else to keep away from an
authentication.

**Corrected 2026-09-20:** an earlier draft said this was fine because the probe "runs before
`pam_u2f` reaches the key". It does not. `beginFlow()` is triggered by
`onAuthenticationRequestStarted`, so it fires *after* the PAM conversation has begun — the probe
and `pam_u2f` overlap on every request. It is harmless for a different reason: **both are
libfido2**, so they serialise on the exclusive `flock` rather than interleaving, and `-L` is a
descriptor scan that opens no CTAPHID channel anyway (200 iterations changed nothing). No change
needed — but the reason matters, because "it runs first" would break silently if the probe were
ever replaced with a python-fido2 one.

### What the dialog could do about it, and does not

The orphan machinery does not fire, correctly: nothing holds the key, so the status script reports
`holders: []`, and the dialog falls through to the password field as it should. The dialog only
sees PAM messages, so a `NO_MATCH` is indistinguishable from any other fall-through.

**Proposal, not built:** count consecutive password fall-throughs while `fido2-token -L` still
counts a device, and on the second offer "Your key is not answering — unplug and replug it." The
count is cheap and already available; the risk is a false positive against a genuinely
unregistered key, which looks identical from inside the dialog. That is an argument for wording it
as a suggestion rather than a diagnosis. Belongs with M2's failure-reason work
([key-manager.md](key-manager.md)) since both need the same "what went wrong" plumbing.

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
