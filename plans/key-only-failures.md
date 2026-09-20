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

The installer backs up the PAM file first. `/etc/pam.d/sudo` is **not** changed, so it stays the
untouched way back if the polkit stack ever breaks.

### Why not `debug_file=`, and how the volume is controlled

`debug` has no verbosity levels: it is all or nothing, **32 lines per attempt**, five of which
carry credential handles and public keys. The obvious fix is `debug_file=/var/log/...` plus
rotation. **It does not work here**, and the failure is silent:

> `polkit-agent-helper@.service` runs `ProtectSystem=strict` with no `ReadWritePaths`, so
> `pam_u2f` cannot create or write any file. It falls back to its default sink, `stderr`, which
> that unit sends to the journal (`StandardError=journal`) — so the output appears in the journal
> exactly as if `debug_file` had never been set, and the target file stays empty.

Tried on 2026-09-20: the file stayed 0 bytes while 213 lines went to the journal. Relaxing the
helper's sandbox with a `ReadWritePaths=` drop-in would work — Arch already ships a drop-in on
that unit relaxing `PrivateDevices` for hidraw — but weakening an authentication helper's sandbox
to hold a diagnostic log is the wrong trade.

**So the volume is cut at journald instead**, with `LogFilterPatterns` on the helper unit
(systemd ≥ 253; this tower runs 261). The drop-in is
`/etc/systemd/system/polkit-agent-helper@.service.d/pam-u2f-log-filter.conf`.

**Deny-list, not allow-list, deliberately.** An allow-list would also drop `pam_unix`
authentication failures logged by that same unit, which are worth keeping. The deny patterns cover
the five credential lines, the `cfg_init` configuration dump, and the start-up chatter; anything
not matched still reaches the journal, so unexpected messages survive.

Measured 2026-09-20: **32 lines → 6, and 0 lines of credential material.** What survives is
exactly what a verdict needs:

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
| `KEY OK` | touched and accepted |
| `KEY SEEN` | credential found on the device, but the round failed — timeout or refusal |
| `NO DEVICE` | pam_u2f never opened a device: nothing plugged in, or another libfido2 user held it |
| `NO MATCH` | opened a device, found no registered credential on it |
| `NO CREDS` | the authfile lists nothing for this user |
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

- **10:02:50** has a likely cause: `ykman list --serials` ran about five seconds earlier in the
  same shell command — a libfido2-class tool opening the key, the "held by another program" row
  above. Self-inflicted by the agent doing the diagnosis, for a serial number it did not need,
  since both keys are registered.
- **10:02:12** is **unexplained**. Nothing had touched the key, Brave had no request open, `pcscd`
  was not running, and a same-shape `pkexec sh -c` tested afterwards showed the key normally.

Ruled out: the `sh -c` command shape (tested, both shapes show the key); `security-key-hint = none`
(that setting only suppresses the touch text, not the status lines or the glyph); the plugin or its
config changing (files untouched since 2026-09-16, shell running since boot); an unregistered key
(the authfile holds both).

The trace tool exists so the next occurrence is not another dead end.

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
