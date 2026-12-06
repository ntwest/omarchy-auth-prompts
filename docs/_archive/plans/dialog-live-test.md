---
kind: archive
status: implemented
owner: ntw
created: 2026-09-16
last_verified: 2026-12-05
---

# M1 live test: security key mode in the polkit dialog

> **Archived 2026-12-05: done.** The durable results are in [local authentication](../../architecture/local-authentication.md#escape-cannot-stop-a-key-that-is-already-waiting).

Status: **complete** (2026-09-16; results at the end). Raw logs and screenshots:
[live-test-2026-09-16/](../../../plans/live-test-2026-09-16/README.md). Not rolled back: the dialog stays in daily use
as the clone `ntw.polkit`, reinstalled without the test logging, until the root-owned patch replaces
it. Red-teamed 2026-09-16 by four
read-only reviews (lockout and rollback, plugin mechanics, dialog logic, coverage). Their
findings are folded in; source references are Omarchy 4.0.4, Quickshell 0.3.1
(`src/services/polkit/flow.cpp`, `agentimpl.cpp`), polkit 127 and pam-u2f 1.4.0.

Tooling for every step below: [`../polkit-dialog/live-test/`](../polkit-dialog/live-test/README.md)
(`swap-in.sh`, `watch.sh`, `case.sh`, `rollback.sh`).

## Blockers (clear before starting)

1. **Other session's pkexec work.** Its requests queue in the same dialog, so a touch could approve
   the wrong request (for example `pacman -S`). A shell restart also cancels whatever is pending.
   Pause that session for the whole test.
2. **Stuck helper from 11:44.** `polkit-agent-helper@16-6-1264_16592-1000.service` (PID 70663) has
   been "activating" since the pkexec that added the Nano. Its parent is gone. It may hold a key
   open. Stopping it needs root: `systemctl stop 'polkit-agent-helper@16-6-1264_16592-1000.service'`.
3. **Decisions** listed at the end.

## Known behaviour to expect (not bugs in this change)

- **Wrong password restarts the key wait.** After a failure, Quickshell starts a new PAM round
  (`flow.cpp`), so pam_u2f runs again: with a key plugged in, "Wrong" is followed by another full
  touch timeout (two with both keys) before the password field. Stock fingerprint behaves the
  same way.
- **Wrong PIN is silent.** pam_u2f does not fail the request, it moves to the next module, so the
  password field appears with no "wrong PIN" message.
- **Nothing on the card before PAM speaks.** The dialog opens before the first PAM message; the
  card stays transparent until the password prompt, a PIN prompt, pam_u2f's cue, or a status
  (other holder, orphan, or no answer after 400 ms / 1.5 s with a key plugged in). T2 first showed a
  key-icon flash with no key plugged in, which led to this.
- **Escape leaves the key waiting** for up to ~29 s (the helper cannot be interrupted). A request
  started meanwhile shows "Key busy: touch it to clear"; touching ends the old wait (polkit refuses
  its late result) and the new request then reaches the key.

## Fixed after review (in the code under test)

- Escape stopped working after "Wrong" cleared back to the key icon: focus stayed on the hidden
  field. `onWaitingModeChanged` now refocuses.
- `beginFlow` now clears `errorFlash` and the previous request's device count.

## Setup

**Preconditions, checked before every cue**
- `pgrep -a -x pkexec` shows only this test's PID.
- The helper list matches the baseline: `systemctl list-units 'polkit-agent-helper@*' --all`.
- The session is not locked (`omarchy restart shell` refuses while locked).
- Idle is off for the test: the screensaver starts after 150 s and touch timeouts are long.
- The key used last has stopped blinking.

**Baseline**
- Copy `~/.config/omarchy/shell.json` to the scratchpad. Today it has `plugins: []` and no
  `disabledPlugins`.
- `omarchy-shell shell listPlugins | jq '.[] | select(.id | test("polkit"))'`.
- `ykman list --serials`, and `ykman --device <serial> fido info` for PIN retries.

**Observation**
- Temporary log lines in the clone only (not in the repo copy): `new Date().toISOString()` with
  prompt, supplementary message, `responseRequired`, `failed`, `securityKeyMode`, `waitingMode`,
  `blinkSecurityKeyIcon`, `securityKeyDeviceCount`, `errorFlash`, and the three settings.
- Follow them: `watch.sh` reads the journal, where the shell logs as `omarchy-shell`. (It first
  followed `qs log --follow`, which aborted after an hour and raised a crash notification.)
- Dialog open or closed: `hyprctl layers -j`, namespace `omarchy-polkit` (one monitor, DVI-I-1).
- Screenshots: `timeout 5 grim` after a state is logged, not on a timer.
- Result: pkexec exit code (0 success, 126 dismissed, 127 not authorised or error).
- `journalctl -f` for polkitd and helper start and stop.
- Each request gets its own label: `pkexec /usr/bin/true T3` shows "Authorize running
  '/usr/bin/true T3'". Read the label before touching or typing.

**Talking to the user.** The dialog takes the keyboard and dims the screen, so each cue is given
before the request starts: which keys to plug in, what to do in the dialog, and what to report
afterwards ("which key blinked?"). The user replies "go"; the request starts after `sleep 3`.

## Swap in (no root; run steps 2–4 back to back)

Between enabling the clone and restarting the shell, probably no polkit agent is registered: the
clone is created while the stock agent still holds `/org/omarchy/PolkitAgent`, then the stock
agent is destroyed.

1. `printf '[polkit]\nsecurity-key-hint = none\n' > ~/.config/omarchy/shell.toml`
2. `omarchy plugin clone omarchy.polkit` (no `--yes`; it has none)
3. `cp PolkitAgent.qml PolkitModel.js ~/.config/omarchy/plugins/ntw.polkit/`, plus the log lines
4. `omarchy restart shell`
5. Verify:
   - `listPlugins`: `ntw.polkit` enabled with `clonedFrom: omarchy.polkit`; `omarchy.polkit` disabled.
   - `qs log`: "omarchy polkit agent registered" and no "service plugin load failed". The
     registered line is the same for stock and clone, so the plugin list decides.

## Tests

T = the NFC key's touch timeout, measured in T3.

**Stock dialog, before the swap**
- **T0:** no key, `pkexec /usr/bin/true T0`. Screenshots and timings of the open state; correct
  password gives 0. Baseline for the key-icon flash.

**No key plugged in**
- **T2:** password field within 1.0 s of the dialog opening (log timestamps); correct password gives 0.
- **T5:** wrong password: "Checking...", then "Wrong" with a shake; field back within 1.5 s;
  correct password gives 0.
- **T5c:** wrong password three times; record the exit code and any attempt limit.

**NFC key (0407) only**
- **T1:** key icon, no hint, no pulse; the key blinks; touch gives 0.
- **T4:** Escape on the key icon gives 126 within 1 s; layer gone within 0.5 s; helper count back to baseline.
- **T4t:** Escape on the key icon, then touch the still-blinking key: pkexec 126, polkit logs
  "No session for cookie" for the late touch, no "Executing command", helper exits, key free.
- **T4b:** Escape on the key icon (orphan left), new request 5 s later: "Key busy: touch it to clear"
  at once; touch clears the orphan, the key icon turns bright; touch again gives 0.
- **S1–S4:** settings, with Escape (126) after each:
  - S1: hint key removed, so the default "Touch your security key" shows.
  - S2: custom hint text.
  - S3: `security-key-icon-blink = always`.
  - S4: icon `U+F084`, then a pasted glyph, then an invalid value. The expected result for the
    invalid value is still undecided (see Decisions).
- **T3:** no touch; password field at T (record T, ±1 s); Escape gives 126.
- **T3b:** no touch until the field appears, then a wrong password: "Wrong", then the key icon
  again for about T, then the field; correct password gives 0. Confirms Escape still works
  during the second key wait (the focus fix).
- **T7:** `pkcheck --action-id org.freedesktop.policykit.exec --process $$ --allow-user-interaction`
  (a request not made by pkexec); touch gives 0.

**Key held by another program**
- **T10:** `fido2-assert -G -t up=true` waiting on the NFC key, then a request: "Key in use by
  fido2-assert", no touch suggestion. libfido2 waits at most 21 s for the lock, so without a touch
  on the holder the request then drops to the password field.
- **T11:** Brave's security-key prompt (webauthn.io Register) waiting for PIN entry, then a request.
- **T11b:** Brave's request sent to the key (PIN entered), then a request: expect a fast drop to the
  password field.
- **T11c:** as T11b with the request 10 s after Brave's: does Brave's request end early (disturbed)
  or at its own ~30 s timeout?

**Both keys plugged in**
- **T6:** within 1 s the log shows device count 2 and pulse on. The NFC key blinks and touching the
  Nano does nothing (user reports). At about T ±3 s the Nano blinks with no change in the dialog;
  touch the Nano gives 0.

**Last**
- **T8:** lock the screen, start a request, unlock: the dialog appears after unlock.
- **T9:** `omarchy restart shell` while a request is open: pkexec exits 127; no stuck helper left.

**Not tested here**
- Multiple monitors: one monitor.
- Fingerprint together with a key: no reader.
- The dialog with `pam_u2f` removed from `polkit-1`: needs root; add to the PIN change if wanted.
- `sudo`: its PAM file is unchanged by this work, and a password typed there counts toward
  faillock (`deny=10`, shared with the lock screen).

## PIN tests (separate session)

- Make the change before swapping in the clone, or after rolling back, so the elevated step goes
  through the stock dialog: `pinverification=1` on the `pam_u2f` line in `/etc/pam.d/polkit-1`.
- NFC key (0407) only. Record PIN retries (`ykman --device REDACTED-NFC-A fido info`) before and after.
- Right PIN, then touch: gives 0.
- One wrong PIN, then a correct request. Expect the password field with no "wrong PIN" message.
  Retries drop by 1.
- Never type the account password into a PIN field. Stop at any unexpected retry count: 3 wrong in
  a row needs a replug, 8 blocks the PIN, and unblocking means `ykman fido reset`, which erases
  every credential on the key.
- Two keys with PIN only if both keys have the same PIN.

## Recovery (none of it needs pkexec)

If the dialog is stuck and has the keyboard:

1. Claude kills its own background pkexec.
2. Claude runs `omarchy plugin enable omarchy.polkit`. This goes through `restoreCloneSource`,
   which turns the clone off.
3. Claude runs `omarchy restart shell`.
4. If Claude is unreachable, run steps 2–3 yourself, either:
   - **from the laptop over SSH** (`ssh tower`, Tailscale): the dialog cannot grab the laptop's
     keyboard. Needs the Nano (0406) at the laptop, because the laptop's SSH key lives on it, so
     not available during T6; or
   - **on a TTY**: Ctrl+Alt+F3 and log in.

The SSH path was checked from a bare login environment on 2026-09-16: `OMARCHY_PATH` comes from
the login profile, `omarchy-shell` finds the Wayland socket itself (`omarchy-shell shell ping`
returned `ok`), and `omarchy-restart-shell` finds Hyprland from `/run/user/1000/hypr` and starts
the new shell with `hyprctl dispatch`, inside the desktop session. Not yet run over a real SSH
connection; the rehearsal below does that.

**Rehearsal before the test** (read-only, from the laptop with the Nano):

```bash
ssh tower 'omarchy-shell shell ping && omarchy plugin list --json | jq -r ".[] | select(.id|test(\"polkit\")) | \"\(.id) \(.enabled)\""'
```

Expect `ok` and `omarchy.polkit true`.

If the shell is down, `omarchy plugin remove` stops at its first shell call and changes nothing
(`set -euo pipefail`). Do this instead:

1. Move `~/.config/omarchy/plugins/ntw.polkit` out of the plugins folder.
2. Restore `shell.json` from the baseline copy.
3. `omarchy restart shell`.

## Rollback (in this order)

1. `omarchy restart shell`
2. `omarchy plugin enable omarchy.polkit`
3. `omarchy plugin remove ntw.polkit --yes`. It moves the folder to a hidden
   `.ntw.polkit.bak.<time>`, which the shell ignores.
4. `omarchy restart shell`
5. `rm ~/.config/omarchy/shell.toml`
6. Check `shell.json` against the baseline, and `listPlugins` shows `omarchy.polkit` enabled.
7. `pkexec /usr/bin/true rollback`: stock dialog; touch gives 0.

## Decisions for the user

- [ ] Stop the stuck helper (PID 70663) now, through pkexec with the stock dialog.
- [ ] Pause the other session for the test.
- [ ] Key-icon flash with no key plugged in: measure first (T0 vs T2), or hold key mode until PAM's
      first message or about 150 ms now.
- [ ] Wrong-PIN feedback ("PIN not accepted") and a second PIN prompt reading "PIN for your next key".
- [ ] Invalid `security-key-icon`: shows the text as typed today. Fall back to the default instead?

## Results

Run on 2026-09-16, Omarchy 4.0.4, clone `ntw.polkit` with `[fido-test]` logging.

| Test | Result | Notes |
|---|---|---|
| T0 | pass | stock dialog; opened 74 ms after the request |
| T2 | pass after two fixes | first run: key icon flashed ~54 ms with no key; then an empty card; now card stays transparent until the password prompt (~60 ms) |
| T5 | pass | "Checking..." 2.4 s (pam_unix delay), "Wrong" 1.2 s; polkit restarted PAM within 80 ms |
| T5c | pass | no attempt limit: the field came back a fourth time; Escape gave 126 |
| T1 | pass after a fix | cue 594 ms after open; the 400 ms reveal showed an empty card first; reveal now waits 1.5 s when a key is counted |
| T4 | pass | key icon 335 ms after open, no empty card; Escape 126; found the key left waiting (helper exited only at the key's timeout, 29.2 s) |
| T4b (first) | fail, fixed | retry 6 s after Escape: empty card for 10 s, the new helper waited on the orphan's lock |
| T4t | pass | touching the orphaned request ended it; polkit: "No session for cookie"; nothing ran |
| T4b | pass | orphan detected 131 ms after open, "Key busy: touch it to clear"; touch cleared it, key icon 0.54 s later; touch gave 0 |
| T3 | pass | cue 311 ms after open; key touch timeout 29.28 s, then the password field; Escape 126 |
| T10 | pass (behaviour differs from the plan) | "Key in use by fido2-assert" 71 ms after open; pam_u2f gave up on the key after libfido2's 21 s lock wait and PAM moved to the password, instead of the key icon appearing |
| T10 follow-up | explained | queued `fido2-assert` failed `fido_dev_open` after 21.0 s (libfido2 `fido_hid_open`: 20 lock retries, 0.1–2.0 s apart); key accepted a request 7 ms after the holder timed out |
| T11 | pass | Brave waiting for PIN entry: device open, no lock, nothing sent to the key; pam_u2f's cue came 212 ms after open, key icon as normal |
| T11b | pass | Brave's request on the key: pam_u2f failed within 111 ms, password field, no stuck helper; the password field gave no reason |
| T11c | pass | same overlap, request 10 s after Brave's; Brave's error came about 30 s after its PIN (the user's estimate): its own timeout, not disturbed by polkit. Brave kept the device open 94+ s, for as long as its window was open |
| T11b (re-run) | pass | with the note: Brave found with the key open 92 ms after open; password prompt at 105 ms with "Security key in use by brave" under the field |
| T3b | pass | key timeout 29.28 s, wrong password, "Wrong", then a new PAM round put the key icon back with focus on the key catcher; Escape worked (the focus fix) |
| S1–S4 | pass except S4b | one request, `shell.toml` changed live: hint none, default hint, custom hint, blink `always` (pulse with one key), icon `U+F084` all as expected; invalid `U+ZZZZ` drew the text across the card. This run was split across tool calls and the key timed out before the user's cue arrived in chat |
| S4b (re-run) | pass | after the fix (invalid icon falls back to the default); scripted end to end with the cue "Done: touch the key" on the card; touch 0.76 s after the cue, exit 0 |
| T7 | pass | `pkcheck` request: label "Authentication is required to run a program as another user" (polkit's wording without a command); key icon, touch, exit 0 |
| T6 | pass | both keys: pulse on at the cue; touching the Nano first did nothing; the NFC key blinked first, then the Nano after its 29 s, with no password field between; Nano touch gave 0 |
| T8 | pass, **security finding** | request while locked: pam_u2f reached the key while locked (19:56:32.96); after unlock the dialog was waiting; touch gave 0 |
| T8b | **fail: security** | touch at the lock screen approved the hidden request: `/usr/bin/true T8b` ran as root at 19:58:18.53, unlock at 26.05. See security-locked-and-remote.md |
| stockT8b | **fail: security, stock dialog** | 2026-09-16 21:24, `stock-lock-test.sh` with `omarchy.polkit` enabled: touch at the lock screen approved the hidden request, pkexec 0, root command at 21:24:06.63, unlock at 12.96; switched back to the clone and verified |
| T8c | pass | after the fix: cancelled 23 ms after the dialog began, pkexec 126, command not run; orphaned pam_u2f wait still blinked the key and the user's touch was refused ("No session for cookie"); notice sent after unlock |
| T8d | pass | screen locked while the dialog waited on the key: cancelled 0.25 s after the lock took effect, pkexec 126, command not run; a touch on the orphaned wait at the lock screen was refused; notice sent at unlock. `omarchy system lock` turns the display off, and the monitor was slow to wake (nothing in the journal) |
| T9 | pass | `omarchy restart shell` during a key wait: pkexec 126 "Request dismissed" (not 127), command not run; new shell registered the clone's agent; orphaned wait detected and released by a touch after a notification |
| T4n | pass | `security-key-orphan-notify = on`: Escape at the key icon, orphaned wait detected 0.7 s later and the notification sent; the user's press cleared it ("No session for cookie"), nothing ran |
| T4n2 | fail, fixed | the notice stayed on screen: the freedesktop `CloseNotification` reached Omarchy's notification service, which only drops its reference and keeps the toast; switched to `omarchy-shell notifications dismiss` |
| T4n3 | fail, fixed | with both keys plugged in the orphaned wait moved on to the Nano and lasted 56 s; the watcher stopped at 40 s and never dismissed the notice; watch now lasts until release (up to 2 min), text says "about 30 s per key" |
| T4n4 | pass | notice sent 0.65 s after Escape; the user's press was refused ("No session for cookie"); notice dismissed 0.37 s after the press |
| T8e | pass, then redesigned | locked during a key wait, unlocked while it still waited: the blocked notice carried a key sentence and was updated in place after the press; worked, but the user found it too much text and asked for two notifications |
| T8f | pass | two notifications at unlock: "Privileged request blocked" (stays) and "Security key still waiting"; the press was refused and only the second was dismissed, 0.29 s later |

Incident during testing: the other Claude session's queued `pkexec` (zeroing a retired 500 GB
drive) opened in the dialog between tests and was approved by an accidental touch. The user
confirmed the wipe was intended. Lesson: another session's requests can appear at any moment;
read the label before every touch, and check for pending pkexec right before each cue, not only
at the start.
