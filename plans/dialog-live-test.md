# M1 live test: security key mode in the polkit dialog

Status: **ready to run once the blockers below are cleared.** Red-teamed 2026-09-16 by four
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
- **Key icon before PAM speaks.** The dialog opens before the first PAM message, so with a key
  configured it starts in key mode. With no key plugged in, expect a short flash of the key icon
  before the password field. T0 measures it on the stock dialog for comparison.
- **The key may keep blinking** after Escape. Wait until it stops before the next test, or
  pam_u2f's probe may miss it.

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
- Follow them: `qs log --pid <quickshell pid> -f` as a background monitor. The PID changes after
  every shell restart.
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
- **T4b:** new request at once (after the key stops blinking): key icon; touch gives 0.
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
