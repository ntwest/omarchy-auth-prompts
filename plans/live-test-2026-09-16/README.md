# Live test record, 2026-09-16

Everything the M1 live test of the security key polkit dialog produced on the tower, kept so the
results in [../dialog-live-test.md](../dialog-live-test.md) can be checked against the raw data.
Omarchy 4.0.4, Quickshell 0.3.1, pam-u2f 1.4.0, libfido2 1.17.0, both YubiKeys registered.

## How the test logging worked

The dialog under test ran as the plugin clone `~/.config/omarchy/plugins/ntw.polkit`, installed by
[`../../polkit-dialog/live-test/swap-in.sh`](../../polkit-dialog/live-test/swap-in.sh).
[`instrument.py`](../../polkit-dialog/live-test/instrument.py) added temporary logging to the clone
only (never the repository copy); the repository files never contained it.

Each log line is `[fido-test] <UTC ISO time> <event> {state}`, written by the shell to its log and
to the journal (identifier `omarchy-shell`).

- **Events:** property changes (`dialogVisible`, `responseRequired`, `prompt`, `supplementary`,
  `failed`, `submitted`, `errorFlash`, `keyMode`, `pending`, `cardShown`, `keyConfigured`,
  `cueSeen`, `devicesCounted`, `deviceCount`, `statusText`, `orphanSeen`, `otherHolder`, `inUseBy`,
  `passwordNote`, `blockedWhileLocked`, `blink`, `waitingMode`), function entries (`beginFlow`,
  `submitResponse`, `cancelRequest`, `failureFeedback`), polkit flow signals
  (`authenticationSucceeded`, `authenticationRequestCancelled`, `authenticationFailed`), and
  `focusAfterModeChange` (keyboard focus after the card switches between key and field).
- **State fields:** PAM's `message`, `prompt` and `supplementary` text, the dialog's mode flags, the
  device count, key evidence (`cueConfigured`, `cueSeen`, `devicesCounted`, `evidence`), the busy
  and in-use states, the status and password-note text, which item had keyboard focus, and the
  three `[polkit]` settings.
- **Never logged:** anything typed. The log function does not read the password field.

The dialog also logs a few permanent lines of its own, which stay in normal use: `omarchy polkit:
request cancelled while the session is locked: …`, `… cancelled request left a security key
waiting`, `… security key released, dismissing notice`, and the status-script warnings.

[`watch.sh`](../../polkit-dialog/live-test/watch.sh) followed the log, the dialog's layer
(`hyprctl layers`, namespace `omarchy-polkit`) and polkit/pkexec/pam_u2f journal lines. Until 18:46
it read the shell log with `qs log --follow`; that process aborted once (18:20:41, a "Process
crashed: quickshell" notification) and was replaced by reading the journal.
[`case.sh`](../../polkit-dialog/live-test/case.sh) started each labelled request and recorded its
exit code.

After the test (20:36) the clone was reinstalled without the logging
(`swap-in.sh --update --no-instrument`) and kept in daily use.

## Files

| File | What it is |
|---|---|
| `journal-2026-09-16-1600-2040.log.xz` | The complete record: every `[fido-test]` line plus polkitd, pkexec, polkit-agent-helper, pam_u2f, lock-service and shell restart lines from the journal, 16:00–20:40 (1,557 lines, 41 requests). Includes two requests from another Claude session on the tower (`zero-500GBHDD.sh`, `zero-tail-verify.sh`), part of the incident noted in the results. |
| `watch.log.xz` | What `watch.sh` wrote during the run (layer open/close timestamps are only here) |
| `state/cases.log` | One line per request: label, start, end, pkexec exit code, new stuck helpers |
| `state/cases-before-swap.log` | T0, run on the stock dialog before the swap |
| `state/shell.json`, `state/listPlugins.json`, `state/helpers.txt`, `state/idle-status.json`, `state/shell.toml.sha256` | Baseline saved by `swap-in.sh` at 16:09, used by `rollback.sh` |
| `screenshots/` | Cropped dialog screenshots taken during the tests (600×160 around the card; stacked pairs are 600×320 or taller). Named by test: `T0`, `T1`, `T2r`/`T2h` (T2 re-runs), `T4b`, `T5`, `T6`, `T7`, `T8`, `T10`, `T11`/`T11b`, `S0`–`S4b` (settings), `S-all` (settings stacked) |
| `previews/` | Offscreen Quickshell renders from before the live test: early states (`polkit-states*.png`), icon candidates (`polkit-icons.png`), the icon pulse (`polkit-blink.gif`, `polkit-blink-frames.png`) |

Screenshots of full screens and of other windows were not kept.

## Reading the logs

```bash
cd ~/machine-configuration-omarchy-tower/yubikey
xz -dc plans/live-test-2026-09-16/journal-2026-09-16-1600-2040.log.xz |
  polkit-dialog/live-test/summarise.py prompt,cueSeen,keyMode,statusText,focus
```

`summarise.py` prints one line per event with the chosen state fields. To find one test, search for
its label in the `message` field (for example `true T8b`), or use the times in `state/cases.log`.

## Running with logging again

`swap-in.sh --update` reinstalls the clone with logging; `watch.sh` follows it; `case.sh LABEL`
starts a request. `swap-in.sh --update --no-instrument` removes the logging again. See
[`../../polkit-dialog/live-test/README.md`](../../polkit-dialog/live-test/README.md).
