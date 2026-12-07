---
kind: process
status: active
last_verified: 2026-09-16
---

# Live test tooling for the security key polkit dialog

Scripts for the procedure in [`../../docs/_archive/plans/dialog-live-test.md`](../../docs/_archive/plans/dialog-live-test.md).
None needs root. State (baseline copies, `watch.log`, `cases.log`) goes to
`~/.local/state/fido-dialog-test/<time>/`, with `latest` pointing at the current run;
`FIDO_TEST_STATE` overrides the folder.

| Script | Does |
| --- | --- |
| `swap-in.sh` | `--update` reinstalls the current dialog files over the clone (with logging); `--update --no-instrument` does the same without it, for daily use. Checks preconditions, saves a baseline, keeps the screen awake, writes `~/.config/omarchy/shell.toml` (`security-key-hint = none`), clones `omarchy.polkit` to `ntw.polkit`, copies in the modified dialog, adds logging, restarts the shell, and verifies that the clone is the registered agent. `--dry-run` changes nothing. `--allow-stuck-helpers` goes on past a helper stuck activating. |
| `instrument.py` | Adds `[fido-test]` state logging to the clone's `PolkitAgent.qml`. Refuses the repository copy and a second run. Never logs typed text; a logging error is caught so it cannot break the dialog. |
| `watch.sh` | Follows the `[fido-test]` lines, the dialog layer opening and closing, and polkit/pkexec/pam_u2f journal lines, with timestamps, across shell restarts. Stop with Ctrl+C or TERM. |
| `summarise.py [FIELDS]` | Reads `[fido-test]` lines (a watch log or a journal export) from stdin and prints one line per event with the chosen state fields. |
| `case.sh LABEL` | Starts `pkexec /usr/bin/true LABEL` after 3 s and records the exit code and any new stuck helper in `cases.log`. `--pkcheck` makes a request not made by pkexec; `--locked-ok` allows starting while locked (T8). Refuses while another pkexec is pending. |
| `stock-lock-test.sh` | Repeats T8b on the stock `omarchy.polkit` dialog in one run: switches off the clone, locks the screen, starts `pkexec /usr/bin/true stockT8b`, records the lock times and journal, then switches back to `ntw.polkit` and verifies it (also on error or Ctrl+C). Cues the user by notification. Needs exactly one key plugged in. `--dry-run` checks preconditions only. Run 2026-09-16: the stock dialog is affected. |
| `rollback.sh` | Restart, enable the built-in, remove the clone, restart, remove the test's `shell.toml`, restore idle, verify `shell.json` against the baseline. `--shell-down` moves the clone out and restores `shell.json` when the shell is not answering. `--dry-run` changes nothing. |

The record of the 2026-09-16 run (journal export, watch log, cases, screenshots) is in
[`../../plans/live-test-2026-09-16/`](../../plans/live-test-2026-09-16/README.md).

## Order

1. Clear the blockers in the plan: the other session's pkexec work, the stuck helper.
2. From the laptop, the SSH rehearsal in the plan's Recovery section.
3. `case.sh T0` on the stock dialog, no key plugged in.
4. `swap-in.sh --dry-run`, then `swap-in.sh`.
5. `watch.sh` in the background.
6. `case.sh` for each test, in the plan's order. The user sets up the keys and replies "go" before each.
7. `rollback.sh`, then `case.sh rollback` on the stock dialog.

## Checked without the live dialog (2026-09-16)

- `shellcheck -x` clean. `instrument.py` output compiles in Quickshell on Wayland without being
  instantiated. `instrument.py` refuses the repository copy and a second run.
- `swap-in.sh --dry-run` refuses on the stuck helper, passes with `--allow-stuck-helpers`, and
  writes nothing. `rollback.sh --dry-run` and `--dry-run --shell-down` print the right steps.
- `watch.sh` runs, and TERM stops all 11 processes within 100 ms with no core dump. An earlier
  version's trap re-signalled itself and crashed bash; see the comment in the script.
- Run for real on 2026-09-16: `swap-in.sh`, `rollback.sh`, `case.sh`. Raw logs: `plans/live-test-2026-09-16/`.
