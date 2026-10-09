# C2 addendum: fingerprint reader in the polkit stack, keys with a fingerprint sensor, no show-then-hide, the key / fingerprint order, the optional polkit PIN — Tasks 16A to 16E (revised after the red-team review)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Spec amendment v2.2. With Omarchy's fingerprint reader set up, the root waiter's line goes first, above the clamshell gate, so a fingerprint request also waits its turn. A cancelled request then skips every module that asks the user, through `[success=N default=ignore]`, where N is the length of one of four known shapes. Anything else falls back. A security key with a fingerprint sensor (`bioEnroll`) makes the SSH card ask for a finger and count fingerprint tries; the polkit card hears `bio` from its companion. Spec amendment v2.3: a new polkit card holds its window back for up to 0.3 s while the companion confirms, so a request that waits never flashes a card, and a card that has appeared stays until its request ends. Spec amendment v2.4: with both a key and a reader, `[polkit] auth-order` picks which one polkit tries first, applied by a root helper through its own polkit action. Spec amendment v2.5 (C3 folded in): `[polkit] security-key-pin` turns `pinverification=1` on the `pam_u2f` line on or off; the companion reads the key's tries at the turn for the card's PIN mode, and a wrong polkit PIN gets the ssh watchdog's notice. Spec amendment v2.6 (helper authorization, after the red-team review): the root helpers are split by security direction. The passwordless one (`org.ntw.auth-prompts.apply`) can only apply the order or turn the PIN on. Turning the PIN off has its own program and action (`org.ntw.auth-prompts.pin-off`, `auth_admin`), which the plugin never runs. The settings come from the user's own `shell.toml` only, each setting is applied on its own, and the plugin runs a helper only when the helper would succeed.

**Architecture:** One function, `pam_waiter.waiter_shape` (it replaces `waiter_before_u2f`), is still the only PAM rule. The root waiter, `pam_edit.analyse` (installer, post-conditions, `--check`) and `system_checks.may_hide` all use it. It accepts exactly `[gate, fprintd, u2f]`, `[u2f, gate, fprintd]` (controller ruling: FIDO2 set up after the reader), `[gate, fprintd]` and `[u2f]` directly below our one line, followed directly by `pam_unix`, with our N equal to the shape's length. The ssh gate's existing key reading (`keys.single_device_reading`) also parses `bioEnroll` and `uv retries`. It writes them into the turn entry, which feeds the SSH card through the askpass context, and into `pin-retries.json` under the same plug identity. The polkit companion reads that record back for the one plugged-in key, so it never opens the key, and adds `bio` to every stdout message. Before it has confirmed anything, the companion now says `starting` instead of a provisional `turn`. The card's `PolkitModel.cardVisible` holds a request's window back while it is `""` or `starting` and less than `HOLD_BACK_MS` (300) has passed since `beginFlow`. A PAM event, `turn` or no companion shows the card at once.

**Tech Stack:** as the main plan (Python 3.14 standard library, `/usr/bin/python3 -I`, QML/JS, pytest + xdist, ruff + basedpyright strict, linux-pam 1.7.2, libfido2 1.17).

**Main plan:** `/mnt/workspace/workspaces/omarchy-auth-prompts/docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md` (v3). Its Global Constraints, Review Focus and conventions apply unchanged. These five tasks go **after Task 16 and before Task 17**. Task 17's automated Steps 1–5 are already on the branch, so in practice they run now, before Task 17's live steps. **16A, 16B and 16C are independent**, 16D needs 16A only, and 16E needs all four and runs last. Each touches its own lines, and the diffs apply with plain `git apply` in any order that keeps 16A before 16D and 16E last. All 12 such orders were checked and give the same tree. Each task's Step 4 gives its count *delta*, with totals.

**Spec:** `docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md` in the C2 worktree, sections "Amendment v2.2: fingerprint", "Amendment v2.3: no show-then-hide flash", "Amendment v2.4: configurable key / fingerprint order", "Amendment v2.5: C3 folded in — optional polkit PIN" and "Amendment v2.6: helper authorization" (binding), and the controller's rulings on this addendum: the fourth shape; a card that appeared stays; `pam_u2f` with any options; the rulings on the red-team review (`.superpowers/c2-plan-review/addendum.md`, answered under "Review answers" below). SDD ledger rulings: `/mnt/workspace/workspaces/omarchy-auth-prompts/.superpowers/sdd/2026-10-06-c2-key-busy-turns/progress.md`. In particular, the waiter does not require "exactly one pam_u2f", and RED evidence may be a collection error (F04).

**Where this runs:** the C2 worktree `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns`, on top of the commit that adds spec v2.6 and this revision (after `397c5fc`). Its code is identical to `a55b9a3`: the commits since change only `machines/omarchy-main.md` and the spec. The diffs below are written against `a55b9a3` and apply to that commit as they are. Every command runs in that worktree's root.

**Omarchy samples:** the tests build `/etc/pam.d/polkit-1` the way Omarchy does (`tests/conftest.py`, Task 16A). They use the heredocs of `/usr/share/omarchy/bin/omarchy-setup-security-fido2` and `omarchy-setup-security-fingerprint` when there is no file yet, and otherwise the scripts' `sed -i '1i …'` edits and the gate inserted before `pam_fprintd`, as migration `1784818437.sh` does. The resulting files:

| sample | built as | lines that ask the user |
|---|---|---|
| `FIDO2_ONLY` | fido2 setup, no file before (this machine's file, byte for byte) | `u2f` |
| `FINGERPRINT_ONLY` | fingerprint setup, no file before | `gate, fprintd` |
| `FINGERPRINT_AND_FIDO2` | fido2 setup, then fingerprint setup | `gate, fprintd, u2f` |
| `FIDO2_AFTER_FINGERPRINT` | fingerprint setup, then fido2 setup (its `sed 1i` puts `pam_u2f` on top) | `u2f, gate, fprintd` |
| `FINGERPRINT_BEFORE_GATE` | `pam_fprintd` on top of the fido2 file, no gate (before the migration) | not a known shape |

**How the code in this addendum was checked:**
- All five tasks were written on a scratch clone of the C2 worktree. Baseline at `a55b9a3`/`f021bc5`: `make gate` clean; `make test` 618 pytest, 176 + 76 model tests, shell all passed.
- 16A, 16B and 16C were each replayed alone on `f021bc5`, 16D on 16A, and 16E on 16A–16D, and `make gate` and `make test` passed with the counts in its Step 4. (This revision replayed them again after the review's changes.)
- Each task's tests (Step 1) were applied alone to the tree without that task, which gave the failures its Step 2 states.
- The five tasks were applied with `git apply` on `f021bc5` in all 12 orders with 16A before 16D and 16E last. Every order gave the same tree, where `make gate` is clean and `make test` passes with 865 pytest, 295 + 86 model tests and the shell tests.
- Counts per task (the totals depend only on which tasks are in):

  | Task | pytest | polkit model | askpass model |
  |---|---|---|---|
  | baseline | 618 | 176 | 76 |
  | 16A | +74 | +0 | +0 |
  | 16B | +15 | +10 | +10 |
  | 16C | +4 | +18 | +0 |
  | 16D (needs 16A) | +83 | +22 | +0 |
  | 16E (needs 16A–16D) | +71 | +69 | +0 |
  | all five | 865 | 295 | 86 |

- The combined suite failed once in a few runs on `tests/test_gate.py::test_waiting_notification_is_critical_with_a_token_and_a_click`, an existing test. Its cause is a detached limit notice racing the test's read of a shared stub log; 16E makes it deterministic (details in 16E). With 16E in, 5 more full runs passed.
- Every block below was then applied in order (diffs with `git apply`, whole files written out) to a fresh clone at `f021bc5`. The result was identical to that tree.
- `qmlformat` accepts both QML files. Nothing live was run.

## Resolved in this addendum (where the spec leaves a choice)

1. **Where our line goes:** directly above the *first* line that asks the user (the gate, `pam_fprintd` or `pam_u2f`), and the known shape must start there. `PamState.planned` is that shape with our lines left out; `PamState.shape` is what `waiter_shape` sees with our line in place. An installed line is right only when the two are equal.
2. **"Lands exactly on pam_unix" is part of the shared rule:** the line after the shape must be an `auth … pam_unix.so` line. This also tightens today's FIDO2-only rule. Every Omarchy file meets it, and the waiter falls back otherwise.
3. **How strictly each part is matched:**
   - The gate must be Omarchy's line field for field (`auth [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed`).
   - `pam_fprintd` must be `auth sufficient`, with any arguments.
   - `pam_u2f` must be `auth sufficient` in a shape (review m3: a `required` or `requisite` pam_u2f is a factor the waiter's skip must never jump over, and turning its PIN on could lock polkit out). Counting `pam_u2f` lines still takes any control.
   - Our line is ours with any N from 1 to 9 (`waiter_skip`). `remove()` takes out every such line, so a line-only uninstall works whatever N it carries. A line that names auth-turn-pam with any other control is still foreign.
4. **Lines outside the shape:** the waiter rule does not count them. This follows the ledger's ruling on the "exactly one pam_u2f" residual. The installer and `may_hide` do count them: the file's gate, `pam_fprintd` and `pam_u2f` lines must be exactly the shape's (`pam_edit.shape_problems`), so nothing asks the user outside what our N skips. `cue` is required only when the shape contains `pam_u2f`.
5. **`talker_first` looks above our line** (or above where the line would go, when it is not installed). It counts `pam_fprintd`, `pam_u2f`, the clamshell gate (a jump above our line could skip it) and includes. The shape's own lines below our line never count.
6. **FIDO2 set up after the reader** (controller ruling): Omarchy's `sed 1i` puts `pam_u2f` above the gate, and that order is a fourth known shape, `fido2+fingerprint` = `[u2f, gate, fprintd]`. Our line goes directly above `pam_u2f` with N=3 and lands on `pam_unix`; the gate's own jump still skips only `pam_fprintd`. The installer, `may_hide` and `--check` accept it, and the tests build it from Omarchy's scripts in that order. Everything else is still refused, including the gate and `pam_fprintd` split by `pam_u2f`, and `pam_u2f` above a `pam_fprintd` that has no gate. FIDO2 set up after `install --system` on a fingerprint file puts `pam_u2f` above our N=2 line: refused until `uninstall --system` and `install --system`.
7. **A reader set up after `install --system`** puts the gate and `pam_fprintd` above our N=1 line:
   - the waiter still matches its FIDO2 shape;
   - the reader runs first, so cards never hide (`talker_first`);
   - `install_problems` says "our line is there but not directly above the clamshell gate, pam_fprintd and pam_u2f";
   - `--check` prints FAIL and a warn.

   The fix is `uninstall --system`, then `install --system`, which puts N=3 on top.
8. **`bio`** is the `bioEnroll` option set to true. `nobioEnroll` (a sensor with no finger enrolled) and `userVerificationMgmtPreview` alone are not `bio`. `uv_retries` is recorded only when it is a number (`uv retries: undefined` gives none). The entry always gets `bio` (false for a key without a sensor) whenever the gate has a reading.
9. **SSH tries line:**
   - On the touch view of a bio key with one key plugged in, the line counts fingerprint tries: "N fingerprint tries left", with "1 fingerprint try left" in the singular. Its level is muted, and warn at 1 or fewer.
   - A PIN prompt keeps the PIN tries line.
   - The waiting view says "Waiting for security key" as before.
10. **polkit card wording for `bio`:** the SSH card's "Scan your finger on the key", with one device only. A custom `security-key-hint` still wins, and `none` stays off. The companion reads `bio` for every message, and a change of `bio` alone is said again. Messages sent before a session exists carry no `bio`; the card treats a missing value as false.
11. **Contact sheet:** three preview cards, since a bio key cannot be tested live here: SSH bio touch with 3 tries, SSH bio last try, and polkit bio key.
12. **Upgrades:** a root-owned `pam_edit.py` from an earlier `install --system` would apply the old rules on a reinstall (the ledger's "upgrades may need two runs"). No real install exists yet, so Task 18's first install uses this code.

13. **What the companion says before it has confirmed (16C):** a new state, `starting`, which `Session.show()` says where it said a provisional `turn` (controller ruling 2 of v2). `turn` keeps its meaning, "shown for good": the card shows it at once. The card holds its window back while it has heard `""` or `starting` and the 0.3 s are not over. It shows at once for a PAM event, for `turn` and for `none` (no companion, or one that exited before confirming). `waiting` and `cancelled` keep it hidden.
14. **Once the card has appeared it stays (controller ruling):** a companion `waiting` that arrives after the 0.3 s hold-back, or after any show, never hides the card again. It stays until the request is answered or cancelled (`closing`). `cardVisible` takes `appeared`, and the card sets `cardAppeared` whenever its window appears (`onDialogVisibleChanged`), and at the end of `beginFlow` when it is up at once without a change signal. Only `beginFlow` resets it; the companion's messages never touch it. A request that is confirmed waiting within 0.3 s (measured ≈ 0.1 s) never shows a card; a later confirmation leaves the card up, and the request keeps waiting behind it (the waiter still holds the key back).
15. **Input guard (16C):** it is still armed in `beginFlow` (400 ms, longer than the 300 ms hold-back) and again when the window appears (`onDialogVisibleChanged`), so the first show is still guarded. The hold-back timer starts in `beginFlow` before the companion is started.
16. **Keeping the tasks independent:**
    - 16A does not touch the companion's docstring.
    - 16C rewrites the rule bullet there in words that hold with or without 16A ("the waiter installed with its PAM lines").
    - 16B puts its `bio` note at the end of that docstring.
    - In the JS model tests, 16C leaves the `vis` helper as it is (a missing `holding` counts as false).
    - 16C changes no line that 16B's hunks use as context.

17. **`pam_u2f` options (controller requirement):** the `pam_u2f` line is recognised with any other options in any order (C3's `pinverification=1`, `debug`, a full module path); only `cue` is required. Tests cover every shape with `pam_u2f` and three such lines, and the order helper moves the line verbatim.
18. **The root helpers (16D, 16E; spec v2.6):**
    - `auth-prompts-apply` is named for v2.5 from the start (16D takes `--order` only; 16E adds `--pin required`), so 16D needs no later rename. Its action is `org.ntw.auth-prompts.apply` (`allow_active` yes).
    - Turning the PIN off is a separate program, `auth-prompts-pin-off` (16E), with no arguments and its own action, `org.ntw.auth-prompts.pin-off` (`auth_admin` everywhere). Its launcher fixes the mode: pkexec matches `exec.path` against the realpath of the program it runs, so which action authorised a run is which program runs. No argument or environment is trusted, and `auth-prompts-apply --pin off` exits 2.
    - Each run holds an exclusive `flock` on the root-only `/var/lib/omarchy-auth-prompts/apply.lock` around read, check, write and re-check. The installer's root step takes the same lock. Every write goes through a temp file of its own (`mkstemp`), a failed restore is reported instead of raised, and only the newest 10 backups are kept. The file is read and written as UTF-8 whatever the locale.
    - `--order` refuses unless the file is one of the two orders: FIDO2-only, fingerprint-only, unknown shapes, our line misplaced or with a wrong N, and a second `pam_u2f` all exit 1 with nothing changed.
    - The file must be a regular file of uid 0, not writable by group or others. Tests pass their own uid through `apply(owner=)`, while `main()` always uses 0 and `/`.
    - Comments and blank lines inside the block stay right after the moved lines.
    - It takes no `--root` option: tests call `apply()` in-process, and the launcher's tests run it as a non-root user, which exits 1 before reading anything.
19. **The policy files (16D, 16E):**
    - One file per action (`/usr/share/polkit-1/actions/<id>.policy`), written from constants in `system_apply`, only while its helper has something to do (`system_apply.wanted_actions`). `apply` needs an order to choose or a PIN to turn on. `pin-off` needs a single `sufficient` `pam_u2f` in a known shape. They are removed otherwise, and on uninstall.
    - `--check` reports each as `ok` with the current order and PIN, `FAIL` when it is missing or different ("until then the polkit plugin ignores the [polkit] settings"), and `warn` when it is there with nothing to do. It also warns on a mismatch with each setting. For the PIN wanted off, it gives the admin command.
    - The helpers themselves are always installed with the waiter files, since they are harmless without their actions.
20. **The plugin (16D, 16E; spec v2.6):**
    - The settings come from `Color.userShellValues` (the user's own `~/.config/omarchy/shell.toml`), never `Color.shellValues`, which merges in the theme's (review M1).
    - It checks 3 s after loading, when a setting changes, and when a request ends. Each check is one probe, `auth-turn pam-settings` (JSON, as the user). That is followed by one step from the pure `PolkitModel.nextAuthStep`, then a new probe, until nothing is left. Each setting is decided on its own: the order first, then the PIN, and neither waits for or blocks the other (review M2).
    - The probe says whether the helper would succeed: its own refusals (`order_problems`, `pin_problems`) on the world-readable file, and its action installed as this release writes it with the helper present. The plugin starts `pkexec` only then, so no unexpected admin card can appear (review M3).
    - It acts once per value (`attempted`): a failure is a critical notification, and the same value is not tried again until the setting changes or the shell restarts.
    - It runs `/usr/bin/pkexec` (with `allow_active` yes no agent is involved) and posts notices with `Quickshell.execDetached(["/usr/bin/omarchy-notification-send", …])`, never through the user's `PATH`. A helper that cannot be started is reported (`onRunningChanged` without `started`). The failure notice names the real command (review m8).
    - It needs the installed launcher (`InstallPaths.authTurn`), so a card loaded from the repo does nothing.
21. **Proposal location:** `docs/proposals/omarchy-pam-profiles.md` in this project (Task 16D Step 4), as the spec names it.

22. **The PIN (16E; spec v2.6):**
    - `required` is exactly the `pinverification=1` option on a `sufficient` `pam_u2f`. A different `pinverification=` value makes `pin_of` None, so the helpers refuse ("change it by hand").
    - **Turning it on** goes through `auth-prompts-apply --pin required`. It is refused, with a notice and no `pkexec`, when the plugged-in key's latest reading of this plug says `noclientPin`. The refusal is said once per plug and reading. It is not recorded as an attempt, and the plugin re-checks every 60 s while it is pending (and at every request end), so a PIN set later is applied (review m4). With no reading, or with two keys, the plugin applies it: pam_u2f then fails on a key without a PIN and PAM falls back to the password.
    - **Turning it off** weakens authentication, so the plugin never does it. A notice gives the admin command, `pkexec /usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off`. That helper also refuses while a credential in the line's authfile was registered with `+pin` (`pamu2fcfg -N`), because pam_u2f then asks for the PIN whatever the line says. It reads the authfile as root (it is 0600 here); the plugin cannot see it, so the helper's refusal is the check (review m7).
    - **Drift:** a PIN that this shell turned on and that is off again (changed by hand, or by any process the user runs) gets a critical notice and is not turned back on silently. The user restarts the shell to apply the setting again (review B1).
23. **Tries at the turn (16E):**
    - The companion reads them only while its claimed helper's waiter is still holding `pam_u2f` back, and before it writes `turn`, so `fido2-token -I` never meets `pam_u2f` on the key. A turn reached before any helper was claimed has no tries line.
    - It reads only when the file has the PIN on (`pin_of(...) == "required"` when the companion starts), and only with one key (`single_device_reading`).
    - The reading also goes into the plug record, so the companion's reading counts as "the latest reading" for the refusal.
    - A failed read never fails the request: the tries are unknown and the failure is logged.
24. **Wrong PIN on polkit (16E):**
    - The card sends `pin-failed` when, after a PIN answer, PAM fails or asks for something that is not a PIN (`pam_u2f` gave up and `pam_unix` asks for the password). It also sends it when PAM shows the fingerprint reader's message: key first with a reader, pam_fprintd runs next. That message comes at once, so the notice is not lost when the finger then succeeds (review m5). pam_u2f's own touch request after a right PIN is not counted.
    - The companion re-reads the tries only in its turn and only with a turn reading as the baseline. A notice follows only for a drop on the same plug.
    - A correct PIN with no touch looks the same to the card, but gives no drop and no notice.
    - The new tries are said again, so the card's line follows.
25. **One helper at a time (16D, 16E):** the plugin runs one probe or one helper at a time (`authProbe`/`authStepProc`). After each step it probes again, so both settings are applied in turn without a loop.
26. **Tests never see the real key's sysfs (16B, review m6):** `keys.devices()` returns nothing while the test flag is set and sysfs is the real `/sys/class/hidraw`, as `watch_paths()` already did for `/dev`. This also covers two older tests that read it.

## Review answers (red-team review of this addendum, `.superpowers/c2-plan-review/addendum.md`; controller rulings binding)

| Finding | Ruling / answer | Where |
|---|---|---|
| **B1** passwordless `--pin off` | Split by security direction (spec v2.6): `org.ntw.auth-prompts.apply` (`allow_active` yes) applies the order and turns the PIN **on** only. `--pin off` exits 2 there. `org.ntw.auth-prompts.pin-off` (`auth_admin` everywhere) is a separate program, `auth-prompts-pin-off`, whose launcher fixes the mode: an exec path per action, no argv or environment trusted. The plugin never runs it, and a notice gives the admin command. Drift (a PIN this shell turned on that is off again) gets a critical notice and is never re-applied silently. | 16D `ACTIONS`, `policy_text`; 16E `auth_apply.parse(mode)`, `bin/auth-prompts-pin-off`, `nextPinStep` |
| **M1** settings from the theme | `Color.userShellValues` only; a wiring test asserts no `Color.shellValues["polkit.auth-order"/"security-key-pin"]` | 16D, 16E QML; `test_the_settings_come_from_the_users_own_file_never_a_theme` |
| **M2** the PIN blocked behind the order | One probe, then the pure `nextAuthStep` (order, then PIN, each on its own), then a new probe after every step, notices included. Model tests cover the FIDO2-only path (the PIN with no order), an order already right, and an order the helper would refuse. | 16D runner; 16E `nextPinStep`; model tests "review ruling 3", "review M2" |
| **M3** unexpected admin card | `auth-turn pam-settings` (as the user) reports `orderReady`/`pinOnReady`/`pinOffReady`: the helper's own refusals on the world-readable file, plus its action installed as this release writes it and its program present. The plugin starts `pkexec` only on "ready". `--check` says the settings are ignored until `install --system`. | 16D `auth_turn_cli.pam_settings`, `system_apply.action_ready`; 16E fields |
| **m1** concurrent runs | `system_apply.locked` (root-only lock) around read, check, write and re-check, in the helpers and the installer's root step; `mkstemp` temp files; the restore inside its own `try` | 16D; `test_parallel_runs…`, `test_the_lock_is_held…`, `test_install_and_uninstall_hold_the_apply_lock`, `test_a_failed_restore_says_so…` |
| **m2** unbounded backups | The newest 10 are kept (`BACKUPS_KEPT`) | 16D `prune_backups`; `test_backups_keep_the_newest_ten` |
| **m3** `pam_u2f` with any control | A shape needs `auth sufficient pam_u2f`; `required`, `requisite` and bracketed controls are unknown shapes | 16A `is_u2f_shape_line`; unknown-shape and waiter tests |
| **m4** a sticky refusal | Not recorded as an attempt; said once per plug and reading; the plugin re-checks every 60 s while it is pending and at every request end | 16E `nextPinStep`, `pinRefusalPending`, QML timer |
| **m5** key first with a reader | `pin-failed` also on the fingerprint reader's message after a PIN answer | 16E `pinAnswerFailed`; model test "review m5" |
| **m6** real sysfs in tests | `keys.devices()` lists nothing under the test flag with the real sysfs | 16B; `test_the_test_flag_never_sees_the_real_sysfs` |
| **m7** `+pin` in the authfile | `auth-prompts-pin-off` reads the line's `authfile=` as root and refuses on `+pin`; documented that the user cannot see it (0600) | 16E `pin_off_problems`; `test_pin_off_refuses_while_a_credential_needs_the_pin_by_itself` |
| **m8** plugin hygiene | `/usr/bin/pkexec`; notices through `Quickshell.execDetached` with `/usr/bin/omarchy-notification-send`; a failed start reported; the notice names `--order …`; UTF-8 explicitly | 16D model and wiring tests; `test_the_file_is_read_and_written_as_utf8…` |

## Effects on the main plan's later tasks

- **Tasks 17 and 18 (live):** nothing changes on this machine. It is FIDO2-only, so our line is still `[success=1 default=ignore]` above `pam_u2f`, byte for byte as before. The `--check` ok line now reads `ok   /etc/pam.d/polkit-1: shape fido2: our line is directly above pam_u2f and skips 1 line to pam_unix`.
- **Task 18 (live), with 16C:** a request that waits must show no card at all. Without 16C, the card shows for a moment and then hides. Expect a card about 0.3 s after a request that does not wait, and a card that has appeared never to vanish before its request ends.
- **Task 18 (live), with 16D:** this machine has no reader, so `pam-settings` says `"order": null`. The order part can only be exercised live where both methods are set up.
- **Task 18 (live), with 16E:** this machine is FIDO2-only, so `install --system` now writes both actions, `apply` (PIN on) and `pin-off`. A live check of `security-key-pin = "required"` needs the user and a key with a PIN set; the wrong-PIN notice on polkit costs a PIN try. Turning it off again shows an admin card (`auth_admin`).
- **Task 19 (docs):** in the README and CLAUDE.md wording, replace "directly above `pam_u2f`" and "exit 0 only skips `pam_u2f`" with "directly above the lines that ask the user (pam_u2f, or the clamshell gate and pam_fprintd with or without pam_u2f); exit 0 skips exactly those". Before `omarchy-remove-security-*` or `omarchy-setup-security-*`, run `install.py uninstall --system`, then `install --system` again. Mention bio keys ("Scan your finger on the key", fingerprint tries). Replace "a card may show for a moment until its helper is claimed" with "a card waits up to 0.3 s before it appears, so a request that waits shows none". Document `[polkit] auth-order` and `security-key-pin` (read from the user's own `shell.toml` only), `auth-turn pam-settings`, the two helpers and their actions (the PIN off needs an administrator), and link the proposal.

---

### Task 16A: the fingerprint reader in the polkit stack: four known shapes, one rule, `success=N`

`waiter_before_u2f` becomes `waiter_shape`. It is still the one rule for the waiter, the installer and `may_hide`, and it now accepts the four known shapes, each followed directly by `pam_unix`, with our N equal to the shape's length. `pam_edit` inserts `waiter_line(N)` above the first line of the planned shape and refuses every other shape. It also counts the lines that ask the user outside the shape, treats any talker, the gate or an include above our line as `talker_first`, and names the shape in `--check`. The tests use Omarchy's real files, simulate the PAM jump to show that a cancel lands exactly on `pam_unix`, and run the waiter on known and unknown shapes.

**Files:**
- Modify: `lib/pam_waiter.py` (`waiter_line`, `waiter_skip`, `GATE`/`GATE_LINE`, `is_u2f_shape_line` (`auth sufficient` only, review m3), `is_gate_line`, `is_fprintd_line`, `is_unix_line`, `SHAPES`, `shape_at`, `waiter_shape`; `decide()` uses it)
- Replace: `lib/pam_edit.py` (whole file below)
- Modify: `lib/system_checks.py` (`may_hide`), `install.py` (`system_check`, docstring), `lib/system_apply.py` (docstring)
- Test (modify): `tests/conftest.py` (Omarchy samples, `U2F_WITH_OPTIONS`, `pam_lands_on`), `tests/test_pam_edit.py`, `tests/test_pam_waiter.py`, `tests/test_install_system.py`

**Interfaces:**
- Consumes: `pam_waiter.pam_fields`, `stack_lines`, `is_u2f_line`, `MARK`, `WAITER` (unchanged); Omarchy's line texts (`omarchy-setup-security-fido2`, `-fingerprint`, migration `1784818437.sh`).
- Produces:
  - `pam_waiter.Shape = Literal["fingerprint+fido2", "fido2+fingerprint", "fingerprint", "fido2"]`
  - `pam_waiter.SHAPES: dict[Shape, tuple[Callable[[str], bool], ...]]` (longest first; N = `len(SHAPES[shape])`)
  - `pam_waiter.waiter_line(skip: int) -> str` (`WAITER_LINE == waiter_line(1)`), `waiter_skip(line) -> int | None`, `is_waiter_line(line) -> bool` (any N 1–9)
  - `pam_waiter.GATE`, `GATE_LINE`, `is_gate_line`, `is_fprintd_line`, `is_unix_line`
  - `pam_waiter.shape_at(lines, start) -> Shape | None`, `pam_waiter.waiter_shape(text) -> Shape | None` (**the** rule; `waiter_before_u2f` is gone)
  - `pam_edit.PamState` gains `shape`, `planned`, `fprintd`, `gate` and loses `adjacent`
  - `pam_edit.SHAPE_TEXT`, `KNOWN`, `shape_problems(state, shape) -> list[str]`, `describe(shape) -> str`
  - `insert`/`remove`/`install_problems`/`after_install_problems`/`after_remove_problems` keep their signatures
  - post-condition text: "our line is not directly above a known shape"
  - test helpers in `tests/conftest.py`: `FIDO2_ONLY`, `FINGERPRINT_ONLY`, `FINGERPRINT_AND_FIDO2`, `FIDO2_AFTER_FINGERPRINT`, `FINGERPRINT_BEFORE_GATE`, `OMARCHY_GATE`/`_FPRINTD`/`_U2F`/`_REST`, `omarchy_setup_fido2(text|None)`, `omarchy_setup_fingerprint(text|None)`, `pam_lands_on(text, line, status) -> module`

- [ ] **Step 1: Write the failing tests**

Modify the four test files. Each block is a unified diff against `a55b9a3`/`f021bc5`; `git apply` takes it as is, with or without 16B and 16C.

```diff
diff --git a/tests/conftest.py b/tests/conftest.py
index 43682ee..c43a2ed 100644
--- a/tests/conftest.py
+++ b/tests/conftest.py
@@ -242,3 +242,68 @@ def run_waiter_child(cfg: object, *, paths: list[Path] | None = None, launcher:
                           capture_output=True, timeout=timeout, check=False,
                           env=None if env is None else {**os.environ, **env})
     return done.returncode
+
+
+# ---- /etc/pam.d/polkit-1 as Omarchy writes it (spec v2.2) ------------------------------------
+# Built the way /usr/share/omarchy/bin/omarchy-setup-security-fido2 and -fingerprint (and migration
+# 1784818437.sh) build it: a fresh file from the script's heredoc when there is none, else its sed
+# edits on the file that is there, in the order the user ran them.
+OMARCHY_GATE = "auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed"
+OMARCHY_FPRINTD = "auth      sufficient pam_fprintd.so"
+OMARCHY_U2F = "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2"
+# C3's optional polkit PIN, and the same options in other orders and spacing: only `cue` is required.
+U2F_WITH_OPTIONS = (
+    "auth      sufficient pam_u2f.so cue pinverification=1 authfile=/etc/fido2/fido2",
+    "auth sufficient pam_u2f.so authfile=/etc/fido2/fido2 pinverification=1 cue",
+    "auth\tsufficient\t/usr/lib/security/pam_u2f.so  debug cue  pinverification=1  authfile=/etc/fido2/fido2",
+)
+OMARCHY_REST = ("auth      required pam_unix.so\n\naccount   required pam_unix.so\npassword  required pam_unix.so\n"
+                "session   required pam_unix.so\n")
+
+
+def omarchy_setup_fido2(text: str | None) -> str:
+    """setup_pam_config of omarchy-setup-security-fido2 (polkit part): `sed -i '1i <u2f>'`."""
+    if text is None:
+        return f"{OMARCHY_U2F}\n{OMARCHY_REST}"
+    return text if "pam_u2f.so" in text else f"{OMARCHY_U2F}\n{text}"
+
+
+def omarchy_setup_fingerprint(text: str | None) -> str:
+    """setup_pam_config of omarchy-setup-security-fingerprint (polkit part): `sed -i '1i <fprintd>'`,
+    then the gate inserted before every pam_fprintd line (as the migration does for old setups)."""
+    if text is None:
+        return f"{OMARCHY_GATE}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}"
+    if "pam_fprintd.so" not in text:
+        text = f"{OMARCHY_FPRINTD}\n{text}"
+    if "omarchy-hw-laptop-closed" not in text:
+        text = "".join(f"{OMARCHY_GATE}\n{line}" if "pam_fprintd.so" in line else line
+                       for line in text.splitlines(keepends=True))
+    return text
+
+
+FIDO2_ONLY = omarchy_setup_fido2(None)
+FINGERPRINT_ONLY = omarchy_setup_fingerprint(None)
+FINGERPRINT_AND_FIDO2 = omarchy_setup_fingerprint(FIDO2_ONLY)          # FIDO2 first, then the reader
+# The other order puts pam_u2f above the gate: a known shape of its own ("fido2+fingerprint").
+FIDO2_AFTER_FINGERPRINT = omarchy_setup_fido2(FINGERPRINT_ONLY)
+# A fingerprint setup from before the migration added the gate: pam_fprintd alone on top.
+FINGERPRINT_BEFORE_GATE = f"{OMARCHY_FPRINTD}\n{FIDO2_ONLY}"
+
+
+def pam_lands_on(text: str, line: str, status: int) -> str:
+    """Linux-PAM's next stack entry after `line` (blank and comment lines are not entries): its
+    `[success=N default=ignore]` jumps over the next N entries when the module returns PAM_SUCCESS
+    (pam_exec: exit 0), and `default=ignore` goes on to the next one for anything else. The module
+    of the entry it lands on."""
+    import re
+
+    import pam_waiter
+
+    lines = pam_waiter.stack_lines(text)
+    fields = pam_waiter.pam_fields(line)
+    assert fields is not None
+    jump = re.fullmatch(r"\[success=(\d+) default=ignore\]", fields[1])
+    assert jump is not None
+    landing = pam_waiter.pam_fields(lines[lines.index(line) + 1 + (int(jump[1]) if status == 0 else 0)])
+    assert landing is not None
+    return landing[2]
```

```diff
diff --git a/tests/test_pam_edit.py b/tests/test_pam_edit.py
index 694f025..2fd191b 100644
--- a/tests/test_pam_edit.py
+++ b/tests/test_pam_edit.py
@@ -1,4 +1,4 @@
-"""pam_edit and system_checks: preconditions, insert above pam_u2f, line-only removal, may_hide."""
+"""pam_edit and system_checks: preconditions, insert above a known shape, line-only removal, may_hide."""
 
 from __future__ import annotations
 
@@ -9,32 +9,130 @@ import pam_edit
 import pam_waiter
 import pytest
 import system_checks
-from conftest import systemctl_stub
-from pam_waiter import WAITER_LINE
+from conftest import (
+    FIDO2_AFTER_FINGERPRINT,
+    FIDO2_ONLY,
+    FINGERPRINT_AND_FIDO2,
+    FINGERPRINT_BEFORE_GATE,
+    FINGERPRINT_ONLY,
+    OMARCHY_FPRINTD,
+    OMARCHY_GATE,
+    OMARCHY_REST,
+    OMARCHY_U2F,
+    U2F_WITH_OPTIONS,
+    omarchy_setup_fido2,
+    omarchy_setup_fingerprint,
+    pam_lands_on,
+    systemctl_stub,
+)
+from pam_waiter import WAITER_LINE, waiter_line
 
 if TYPE_CHECKING:
     from pathlib import Path
 
     from conftest import FakeSystem
 
-TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
-         "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")
-# What omarchy-setup-security-fingerprint puts on top (the clamshell gate, then pam_fprintd).
-FINGERPRINT = ("auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed\n"
-               "auth      sufficient pam_fprintd.so\n" + TOWER)
+TOWER = FIDO2_ONLY                       # this machine's file
+FINGERPRINT = FINGERPRINT_AND_FIDO2
+OMARCHY = [("fido2", FIDO2_ONLY, 1, "pam_u2f.so"), ("fingerprint", FINGERPRINT_ONLY, 2, "pam_exec.so"),
+           ("fingerprint+fido2", FINGERPRINT_AND_FIDO2, 3, "pam_exec.so"),
+           ("fido2+fingerprint", FIDO2_AFTER_FINGERPRINT, 3, "pam_u2f.so")]
 
 
-def test_insert_directly_above_pam_u2f_and_remove_only_our_line() -> None:
-    for original in (TOWER, FINGERPRINT):
-        assert pam_edit.install_problems(pam_edit.analyse(original)) == []
-        new = pam_edit.insert(original)
-        assert new.count(WAITER_LINE) == 1
-        assert new.index(WAITER_LINE) < new.index("pam_u2f.so")
-        assert pam_edit.after_install_problems(new) == []
-        assert pam_edit.insert(new) == new                       # already there: unchanged
-        assert pam_edit.install_problems(pam_edit.analyse(new)) == []
-        assert pam_edit.remove(new) == original
-        assert pam_edit.after_remove_problems(original) == []
+@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
+def test_insert_above_each_known_shape_and_remove_only_our_line(shape: str, original: str, n: int) -> None:
+    state = pam_edit.analyse(original)
+    assert (state.planned, state.shape, pam_edit.install_problems(state)) == (shape, None, [])
+    new = pam_edit.insert(original)
+    assert new == f"{waiter_line(n)}\n{original}"               # first: above the gate when there is one
+    assert pam_edit.analyse(new).shape == shape
+    assert pam_edit.after_install_problems(new) == []
+    assert pam_edit.insert(new) == new                           # already there: unchanged
+    assert pam_edit.install_problems(pam_edit.analyse(new)) == []
+    assert pam_edit.remove(new) == original
+    assert pam_edit.after_remove_problems(original) == []
+
+
+@pytest.mark.parametrize("u2f", U2F_WITH_OPTIONS)
+@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY if o[0] != "fingerprint"])
+def test_pam_u2f_with_more_options_in_any_order_is_the_same_shape(
+        shape: str, original: str, n: int, u2f: str, fake: FakeSystem, tmp_path: Path,
+        monkeypatch: pytest.MonkeyPatch) -> None:
+    """C3's `pinverification=1` (and any other option, in any order): only `cue` is required."""
+    text = original.replace(OMARCHY_U2F, u2f)
+    state = pam_edit.analyse(text)
+    assert (state.planned, state.cue, pam_edit.install_problems(state)) == (shape, True, [])
+    new = pam_edit.insert(text)
+    assert new == f"{waiter_line(n)}\n{text}"
+    assert pam_waiter.waiter_shape(new) == shape
+    assert pam_edit.after_install_problems(new) == []
+    assert pam_lands_on(new, waiter_line(n), 0) == "pam_unix.so"
+    assert pam_edit.remove(new) == text
+    systemctl_stub(tmp_path, monkeypatch)
+    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
+    assert system_checks.may_hide(new, pacman(tmp_path, "0.3.1-1.1"), pid) == (True, "")
+    no_cue = text.replace(" cue", "")
+    assert any(p.startswith("the pam_u2f line has no `cue`") for p in pam_edit.install_problems(pam_edit.analyse(no_cue)))
+
+
+@pytest.mark.parametrize(("shape", "original", "n", "first"), OMARCHY)
+def test_a_cancelled_request_lands_on_pam_unix_and_a_turn_runs_the_shape(shape: str, original: str, n: int,
+                                                                        first: str) -> None:
+    """Spec v2.2: our exit 0 skips every module that asks the user, exactly; exit 1 goes on to them."""
+    new = pam_edit.insert(original)
+    ours = waiter_line(n)
+    assert pam_lands_on(new, ours, 0) == "pam_unix.so"
+    assert pam_lands_on(new, ours, 1) == first
+    if shape != "fido2":                                         # the gate's own jump (lid shut) still
+        after_reader = "pam_u2f.so" if shape == "fingerprint+fido2" else "pam_unix.so"   # skips only the reader
+        assert pam_lands_on(new, OMARCHY_GATE, 0) == after_reader
+        assert pam_lands_on(new, OMARCHY_GATE, 1) == "pam_fprintd.so"
+
+
+UNKNOWN = {
+    "pam_u2f above pam_fprintd without its gate": f"{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
+    "the gate and pam_fprintd split by pam_u2f": f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
+    "pam_u2f above the gate, nothing after the gate": f"{OMARCHY_U2F}\n{OMARCHY_GATE}\n{OMARCHY_REST}",
+    "pam_fprintd without its gate (before the migration)": FINGERPRINT_BEFORE_GATE,
+    "the gate without pam_fprintd": f"{OMARCHY_GATE}\n{OMARCHY_REST}",
+    "a module between pam_fprintd and pam_u2f": FINGERPRINT_AND_FIDO2.replace(
+        "auth      sufficient pam_u2f", "auth      optional pam_env.so\nauth      sufficient pam_u2f"),
+    "a module between the gate and pam_fprintd": FINGERPRINT_ONLY.replace(
+        "auth      sufficient pam_fprintd", "auth      optional pam_env.so\nauth      sufficient pam_fprintd"),
+    "an include between the shape and pam_unix": FIDO2_ONLY.replace(
+        "auth      required pam_unix", "@include common-auth\nauth      required pam_unix"),
+    "a module between the shape and pam_unix": FINGERPRINT_ONLY.replace(
+        "auth      required pam_unix", "auth      optional pam_faildelay.so\nauth      required pam_unix"),
+    "pam_fprintd required, not sufficient": FINGERPRINT_ONLY.replace("sufficient pam_fprintd", "required pam_fprintd"),
+    "an edited gate": FINGERPRINT_ONLY.replace("quiet /usr/bin/omarchy", "/usr/bin/omarchy"),
+    "no pam_unix after pam_u2f": "auth      sufficient pam_u2f.so cue\nauth      required pam_deny.so\n",
+    "pam_u2f required (a factor the skip must not jump)": FIDO2_ONLY.replace("sufficient pam_u2f", "required pam_u2f"),
+    "pam_u2f requisite, with the reader": FINGERPRINT_AND_FIDO2.replace("sufficient pam_u2f", "requisite pam_u2f"),
+    "pam_u2f [success=done default=die]": FIDO2_AFTER_FINGERPRINT.replace("sufficient pam_u2f", "[success=done default=die] pam_u2f"),
+    "two pam_u2f lines in a row": f"auth      sufficient pam_u2f.so cue\n{FIDO2_ONLY}",
+}
+
+
+@pytest.mark.parametrize("text", UNKNOWN.values(), ids=UNKNOWN.keys())
+def test_every_unknown_shape_is_refused_and_never_matches_the_waiter(text: str) -> None:
+    state = pam_edit.analyse(text)
+    assert state.planned is None
+    assert any(p.startswith("the lines that ask the user are not a known shape") for p in pam_edit.install_problems(state))
+    assert pam_edit.insert(text) == text
+    for n in (1, 2, 3, 4):                                       # our line on top, whatever its N
+        on_top = f"{waiter_line(n)}\n{text}"
+        assert pam_waiter.waiter_shape(on_top) is None
+        assert "our line is not directly above a known shape" in pam_edit.after_install_problems(on_top)
+
+
+@pytest.mark.parametrize(("shape", "original", "n"), [o[:3] for o in OMARCHY])
+def test_a_different_n_is_not_our_shape(shape: str, original: str, n: int) -> None:
+    for wrong in {1, 2, 3, 9} - {n}:
+        text = f"{waiter_line(wrong)}\n{original}"
+        state = pam_edit.analyse(text)
+        assert (state.shape, state.planned, state.ours) == (None, shape, 1)
+        assert any(p.startswith("our line is there but not directly above") for p in pam_edit.install_problems(state))
+        assert pam_edit.remove(text) == original                 # uninstall takes out any N of ours
 
 
 def test_removal_keeps_later_omarchy_edits() -> None:
@@ -44,10 +142,15 @@ def test_removal_keeps_later_omarchy_edits() -> None:
 
 
 @pytest.mark.parametrize(("text", "problem"), [
-    ("auth required pam_unix.so\n", "expected exactly one pam_u2f auth line, found 0"),
+    ("auth required pam_unix.so\n", "the lines that ask the user are not a known shape (found 0 pam_u2f, 0 pam_fprintd"),
     (TOWER.replace("pam_u2f.so cue", "pam_u2f.so"), "the pam_u2f line has no `cue`"),
     ("auth sufficient pam_u2f.so cue\nauth sufficient pam_u2f.so cue\nauth required pam_unix.so\n",
-     "expected exactly one pam_u2f auth line, found 2"),
+     "the lines that ask the user are not a known shape (found 2 pam_u2f"),
+    (TOWER + "auth sufficient pam_u2f.so cue\n", "expected exactly one pam_u2f auth line, found 2"),
+    (FINGERPRINT_ONLY + "auth sufficient pam_u2f.so cue\n", "expected no pam_u2f auth line, found 1"),
+    (FINGERPRINT_ONLY + "auth sufficient pam_fprintd.so\n", "expected exactly one pam_fprintd auth line, found 2"),
+    (TOWER + OMARCHY_GATE + "\n", "expected no clamshell gate auth line, found 1"),
+    ("auth sufficient pam_u2f.so cue\n", "the lines that ask the user are not a known shape"),
     ("auth sufficient pam_u2f.so cue\n", "no pam_unix auth line"),
     (TOWER.replace("auth      sufficient", f"{WAITER_LINE.replace('quiet_log ', '')}\nauth      sufficient"),
      "a line naming auth-turn-pam that is not exactly ours"),
@@ -59,7 +162,7 @@ def test_install_preconditions(text: str, problem: str) -> None:
 
 def test_post_conditions() -> None:
     assert pam_edit.after_install_problems("") == ["the file is empty", "pam_unix is missing",
-                                                   "our line is not directly above pam_u2f"]
+                                                   "our line is not directly above a known shape"]
     assert pam_edit.after_remove_problems(pam_edit.insert(TOWER)) == ["a line of ours is still there"]
 
 
@@ -131,8 +234,13 @@ def test_may_hide(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPa
     installed = pam_edit.insert(TOWER)
     assert system_checks.may_hide(installed, local, pid) == (True, "")
     assert system_checks.may_hide(TOWER, local, pid) == (False, "the PAM waiter is not installed")
-    assert system_checks.may_hide(installed.replace(" cue", ""), local, pid) == (False, "pam_u2f has no cue")
-    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT), local, pid)[1].startswith("a module that talks")
+    hide, why = system_checks.may_hide(installed.replace(" cue", ""), local, pid)
+    assert (hide, why.startswith("the pam_u2f line has no `cue`")) == (False, True)
+    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT_ONLY), local, pid) == (True, "")   # no key: no cue
+    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT_AND_FIDO2), local, pid) == (True, "")
+    assert system_checks.may_hide(pam_edit.insert(FIDO2_AFTER_FINGERPRINT), local, pid) == (True, "")
+    extra = pam_edit.insert(FINGERPRINT_ONLY) + "auth sufficient pam_u2f.so cue\n"   # asks outside our skip
+    assert system_checks.may_hide(extra, local, pid) == (False, "expected no pam_u2f auth line, found 1")
     pacman(tmp_path, "0.3.2-1")
     assert system_checks.may_hide(installed, local, pid) == (False, "Quickshell 0.3.2-1 is not the patched build")
 
@@ -159,11 +267,41 @@ def test_may_hide_reads_the_test_files(tmp_path: Path, monkeypatch: pytest.Monke
     assert system_checks.may_hide() == (True, "")
 
 
-def test_talking_modules_before_the_key() -> None:
-    assert pam_edit.analyse(pam_edit.insert(FINGERPRINT)).talker_first
-    assert not pam_edit.analyse(pam_edit.insert(TOWER)).talker_first
+def test_talking_modules_before_our_line() -> None:
+    for _, original, _, _ in OMARCHY:
+        assert not pam_edit.analyse(pam_edit.insert(original)).talker_first   # below our line: part of the shape
     after = pam_edit.insert(TOWER).replace("auth      required pam_unix.so", "auth sufficient pam_fprintd.so\nauth      required pam_unix.so")
     assert not pam_edit.analyse(after).talker_first             # after the key: it does not matter
+    above = "auth      sufficient pam_u2f.so cue\n" + pam_edit.insert(FINGERPRINT_ONLY)
+    assert pam_edit.analyse(above).talker_first                 # a key prompt above our line
+
+
+def test_fido2_set_up_after_install_system_on_the_reader() -> None:
+    """omarchy-setup-security-fido2 after our install on a fingerprint file: pam_u2f lands above our
+    N=2 line. Refused until uninstall + install puts N=3 above pam_u2f."""
+    later = omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY))
+    state = pam_edit.analyse(later)
+    assert (state.shape, state.planned, state.talker_first) == ("fingerprint", "fido2+fingerprint", True)
+    assert any(p.startswith("our line is there but not directly above pam_u2f, the clamshell gate and pam_fprintd")
+               for p in pam_edit.install_problems(state))
+    assert pam_edit.insert(pam_edit.remove(later)) == f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}"
+
+
+def test_the_reader_set_up_after_install_system(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
+    """omarchy-setup-security-fingerprint after our install: the gate and pam_fprintd land above our
+    line. The waiter still skips pam_u2f alone (its shape), but the reader runs first: the card never
+    hides, the installer and --check say to install again, and uninstall + install puts ours on top."""
+    later = omarchy_setup_fingerprint(pam_edit.insert(FIDO2_ONLY))
+    state = pam_edit.analyse(later)
+    assert (state.shape, state.planned, state.talker_first) == ("fido2", "fingerprint+fido2", True)
+    assert any(p.startswith("our line is there but not directly above the clamshell gate, pam_fprintd and pam_u2f")
+               for p in pam_edit.install_problems(state))
+    assert pam_edit.after_install_problems(later) == ["our line is not directly above a known shape"]
+    systemctl_stub(tmp_path, monkeypatch)
+    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
+    assert system_checks.may_hide(later, pacman(tmp_path, "0.3.1-1.1"), pid)[0] is False
+    again = pam_edit.insert(pam_edit.remove(later))
+    assert again == f"{waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}"
 
 
 def test_helper_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
@@ -187,18 +325,23 @@ def test_a_line_pam_cannot_parse_between_ours_and_pam_u2f_breaks_adjacency(betwe
     either; it must not be skipped as if it were not there."""
     text = TOWER.replace("auth      sufficient", f"{WAITER_LINE}\n{between}\nauth      sufficient")
     state = pam_edit.analyse(text)
-    assert not state.adjacent
+    assert state.shape is None
     assert any(p.startswith("our line is there but not directly above") for p in pam_edit.install_problems(state))
-    assert pam_edit.after_install_problems(text) == ["our line is not directly above pam_u2f"]
+    assert pam_edit.after_install_problems(text) == ["our line is not directly above a known shape"]
     # comments and blank lines between them are still fine
     quiet = TOWER.replace("auth      sufficient", f"{WAITER_LINE}\n# note\n\nauth      sufficient")
-    assert pam_edit.analyse(quiet).adjacent
+    assert pam_edit.analyse(quiet).shape == "fido2"
 
 
-SHAPES = [
+SAMPLES = [
     TOWER,
     pam_edit.insert(TOWER),
     pam_edit.insert(FINGERPRINT),
+    pam_edit.insert(FINGERPRINT_ONLY),
+    pam_edit.insert(FINGERPRINT_ONLY).replace("auth      sufficient pam_fprintd", "# c\n\nauth      sufficient pam_fprintd"),
+    f"{waiter_line(3)}\n{FINGERPRINT_ONLY}",
+    f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}",
+    omarchy_setup_fingerprint(pam_edit.insert(FIDO2_ONLY)),
     pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "# c\n\nauth      sufficient pam_u2f"),
     pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "@include x\nauth      sufficient pam_u2f"),
     pam_edit.insert(TOWER).replace("auth      sufficient pam_u2f", "auth include\nauth      sufficient pam_u2f"),
@@ -208,10 +351,10 @@ SHAPES = [
 ]
 
 
-@pytest.mark.parametrize("text", SHAPES)
-def test_one_adjacency_rule_for_the_installer_and_the_waiter(text: str) -> None:
+@pytest.mark.parametrize("text", SAMPLES)
+def test_one_shape_rule_for_the_installer_and_the_waiter(text: str) -> None:
     """The final review's I2: the root waiter (installed copy) and the installer use one function."""
-    assert pam_edit.analyse(text).adjacent is pam_waiter.waiter_before_u2f(text)
+    assert pam_edit.analyse(text).shape == pam_waiter.waiter_shape(text)
 
 
 def test_two_copies_of_our_line_are_not_adjacent_and_never_hide(fake: FakeSystem, tmp_path: Path,
@@ -220,9 +363,9 @@ def test_two_copies_of_our_line_are_not_adjacent_and_never_hide(fake: FakeSystem
     local = pacman(tmp_path, "0.3.1-1.1")
     pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
     twice = f"{WAITER_LINE}\n" + pam_edit.insert(TOWER)
-    assert not pam_edit.analyse(twice).adjacent
+    assert pam_edit.analyse(twice).shape is None
     assert system_checks.may_hide(twice, local, pid) == (False, "the PAM waiter is not installed")
-    assert pam_edit.after_install_problems(twice) == ["our line is not directly above pam_u2f"]
+    assert pam_edit.after_install_problems(twice) == ["our line is not directly above a known shape"]
 
 
 @pytest.mark.parametrize("above", ["auth      include   system-auth", "auth      substack  system-auth",
```

```diff
diff --git a/tests/test_pam_waiter.py b/tests/test_pam_waiter.py
index ad9a11a..77fd1f6 100644
--- a/tests/test_pam_waiter.py
+++ b/tests/test_pam_waiter.py
@@ -20,7 +20,17 @@ from typing import TYPE_CHECKING
 
 import pam_waiter as w
 import pytest
-from conftest import SYSLOG_TRAP_EXIT, run_waiter_child, waiter_child_argv
+from conftest import (
+    FIDO2_AFTER_FINGERPRINT,
+    FINGERPRINT_AND_FIDO2,
+    FINGERPRINT_BEFORE_GATE,
+    FINGERPRINT_ONLY,
+    OMARCHY_U2F,
+    SYSLOG_TRAP_EXIT,
+    U2F_WITH_OPTIONS,
+    run_waiter_child,
+    waiter_child_argv,
+)
 
 if TYPE_CHECKING:
     from collections.abc import Generator, Iterator
@@ -85,24 +95,61 @@ def test_parse_helper_unit(text: str, unit: w.HelperUnit | None) -> None:
     assert w.parse_helper_unit(text) == unit
 
 
-@pytest.mark.parametrize(("pam", "ok"), [
-    (PAM_OK, True),
-    (PAM_OK.replace("auth      sufficient pam_u2f.so", "# a comment\nauth      sufficient pam_u2f.so"), True),
-    (PAM_OK.replace("sufficient pam_u2f.so", "sufficient pam_fprintd.so"), False),    # fido2 removed
-    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth optional pam_exec.so /x"), False),  # a line between
-    ("auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n", False),           # not installed
-    (PAM_OK.replace("quiet_log ", ""), False),                                         # not exactly ours
+@pytest.mark.parametrize(("pam", "shape"), [
+    (PAM_OK, "fido2"),
+    (PAM_OK.replace("auth      sufficient pam_u2f.so", "# a comment\nauth      sufficient pam_u2f.so"), "fido2"),
+    (PAM_OK.replace("sufficient pam_u2f.so", "sufficient pam_fprintd.so"), None),     # fido2 removed
+    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth optional pam_exec.so /x"), None),  # a line between
+    ("auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n", None),            # not installed
+    (PAM_OK.replace("quiet_log ", ""), None),                                          # not exactly ours
     # the final review's I2: one rule with pam_edit (PAM acts on lines pam_fields cannot parse)
-    (PAM_OK.replace("auth      sufficient pam_u2f.so", "\n  # c\n\nauth      sufficient pam_u2f.so"), True),
-    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include common-auth"), False),   # @include between
-    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include"), False),               # a bare @include
-    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth include"), False),           # a truncated rule
-    (f"{w.WAITER_LINE}\n{PAM_OK}", False),                                               # two copies of ours
-    (PAM_OK + w.WAITER_LINE + "\n", False),                                              # a second copy elsewhere
-    (PAM_OK + w.WAITER_LINE.replace("quiet_log ", "") + "\n", False),                    # an edited copy elsewhere
+    (PAM_OK.replace("auth      sufficient pam_u2f.so", "\n  # c\n\nauth      sufficient pam_u2f.so"), "fido2"),
+    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include common-auth"), None),    # @include between
+    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\n@include"), None),                # a bare @include
+    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth include"), None),            # a truncated rule
+    (f"{w.WAITER_LINE}\n{PAM_OK}", None),                                                # two copies of ours
+    (PAM_OK + w.WAITER_LINE + "\n", None),                                               # a second copy elsewhere
+    (PAM_OK + w.WAITER_LINE.replace("quiet_log ", "") + "\n", None),                     # an edited copy elsewhere
+    # spec v2.2: the fingerprint shapes, N = the shape's length, pam_unix right after
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_ONLY}", "fingerprint"),
+    (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}", "fingerprint+fido2"),
+    (f"{w.waiter_line(1)}\n{FINGERPRINT_ONLY}", None),                                   # N too small
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_AND_FIDO2}", None),                              # would land on pam_u2f
+    (f"{w.waiter_line(3)}\n{FINGERPRINT_ONLY}", None),                                   # would skip pam_unix
+    (f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}", "fido2+fingerprint"),             # FIDO2 after the reader
+    (f"{w.waiter_line(1)}\n{FIDO2_AFTER_FINGERPRINT}", None),                            # would land on the gate
+    (f"{w.waiter_line(2)}\n{FIDO2_AFTER_FINGERPRINT}", None),                            # would land on pam_fprintd
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_BEFORE_GATE}", None),                            # no gate
+    (PAM_OK.replace("auth      required pam_unix.so", "auth      required pam_deny.so"), None),   # no pam_unix after
+    (PAM_OK.replace("sufficient pam_u2f", "required pam_u2f"), None),                  # a required factor
+    (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2.replace('sufficient pam_u2f', 'requisite pam_u2f')}", None),
 ])
-def test_waiter_before_u2f(pam: str, ok: bool) -> None:
-    assert w.waiter_before_u2f(pam) is ok
+def test_waiter_shape(pam: str, shape: str | None) -> None:
+    assert w.waiter_shape(pam) == shape
+
+
+def test_our_line_and_its_n() -> None:
+    assert w.waiter_line(1) == w.WAITER_LINE
+    assert [w.waiter_skip(w.waiter_line(n)) for n in (1, 2, 3)] == [1, 2, 3]
+    assert w.waiter_skip(w.waiter_line(1).replace("quiet_log ", "")) is None
+    assert w.waiter_skip(w.waiter_line(2).replace("default=ignore", "default=die")) is None
+    assert w.waiter_skip("auth sufficient pam_u2f.so cue") is None
+
+
+@pytest.mark.parametrize(("pam", "status"), [
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_ONLY}", 0),                 # a known shape: the cancel skips it
+    (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2}", 0),
+    (f"{w.waiter_line(3)}\n{FINGERPRINT_AND_FIDO2.replace(OMARCHY_U2F, U2F_WITH_OPTIONS[0])}", 0),   # C3's PIN
+    (f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT.replace(OMARCHY_U2F, U2F_WITH_OPTIONS[1])}", 0),
+    (f"{w.waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}", 0),
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_BEFORE_GATE}", 1),          # unknown: the stack runs as without us
+    (f"{w.waiter_line(1)}\n{FIDO2_AFTER_FINGERPRINT}", 1),
+    (f"{w.waiter_line(2)}\n{FINGERPRINT_AND_FIDO2}", 1),            # a different N
+])
+def test_a_cancelled_request_skips_only_a_known_shape(fake: FakeSystem, tmp_path: Path, pam: str, status: int) -> None:
+    cfg = setup(fake, tmp_path, pam=pam)
+    entry(cfg, cancelled=True)
+    assert run_waiter(cfg) == status
 
 
 @pytest.mark.parametrize("between", ["@include common-auth", "auth include"])
@@ -384,7 +431,7 @@ def test_no_test_executes_the_waiter_entry_point_directly() -> None:
 
 def test_a_waiter_run_that_would_log_fails_the_test(fake: FakeSystem, tmp_path: Path) -> None:
     """The harness's syslog trap: a run with logging on that reaches _log exits 99, never 0 or 1."""
-    cfg = setup(fake, tmp_path, pam="")                          # "pam_u2f is not right after our line"
+    cfg = setup(fake, tmp_path, pam="")                          # "the lines below ours are not a known shape"
     assert run_waiter(replace(cfg, log=True)) == SYSLOG_TRAP_EXIT
     assert run_waiter(cfg) == 1                                  # the same run with logging off
 
```

```diff
diff --git a/tests/test_install_system.py b/tests/test_install_system.py
index 39ebca7..e156f9d 100644
--- a/tests/test_install_system.py
+++ b/tests/test_install_system.py
@@ -16,8 +16,17 @@ from typing import TYPE_CHECKING, Any, override
 import pam_edit
 import pytest
 import system_apply
-from conftest import run_waiter_child, systemctl_stub
-from pam_waiter import WAITER_LINE, Config
+from conftest import (
+    FIDO2_AFTER_FINGERPRINT,
+    FIDO2_ONLY,
+    FINGERPRINT_AND_FIDO2,
+    FINGERPRINT_BEFORE_GATE,
+    FINGERPRINT_ONLY,
+    omarchy_setup_fingerprint,
+    run_waiter_child,
+    systemctl_stub,
+)
+from pam_waiter import WAITER_LINE, Config, waiter_line
 
 import install
 
@@ -25,6 +34,8 @@ if TYPE_CHECKING:
     from collections.abc import Callable, Generator, Iterator
     from pathlib import Path
 
+    from pam_waiter import Shape
+
 TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
          "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")
 
@@ -110,7 +121,7 @@ def test_refuses_without_the_user_side(system: Sys) -> None:
     ("sandbox", "polkit helper unit: ProtectHome=yes"),
     ("setuid", "the polkit helper is setuid"),
     ("socket", "polkit-agent-helper.socket is not active"),
-    ("two-u2f", "expected exactly one pam_u2f auth line, found 2"),
+    ("two-u2f", "not a known shape \\(found 2 pam_u2f"),
     ("no-cue", "has no `cue`"),
 ])
 def test_preconditions(user_side: Sys, damage: str, message: str) -> None:
@@ -181,7 +192,7 @@ def test_install_check_reinstall_and_uninstall(user_side: Sys) -> None:
     assert oct(waiter.stat().st_mode & 0o777) == "0o755"
     assert oct((user_side.target / "lib/pam_waiter.py").stat().st_mode & 0o777) == "0o644"
     assert (user_side.target / "lib/fido_locks.py").is_file()
-    assert "ok   /etc/pam.d/polkit-1: our line is directly above pam_u2f (with cue)" in out.lines
+    assert "ok   /etc/pam.d/polkit-1: shape fido2: our line is directly above pam_u2f and skips 1 line to pam_unix" in out.lines
     install.system_install(home=user_side.home, out=Out())       # again: one line, not two
     assert user_side.pam.read_text().count(WAITER_LINE) == 1
     omarchy = "auth      sufficient pam_fprintd.so\n" + user_side.pam.read_text()   # a later Omarchy edit
@@ -191,6 +202,47 @@ def test_install_check_reinstall_and_uninstall(user_side: Sys) -> None:
     assert not user_side.target.exists()
 
 
+@pytest.mark.parametrize(("original", "shape", "n"), [(FINGERPRINT_ONLY, "fingerprint", 2),
+                                                     (FINGERPRINT_AND_FIDO2, "fingerprint+fido2", 3),
+                                                     (FIDO2_AFTER_FINGERPRINT, "fido2+fingerprint", 3)])
+def test_install_check_and_uninstall_with_the_fingerprint_reader(user_side: Sys, original: str, shape: Shape,
+                                                                 n: int) -> None:
+    """Spec v2.2: Omarchy's fingerprint files; our line goes first, above the gate or pam_u2f."""
+    user_side.pam.write_text(original)
+    out = Out()
+    install.system_install(home=user_side.home, dry_run=True, out=out)
+    assert f"  +{waiter_line(n)}" in out.lines
+    assert user_side.pam.read_text() == original
+    out = Out()
+    install.system_install(home=user_side.home, out=out)
+    assert user_side.pam.read_text() == f"{waiter_line(n)}\n{original}"
+    assert f"ok   /etc/pam.d/polkit-1: {pam_edit.describe(shape)}" in out.lines   # --check names the shape
+    install.system_uninstall(home=user_side.home, out=Out())
+    assert user_side.pam.read_text() == original
+    assert not user_side.target.exists()
+
+
+def test_refuses_an_unknown_shape_here_and_in_the_root_step(user_side: Sys) -> None:
+    user_side.pam.write_text(FINGERPRINT_BEFORE_GATE)            # pam_fprintd without its gate
+    with pytest.raises(install.InstallError, match="not a known shape"):
+        install.system_install(home=user_side.home, out=Out())
+    release = install.active_release(install.Layout(user_side.home))
+    assert release is not None
+    assert system_apply.main(["install", "--release", str(release), "--root", str(user_side.root)]) == 1
+    assert user_side.pam.read_text() == FINGERPRINT_BEFORE_GATE
+    assert not user_side.target.exists()
+
+
+def test_check_after_the_reader_was_set_up_over_our_line(user_side: Sys) -> None:
+    user_side.pam.write_text(FIDO2_ONLY)
+    install.system_install(home=user_side.home, out=Out())
+    user_side.pam.write_text(omarchy_setup_fingerprint(user_side.pam.read_text()))
+    out = Out()
+    assert install.system_check(home=user_side.home, out=out) == 1
+    assert "FAIL /etc/pam.d/polkit-1: our line is missing or not directly above a known shape" in out.text()
+    assert "warn /etc/pam.d/polkit-1: a module that talks to the user" in out.text()
+
+
 def test_the_installed_waiter_runs_and_falls_back_outside_a_helper(user_side: Sys) -> None:
     """The installed copy imports from its own lib (pam_waiter, fido_locks) and its entry point runs;
     main() is bound to a test Config (F13 and the final review's I1: never the real /etc/pam.d, never
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_edit.py tests/test_pam_waiter.py tests/test_install_system.py
```

Expected: 3 collection errors. `tests/test_pam_edit.py` and `tests/test_install_system.py` fail with `ImportError: cannot import name 'waiter_line' from 'pam_waiter'`, and `tests/test_pam_waiter.py` with `AttributeError: module 'pam_waiter' has no attribute 'waiter_line'` (F04: a collection error is the RED evidence).

- [ ] **Step 3: Implement**

`lib/pam_waiter.py` (a unified diff; `git apply` takes it as is). The waiter still imports only the standard library and `fido_locks`, and exit 0 still appears once, in `main()`:

```diff
diff --git a/lib/pam_waiter.py b/lib/pam_waiter.py
index cdf9993..037d285 100644
--- a/lib/pam_waiter.py
+++ b/lib/pam_waiter.py
@@ -1,22 +1,28 @@
-"""The root PAM waiter: run by pam_exec just before pam_u2f in /etc/pam.d/polkit-1, it holds the key
-check back while the polkit request's companion says "waiting", and obeys it. It decides nothing.
+"""The root PAM waiter: run by pam_exec just before the modules that ask the user in
+/etc/pam.d/polkit-1 (pam_u2f, or Omarchy's clamshell gate and pam_fprintd, with or without pam_u2f
+before or after them),
+it holds them back while the polkit request's companion says "waiting", and obeys it. It decides
+nothing.
 
 RUNS AS ROOT IN EVERY POLKIT AUTHENTICATION. pam_exec returns PAM_SUCCESS only for a clean exit 0,
-and the line is `auth [success=1 default=ignore] pam_exec.so quiet quiet_log <waiter>`, so:
+and the line is `auth [success=N default=ignore] pam_exec.so quiet quiet_log <waiter>`, N the
+number of lines of the known shape below it (SHAPES), so:
 
-  exit 0  skip pam_u2f; the stack goes on to pam_unix, which fails at once on the cancelled
-          request's closed socket. Reached from ONE line in main(), and only after
+  exit 0  skip those N lines (every module that asks the user); the stack goes on to pam_unix,
+          which fails at once on the cancelled request's closed socket. Reached from ONE line in
+          main(), and only after
           decide() has seen the same answer twice: this helper's entry is cancelled or a tombstone,
           or this helper is not the newest one of its entry (an orphan), and exactly one entry
           lists it.
-  exit 1  pam_u2f runs as it would without us: the entry says "turn", or any fallback, and every
+  exit 1  the stack runs as it would without us: the entry says "turn", or any fallback, and every
           exception or return path. Missing, crashing or killed (SIGALRM keeps its default action,
-          no handler) ends as PAM_SYSTEM_ERR, which `default=ignore` also treats as "run pam_u2f".
+          no handler) ends as PAM_SYSTEM_ERR, which `default=ignore` also treats as "go on".
 
-Skipping pam_u2f can only lead to a password prompt; it never grants anything.
+Skipping those lines can only lead to a password prompt; it never grants anything.
 
 It reads: /proc/self/cgroup (the agent's uid from the helper's unit name, which systemd sets from
-the socket peer, not PAM_USER), the PAM file (exactly one line of ours, followed directly by pam_u2f: waiter_before_u2f),
+the socket peer, not PAM_USER), the PAM file (exactly one line of ours, followed directly by a known
+shape and pam_unix: waiter_shape),
 /proc/<pid>/stat, the user's runtime directory through directory fds (owner and mode 0700
 checked, no symlinks; entries must be regular single-link files of the user, at most 4 KiB, at
 most 256 names), and for the safety check /proc/locks, /proc/*/fd and sysfs. It writes nothing,
@@ -41,11 +47,15 @@ from typing import TYPE_CHECKING, Literal, NoReturn, cast
 import fido_locks
 
 if TYPE_CHECKING:
-    from collections.abc import Sequence
+    from collections.abc import Callable, Sequence
 
 WAITER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
-WAITER_LINE = f"auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log {WAITER}"
-MARK = "auth-turn-pam"     # any line naming it that is not exactly WAITER_LINE is an edited copy
+MARK = "auth-turn-pam"     # any line naming it that is not exactly one of our lines is an edited copy
+# Omarchy's clamshell gate (omarchy-setup-security-fingerprint, migration 1784818437): directly above
+# pam_fprintd, it skips the reader while the lid is shut.
+GATE = "/usr/bin/omarchy-hw-laptop-closed"
+GATE_LINE = f"auth      [success=1 default=ignore] pam_exec.so quiet {GATE}"
+_SKIP = re.compile(r"^\[success=([1-9]) default=ignore\]$")
 # auth-turn-trial: the live pamtester check (a root-made PAM service and transient unit only).
 SERVICES = frozenset({"polkit-1", "auth-turn-trial"})
 MAX_ENTRIES = 256
@@ -55,6 +65,7 @@ _UNIT = re.compile(r"^(?P<prefix>polkit-agent-helper|auth-turn-trial)@(?P<nr>\d+
                    r"(?P<uid>\d+)\.service$")
 
 type Verdict = Literal["none", "wait", "turn", "skip", "release"]
+type Shape = Literal["fingerprint+fido2", "fido2+fingerprint", "fingerprint", "fido2"]
 
 
 class Refused(Exception):
@@ -71,7 +82,7 @@ class Config:
     dev: str = "/dev"
     parent: int = 0               # 0: os.getppid(), the polkit helper
     poll: float = 0.1
-    claim_wait: float = 2.0       # not listed by then: run pam_u2f
+    claim_wait: float = 2.0       # not listed by then: go on
     safety_max: float = 2.0       # a root-only lock-free opener delays the release this long at most
     first_alarm: int = 90         # before the entry's deadline is known
     max_alarm: int = 600
@@ -134,13 +145,68 @@ def pam_fields(line: str) -> tuple[str, str, str, list[str]] | None:
     return tokens[0], control, rest[0], rest[1:]
 
 
+def waiter_line(skip: int) -> str:
+    """Our line: on exit 0 PAM skips the next `skip` lines."""
+    return f"auth      [success={skip} default=ignore]  pam_exec.so quiet quiet_log {WAITER}"
+
+
+WAITER_LINE = waiter_line(1)        # the FIDO2-only shape
+
+
+def waiter_skip(line: str) -> int | None:
+    """N of one of our lines (`[success=N default=ignore]`, otherwise exactly WAITER_LINE); None for
+    any other line."""
+    f = pam_fields(line)
+    if f is None or (f[0], f[2], f[3]) != ("auth", "pam_exec.so", ["quiet", "quiet_log", WAITER]):
+        return None
+    m = _SKIP.match(f[1])
+    return int(m[1]) if m else None
+
+
 def is_waiter_line(line: str) -> bool:
-    return pam_fields(line) == pam_fields(WAITER_LINE)
+    return waiter_skip(line) is not None
+
+
+def _module(line: str) -> str:
+    """The module of an auth line ("pam_u2f.so"), "" for anything else."""
+    f = pam_fields(line)
+    return f[2].rsplit("/", 1)[-1] if f is not None and f[0] in ("auth", "-auth") else ""
 
 
 def is_u2f_line(line: str) -> bool:
+    return _module(line) == "pam_u2f.so"
+
+
+def is_u2f_shape_line(line: str) -> bool:
+    """pam_u2f as a shape line: `auth sufficient` only (Omarchy's control). A `required` or
+    `requisite` pam_u2f is a factor the waiter's skip must never jump over: no known shape."""
     f = pam_fields(line)
-    return f is not None and f[0] in ("auth", "-auth") and f[2].rsplit("/", 1)[-1] == "pam_u2f.so"
+    return f is not None and f[:2] == ("auth", "sufficient") and is_u2f_line(line)
+
+
+def is_gate_line(line: str) -> bool:
+    return pam_fields(line) == pam_fields(GATE_LINE)
+
+
+def is_fprintd_line(line: str) -> bool:
+    f = pam_fields(line)
+    return f is not None and f[:2] == ("auth", "sufficient") and _module(line) == "pam_fprintd.so"
+
+
+def is_unix_line(line: str) -> bool:
+    f = pam_fields(line)
+    return f is not None and f[0] == "auth" and _module(line) == "pam_unix.so"
+
+
+# The known shapes of the lines that ask the user, longest first. Our line's N is the shape's length.
+# "fido2+fingerprint" is what Omarchy's scripts write when FIDO2 is set up after the reader (its
+# `sed 1i` puts pam_u2f on top); the gate's own jump then still skips only pam_fprintd.
+SHAPES: dict[Shape, tuple[Callable[[str], bool], ...]] = {
+    "fingerprint+fido2": (is_gate_line, is_fprintd_line, is_u2f_shape_line),
+    "fido2+fingerprint": (is_u2f_shape_line, is_gate_line, is_fprintd_line),
+    "fingerprint": (is_gate_line, is_fprintd_line),
+    "fido2": (is_u2f_shape_line,),
+}
 
 
 def stack_lines(text: str) -> list[str]:
@@ -149,16 +215,28 @@ def stack_lines(text: str) -> list[str]:
     return [line for line in text.splitlines() if line.split("#", 1)[0].strip()]
 
 
-def waiter_before_u2f(text: str) -> bool:
-    """THE adjacency rule, shared by this waiter, the installer (pam_edit.analyse) and may_hide:
-    exactly one line is ours, no other line names auth-turn-pam, and the next line PAM may act on is
-    pam_u2f, so `success=1` skips exactly pam_u2f. A second copy of our line would make the first
-    copy's exit 0 skip the second copy instead."""
+def shape_at(lines: Sequence[str], start: int) -> Shape | None:
+    """The known shape whose lines are lines[start:], followed directly by an auth pam_unix line."""
+    for name, parts in SHAPES.items():
+        end = start + len(parts)
+        if end < len(lines) and all(match(lines[start + i]) for i, match in enumerate(parts)) \
+                and is_unix_line(lines[end]):
+            return name
+    return None
+
+
+def waiter_shape(text: str) -> Shape | None:
+    """THE PAM rule, shared by this waiter, the installer (pam_edit.analyse) and may_hide: exactly one
+    line is ours, no other line names auth-turn-pam, the lines PAM may act on right below ours are a
+    known shape followed directly by pam_unix, and our N is that shape's length. So exit 0 skips
+    exactly the modules that ask the user and lands on pam_unix. None for anything else (another
+    module in between, a second copy, an include, a different N): the waiter then falls back."""
     lines = stack_lines(text)
     ours = [i for i, line in enumerate(lines) if is_waiter_line(line)]
     if len(ours) != 1 or any(MARK in line and not is_waiter_line(line) for line in lines):
-        return False
-    return ours[0] + 1 < len(lines) and is_u2f_line(lines[ours[0] + 1])
+        return None
+    shape = shape_at(lines, ours[0] + 1)
+    return shape if shape is not None and waiter_skip(lines[ours[0]]) == len(SHAPES[shape]) else None
 
 
 def _read_text(path: str, limit: int = 65536) -> str | None:
@@ -349,12 +427,12 @@ def _log(cfg: Config, message: str) -> None:
 
 
 def decide(cfg: Config) -> bool:
-    """True only when pam_u2f must be skipped (seen twice); False runs pam_u2f."""
+    """True only when the lines that ask the user must be skipped (seen twice); False goes on."""
     signal.alarm(cfg.first_alarm)
     fido_locks.PROC, fido_locks.LOCKS_PATH = cfg.proc, f"{cfg.proc}/locks"
     fido_locks.SYSFS_HIDRAW, fido_locks.DEV_DIR = cfg.sys_hidraw, cfg.dev
-    if not waiter_before_u2f(_read_text(f"{cfg.pam_dir}/{cfg.service}") or ""):
-        _log(cfg, "pam_u2f is not right after our line: not waiting")
+    if waiter_shape(_read_text(f"{cfg.pam_dir}/{cfg.service}") or "") is None:
+        _log(cfg, "the lines below ours are not a known shape: not waiting")
         return False
     prefix = "auth-turn-trial" if cfg.service == "auth-turn-trial" else "polkit-agent-helper"
     unit = parse_helper_unit(_read_text(f"{cfg.proc}/self/cgroup") or "", prefix)
@@ -379,7 +457,7 @@ def decide(cfg: Config) -> bool:
             if verdict == "none" and seen and turns_fd is not None:
                 verdict, entry = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                 if verdict == "none":
-                    _log(cfg, "entry vanished: running pam_u2f")
+                    _log(cfg, "entry vanished: not skipping")
                     return False
             if entry is not None:
                 seen = True
@@ -389,20 +467,20 @@ def decide(cfg: Config) -> bool:
             if verdict == "skip" and turns_fd is not None:
                 again, _ = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                 if again == "skip":
-                    _log(cfg, "request cancelled or superseded: skipping pam_u2f")
+                    _log(cfg, "request cancelled or superseded: skipping the modules that ask the user")
                     return True
             elif verdict == "turn":
                 safety_check(cfg, unit.uid, {os.getpid(), parent})
                 return False
             elif verdict == "release":
-                _log(cfg, "ambiguous entry or companion gone: running pam_u2f")
+                _log(cfg, "ambiguous entry or companion gone: not skipping")
                 return False
             elif verdict == "none" and time.monotonic() - began >= cfg.claim_wait:
-                _log(cfg, "no entry lists this helper: running pam_u2f")
+                _log(cfg, "no entry lists this helper: not skipping")
                 return False
             time.sleep(cfg.poll)
     except Refused as e:
-        _log(cfg, f"runtime directory refused ({e}): running pam_u2f")
+        _log(cfg, f"runtime directory refused ({e}): not skipping")
         return False
     finally:
         if turns_fd is not None:
@@ -412,7 +490,7 @@ def decide(cfg: Config) -> bool:
 def main(cfg: Config | None = None) -> NoReturn:
     try:
         if decide(cfg or Config.real()):
-            os._exit(0)   # the only exit 0: skip pam_u2f
-    except BaseException:  # every failure, signal exception or exit request runs pam_u2f
+            os._exit(0)   # the only exit 0: skip the modules that ask the user
+    except BaseException:  # every failure, signal exception or exit request goes on
         pass
     os._exit(1)
```

Replace `lib/pam_edit.py` with:

```python
"""/etc/pam.d/polkit-1 as text: what install.py --system checks, inserts and removes (pure).

Our line goes directly above the lines that ask the user, which must be one of the known shapes
(pam_waiter.SHAPES): pam_u2f alone, or Omarchy's clamshell gate and pam_fprintd, with or without
pam_u2f right after or right before them; pam_unix follows directly. Its `[success=N default=ignore]`, N the
shape's length, skips exactly those lines. No package owns the file and Omarchy's setup/remove
scripts edit it with sed, so the edit is a single inserted line and uninstall removes exactly that
line (a backup restore would undo Omarchy's later edits).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pam_waiter import (
    GATE,
    MARK,
    SHAPES,
    is_u2f_line,
    is_unix_line,
    is_waiter_line,
    pam_fields,
    shape_at,
    stack_lines,
    waiter_line,
    waiter_shape,
)

if TYPE_CHECKING:
    from pam_waiter import Shape

# Modules that talk to the user or use the key: above our line, one runs before the waiter can hold
# it back, so a request never waits hidden.
TALKERS = frozenset({"pam_fprintd.so", "pam_u2f.so"})
SHAPE_TEXT: dict[Shape, str] = {
    "fingerprint+fido2": "the clamshell gate, pam_fprintd and pam_u2f",
    "fido2+fingerprint": "pam_u2f, the clamshell gate and pam_fprintd",
    "fingerprint": "the clamshell gate and pam_fprintd",
    "fido2": "pam_u2f",
}
# How many clamshell gate, pam_fprintd and pam_u2f lines the whole file has in each shape.
_COUNTS: dict[Shape, tuple[int, int, int]] = {
    "fingerprint+fido2": (1, 1, 1),
    "fido2+fingerprint": (1, 1, 1),
    "fingerprint": (1, 1, 0),
    "fido2": (0, 0, 1),
}
KNOWN = ("pam_u2f alone, or the clamshell gate and pam_fprintd with or without pam_u2f right after or right "
         "before them, followed directly by pam_unix; pam_u2f and pam_fprintd `auth sufficient`")


@dataclass(frozen=True)
class PamState:
    u2f: int            # active pam_u2f auth lines
    cue: bool           # exactly one pam_u2f line, and it has `cue` (pam_u2f speaks before the key blinks)
    unix: bool          # an active pam_unix auth line
    ours: int           # lines that are exactly ours (any N)
    foreign: int        # other active lines naming auth-turn-pam (an edited copy of ours)
    shape: Shape | None     # pam_waiter.waiter_shape: our one line, right above a known shape (the waiter's rule)
    planned: Shape | None   # the known shape starting at the first line that asks the user, ours left out
    fprintd: int = 0    # active pam_fprintd auth lines
    gate: int = 0       # active lines naming the clamshell gate
    talker_first: bool = False   # a talker, the gate or an included stack runs before our line


def _names_gate(line: str) -> bool:
    return GATE in line.split("#", 1)[0]


def _module(line: str) -> str:
    f = pam_fields(line)
    return f[2].rsplit("/", 1)[-1] if f is not None and f[0] in ("auth", "-auth") else ""


def _asks(line: str) -> bool:
    """A line of the shapes: the clamshell gate, pam_fprintd or pam_u2f (any control)."""
    return _names_gate(line) or _module(line) in ("pam_fprintd.so", "pam_u2f.so")


def _runs_first_unseen(line: str) -> bool:
    """A line above ours that may talk to the user, use the key, or jump over our line before our
    waiter runs: a talker module, the clamshell gate, or an included stack (`auth include|substack`,
    `@include`), which may run anything, a pam_u2f without `cue` included."""
    if line.split("#", 1)[0].strip().startswith("@include") or _names_gate(line):
        return True
    f = pam_fields(line)
    if f is None or f[0] not in ("auth", "-auth"):
        return False
    return f[1] in ("include", "substack") or _module(line) in TALKERS


def analyse(text: str) -> PamState:
    stack = stack_lines(text)
    bare = [line for line in stack if not is_waiter_line(line)]
    first = next((i for i, line in enumerate(bare) if _asks(line)), None)
    ours_at = next((i for i, line in enumerate(stack) if is_waiter_line(line)), None)
    # Above our line when it is there; else above where it would go (nothing there asks, by construction).
    above = stack[:ours_at] if ours_at is not None else bare[:first] if first is not None else bare
    u2f = [f for line in stack if is_u2f_line(line) and (f := pam_fields(line)) is not None]
    return PamState(
        u2f=len(u2f),
        cue=len(u2f) == 1 and "cue" in u2f[0][3],
        unix=any(is_unix_line(line) for line in stack),
        ours=sum(is_waiter_line(line) for line in stack),
        foreign=sum(MARK in line and not is_waiter_line(line) for line in stack),
        shape=waiter_shape(text),
        planned=shape_at(bare, first) if first is not None else None,
        fprintd=sum(_module(line) == "pam_fprintd.so" for line in stack),
        gate=sum(_names_gate(line) for line in stack),
        talker_first=any(_runs_first_unseen(line) for line in above))


def shape_problems(state: PamState, shape: Shape) -> list[str]:
    """What else in the file does not fit `shape`: another gate, pam_fprintd or pam_u2f line anywhere
    (it would ask the user outside what our line skips), or a pam_u2f without `cue`."""
    found: list[str] = []
    for name, want, have in zip(("clamshell gate", "pam_fprintd", "pam_u2f"), _COUNTS[shape],
                                (state.gate, state.fprintd, state.u2f), strict=True):
        if have != want:
            found.append(f"expected {'exactly one' if want else 'no'} {name} auth line, found {have}")
    if _COUNTS[shape][2] and state.u2f == 1 and not state.cue:
        found.append("the pam_u2f line has no `cue`: a hidden card would not be shown before the key blinks")
    return found


def describe(shape: Shape) -> str:
    n = len(SHAPES[shape])
    return (f"shape {shape}: our line is directly above {SHAPE_TEXT[shape]} and skips {n} "
            f"line{'s' if n > 1 else ''} to pam_unix")


def install_problems(state: PamState) -> list[str]:
    """Why our line cannot go in (an empty list: it can)."""
    found: list[str] = []
    if state.planned is None:
        found.append(f"the lines that ask the user are not a known shape (found {state.u2f} pam_u2f, "
                     f"{state.fprintd} pam_fprintd and {state.gate} clamshell gate lines; known: {KNOWN})")
    else:
        found += shape_problems(state, state.planned)
    if not state.unix:
        found.append("no pam_unix auth line")
    if state.foreign:
        found.append("a line naming auth-turn-pam that is not exactly ours")
    if state.ours > 1 or (state.ours == 1 and state.shape != state.planned and not state.foreign):
        where = SHAPE_TEXT[state.planned] if state.planned is not None else "the lines that ask the user"
        found.append(f"our line is there but not directly above {where} (pam_u2f or the fingerprint reader "
                     "set up again? run install.py uninstall --system, then install --system)")
    return found


def insert(text: str) -> str:
    """Our line, with the planned shape's N, directly above that shape's first line. Unchanged when it
    is already there, when a line of ours is anywhere, or with no known shape (install_problems
    refuses those first)."""
    state = analyse(text)
    if state.ours or state.planned is None:
        return text
    out: list[str] = []
    placed = False
    for line in text.splitlines(keepends=True):
        if not placed and _asks(line):
            out.append(waiter_line(len(SHAPES[state.planned])) + "\n")
            placed = True
        out.append(line)
    return "".join(out)


def remove(text: str) -> str:
    """Every line that is exactly ours (any N), removed; nothing else changes."""
    return "".join(line for line in text.splitlines(keepends=True) if not is_waiter_line(line))


def after_install_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if not (s.ours == 1 and s.shape is not None and s.shape == s.planned):
        found.append("our line is not directly above a known shape")
    return found


def after_remove_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if s.ours or s.foreign:
        found.append("a line of ours is still there")
    return found
```

`lib/system_checks.py`, `install.py` and `lib/system_apply.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index 07d2897..6f344e4 100755
--- a/install.py
+++ b/install.py
@@ -27,10 +27,11 @@ The release holds a copy of this file and ~/.local/bin/omarchy-auth-prompts runs
 uninstall and rollback work without the checkout; `install` runs only from a checkout.
 
 `--system` (C2) installs the root PAM waiter from the active release, through one pkexec-queued:
-root-owned files under /usr/local/lib/omarchy-auth-prompts/ and one line directly above pam_u2f
-in /etc/pam.d/polkit-1. It refuses unless the polkit helper is socket-activated and not setuid,
-Quickshell is the locally patched build, the PAM file has exactly one pam_u2f line (with `cue`)
-and a pam_unix line and our line is absent or exactly ours, the active release has the companion,
+root-owned files under /usr/local/lib/omarchy-auth-prompts/ and one line in /etc/pam.d/polkit-1,
+directly above the lines that ask the user (pam_u2f, or Omarchy's clamshell gate and pam_fprintd with
+or without pam_u2f before or after them: pam_edit's known shapes). It refuses unless the polkit helper is socket-activated
+and not setuid, Quickshell is the locally patched build, the PAM file is one known shape (a pam_u2f
+with `cue`) with pam_unix right after it and our line is absent or exactly ours, the active release has the companion,
 and no auth-turn gate, watchdog or wait (a C1 process, which ignores polkit entries) is running.
 `--dry-run` shows the change and stops; `--check` reports drift. `uninstall --system` removes our
 line (not a backup restore) and the root files. `--trial` installs the files and a throwaway PAM
@@ -1090,15 +1091,18 @@ def system_check(*, home: Path | None = None, out: Callable[[str], None] = print
         out(f"FAIL {problem}")
         bad += 1
     state = pam_edit.analyse(system_checks.pam_text())
-    if state.ours == 1 and state.adjacent and state.cue:
-        out("ok   /etc/pam.d/polkit-1: our line is directly above pam_u2f (with cue)")
+    problems = pam_edit.shape_problems(state, state.shape) if state.shape is not None else []
+    if state.shape is not None and state.shape == state.planned and not problems:
+        out(f"ok   /etc/pam.d/polkit-1: {pam_edit.describe(state.shape)}")
     else:
-        out("FAIL /etc/pam.d/polkit-1: our line is missing or not directly above pam_u2f with cue "
-            "(after omarchy-remove-security-fido2, or a new omarchy-setup-security-fido2: run "
-            "install.py uninstall --system, then install --system)")
+        out("FAIL /etc/pam.d/polkit-1: our line is missing or not directly above a known shape "
+            f"({pam_edit.KNOWN}){': ' + '; '.join(problems) if problems else ''} (after an "
+            "omarchy-remove-security-* or a new omarchy-setup-security-*: run install.py uninstall --system, "
+            "then install --system)")
         bad += 1
     if state.talker_first:
-        out("warn /etc/pam.d/polkit-1: pam_fprintd runs before the key: polkit cards never hide")
+        out("warn /etc/pam.d/polkit-1: a module that talks to the user, the clamshell gate or an included "
+            "stack runs before our line: polkit cards never hide")
     if system_checks.quickshell_patched():
         out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
         for problem in agent_problems():
diff --git a/lib/system_apply.py b/lib/system_apply.py
index 324a054..91f8e37 100755
--- a/lib/system_apply.py
+++ b/lib/system_apply.py
@@ -4,7 +4,7 @@
 Run through pkexec-queued from the installed release (never from a working tree), or, for
 uninstall, from the root-owned copy this script installs next to the waiter:
 
-  system_apply.py install --release DIR   the waiter files, then our line above pam_u2f
+  system_apply.py install --release DIR   the waiter files, then our line above the known shape
   system_apply.py uninstall               our line out of the PAM file, then the waiter files
   system_apply.py trial --release DIR     the waiter files, and /etc/pam.d/auth-turn-trial: a
                                           copy of polkit-1 with our line (the pamtester check,
@@ -14,7 +14,7 @@ uninstall, from the root-owned copy this script installs next to the waiter:
 The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
 up under /var/lib/omarchy-auth-prompts/backups/ (not in /etc/pam.d, where every file is a PAM
 service), the new text is checked before it is written (the dry run) and the file after (post-
-conditions: not empty, pam_unix present, our line directly above pam_u2f, or gone). Every write
+conditions: not empty, pam_unix present, our line directly above a known shape, or gone). Every write
 goes through a temp file that is fsynced, then renamed, then the directory fsynced: a power loss
 never leaves an empty polkit-1 (PAM would fall back to `other`, which denies). A failed
 post-condition puts the backup back the same way. Uninstall removes only our line (a backup
diff --git a/lib/system_checks.py b/lib/system_checks.py
index 5aceeb1..984fbc8 100644
--- a/lib/system_checks.py
+++ b/lib/system_checks.py
@@ -154,18 +154,21 @@ def helper_socket_active() -> bool:
 
 
 def may_hide(text: str | None = None, local: Path | None = None, agent: int | None = None) -> tuple[bool, str]:
-    """Whether a polkit card may stay hidden while its request waits: the waiter is installed
-    right above pam_u2f, pam_u2f has `cue` (PAM speaks before the key blinks, and the card shows),
-    no module that talks to the user (nor an included stack) runs first, Quickshell is the patched build and the running
-    agent is that build, and the helper's sandbox lets the waiter see the turn list. The reason
-    when not. (The companion also needs its helper claimed and its waiter running.)"""
+    """Whether a polkit card may stay hidden while its request waits: the waiter is installed right
+    above a known shape (pam_waiter.waiter_shape), nothing else in the file asks the user, a pam_u2f
+    has `cue` (PAM speaks before the key blinks, and the card shows), no module that talks to the
+    user (nor the clamshell gate, nor an included stack) runs before our line, Quickshell is the
+    patched build and the running agent is that build, and the helper's sandbox lets the waiter see
+    the turn list. The reason when not. (The companion also needs its helper claimed and its waiter
+    running.)"""
     state = pam_edit.analyse(pam_text() if text is None else text)
-    if not state.adjacent:
+    if state.shape is None:
         return False, "the PAM waiter is not installed"
-    if not state.cue:
-        return False, "pam_u2f has no cue"
+    if problems := pam_edit.shape_problems(state, state.shape):
+        return False, problems[0]
     if state.talker_first:
-        return False, "a module that talks to the user (pam_fprintd) or an included stack runs before the key"
+        return False, ("a module that talks to the user (pam_fprintd, pam_u2f), the clamshell gate or an "
+                       "included stack runs before our line")
     problem = agent_problem(agent, local) if agent is not None else (
         "" if quickshell_patched(local) else f"Quickshell {quickshell_version(local) or '?'} is not the patched build")
     if problem:
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_edit.py tests/test_pam_waiter.py tests/test_install_system.py
make gate
make test
```

Expected: `make gate` clean; `make test` passes with **+74 pytest** and the model counts unchanged: `692 passed`, `176 model tests pass`, `76 askpass model tests pass`, `all passed` when it runs first on `f021bc5`.

- [ ] **Step 5: Commit**

```bash
git add lib/pam_waiter.py lib/pam_edit.py lib/system_checks.py lib/system_apply.py install.py \
        tests/conftest.py tests/test_pam_edit.py tests/test_pam_waiter.py tests/test_install_system.py
git commit -q -m "C2 task 16A: the fingerprint reader in the polkit stack: four known shapes, one rule, success=N

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FXZUZBQoWgpbf6kY7bDzZm"
```

---

### Task 16B: keys with a fingerprint sensor: `bio` and fingerprint tries from the gate's reading to both cards

The gate's one key reading (inside the turn, `fido2-token -I`) also parses `bioEnroll` and `uv retries`. The gate writes them into the ssh entry (`bio`, `uv_retries`) and into the plug record in `pin-retries.json`, which uses the same plug identity rules. The askpass passes them to the SSH card. On the touch view of a bio key with one key plugged in, the card says "Scan your finger on the key" and counts fingerprint tries. The polkit companion never opens the key: `keys.plugged_bio()` reads the plug record of the one plugged-in key for this plug-in, and the companion adds `bio` to every message. The polkit card then words its hint the same way; with no reading it keeps the generic "Touch your security key".

**Files:**
- Modify: `lib/keys.py` (`Reading.bio`, `Reading.uv_retries`, `parse_bio`, `parse_uv_retries`, `_records`, `plugged_bio`, `check_replug` record; `devices()` lists nothing under the test flag with the real sysfs, review m6)
- Modify: `lib/turns.py` (`Entry.bio`, `Entry.uv_retries`, validation, `update(bio=, uv_retries=)`), `lib/gate.py`
- Modify: `lib/askpass.py` (`Context.bio`, `Context.uvRetries`, payload), `ssh-askpass/plugin/AskpassModel.js` (`keyHint(waiting, keyCount, bio)`, `fingerNote`, `cardMessages` `finger`), `ssh-askpass/plugin/shell.qml`
- Modify: `lib/polkit_session.py` (`Session(bio=)`, `bio` in every message), `polkit-dialog/PolkitModel.js` (`securityKeyHint(setting, deviceCount, bio)`, `companionMessage().bio`, `previewState().bio`), `polkit-dialog/PolkitAgent.qml` (`companionBio`)
- Modify: `tools/contact_sheet.py` (three preview cards)
- Test (modify): `tests/test_keys_args.py`, `tests/test_gate.py`, `tests/test_turns_v2.py`, `tests/test_askpass.py`, `tests/test_polkit_session.py`, `tests/test_polkit_card_wiring.py`, `polkit-dialog/test-model.js`, `ssh-askpass/plugin/test-model.js`

**Interfaces:**
- Consumes:
  - `keys.single_device_reading` (the gate's reading inside its turn; unchanged call sites in the gate and the watchdog)
  - `keys.plug_identity`, `keys.devices` (sysfs only)
  - `settings.state_dir()`
  - the companion's `_say`
  - the cards' existing touch/key views
- Produces:
  - `keys.Reading(device, retries, usb, plug, bio: bool = False, uv_retries: int | None = None)`
  - `keys.parse_bio(info) -> bool`, `keys.parse_uv_retries(info) -> int | None`
  - `keys.plugged_bio() -> bool` (no device, two or more, another plug-in, no or unreadable record: False)
  - plug record `{"plug", "baseline", "bio", "uv_retries"?}`
  - `turns.Entry.bio: NotRequired[bool]`, `turns.Entry.uv_retries: NotRequired[int]` (C1's validator still accepts the entry)
  - `TurnList.update(..., bio=, uv_retries=)`
  - `askpass.Context` gains `bio: bool` and `uvRetries: int`, and the payload carries both
  - JS: `AskpassModel.keyHint(waiting, keyCount, bio)`, `AskpassModel.fingerNote(retries, keyCount) -> {text, level}`, `cardMessages({..., finger})`
  - JS: `PolkitModel.securityKeyHint(setting, deviceCount, bio)`; `companionMessage(line).bio` (true only for `true`); `previewState(p).bio` (key view only)
  - companion stdout: every JSON line has `"bio": bool`
  - `Session(..., bio: Callable[[], bool] | None = None)`, default `keys.plugged_bio`

- [ ] **Step 1: Write the failing tests**

Modify the test files and both JS model tests. Each block is a unified diff; `git apply` takes it as is on `f021bc5`, with or without 16A and 16C.

```diff
diff --git a/tests/test_keys_args.py b/tests/test_keys_args.py
index c7ecac2..9602b3e 100644
--- a/tests/test_keys_args.py
+++ b/tests/test_keys_args.py
@@ -2,6 +2,7 @@
 
 from __future__ import annotations
 
+import json
 from typing import TYPE_CHECKING
 
 import fido_locks
@@ -22,11 +23,20 @@ options: rk, up, noplat, clientPin
 pin retries: {n}
 uv retries: undefined
 """
+# A key with a fingerprint sensor and fingers enrolled (a YubiKey Bio), as libfido2 1.17's
+# fido2-token -I prints it: false options carry a "no" prefix.
+BIO_INFO = """proto: 0x02
+major: 0x05
+aaguid: d8522d9f575b486688a9ba99fa02f35b
+options: rk, up, uv, noplat, alwaysUv, credMgmt, authnrCfg, bioEnroll, clientPin, largeBlobs, pinUvAuthToken, setMinPINLength, makeCredUvNotRqd, credentialMgmtPreview, userVerificationMgmtPreview
+pin retries: {n}
+uv retries: 3
+"""
 
 
-def stub_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retries: int) -> Path:
+def stub_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retries: int, info: str = INFO) -> Path:
     tool = tmp_path / "fido2-token"
-    tool.write_text(f"#!/bin/sh\ncat <<'EOF'\n{INFO.format(n=retries)}EOF\n")
+    tool.write_text(f"#!/bin/sh\ncat <<'EOF'\n{info.format(n=retries)}EOF\n")
     tool.chmod(0o755)
     monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN", str(tool))
     return tool
@@ -39,6 +49,52 @@ def test_parse_info() -> None:
     assert keys.parse_aaguid("nothing") is None
 
 
+def test_parse_the_fingerprint_facts() -> None:
+    assert (keys.parse_bio(BIO_INFO), keys.parse_uv_retries(BIO_INFO)) == (True, 3)
+    assert (keys.parse_bio(INFO), keys.parse_uv_retries(INFO)) == (False, None)      # "uv retries: undefined"
+    no_finger = BIO_INFO.replace("bioEnroll", "nobioEnroll")                          # a sensor, nothing enrolled
+    assert keys.parse_bio(no_finger) is False
+    assert keys.parse_bio("options: rk, up, userVerificationMgmtPreview\n") is False
+    assert keys.parse_bio("nothing\nbioEnroll\n") is False                          # only on the options line
+
+
+def test_single_device_reading_of_a_key_with_a_fingerprint_sensor(fake: FakeSystem, tmp_path: Path,
+                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
+    stub_token(tmp_path, monkeypatch, 8, BIO_INFO)
+    fake.hidraw("hidraw2", FIDO, usb=(3, 7))
+    reading = keys.single_device_reading()
+    assert reading is not None
+    assert (reading.retries, reading.bio, reading.uv_retries) == (8, True, 3)
+
+
+def test_the_plug_record_keeps_bio_for_the_companion(fake: FakeSystem, tmp_path: Path) -> None:
+    """Spec v2.2: the companion never opens the key; it reads the gate's latest reading for the one
+    plugged-in key, during this plug-in."""
+    boot = fake.proc / "sys/kernel/random/boot_id"
+    boot.parent.mkdir(parents=True)
+    boot.write_text("boot-a\n")
+    node = fake.hidraw("hidraw2", FIDO, usb=(3, 7))
+    assert keys.plugged_bio() is False                          # no reading yet
+    identity = keys.plug_identity(str(node))
+    assert identity is not None
+    assert not keys.check_replug(keys.Reading(str(node), 8, *identity, bio=True, uv_retries=3))
+    record = json.loads((tmp_path / "state/pin-retries.json").read_text())["devices"][identity[0]]
+    assert record == {"plug": "boot-a:3:7", "baseline": 8, "bio": True, "uv_retries": 3}
+    assert keys.plugged_bio() is True
+    fake.hidraw("hidraw3", FIDO)
+    assert keys.plugged_bio() is False                          # two keys: whose reading?
+    (fake.sys_hidraw / "hidraw3").rename(fake.sys_hidraw / "gone")
+    assert keys.plugged_bio() is True
+    (fake.sys_hidraw / "hidraw2" / "devnum").write_text("8\n")  # replugged: not this plug-in's reading
+    assert keys.plugged_bio() is False
+    identity = keys.plug_identity(str(node))
+    assert identity is not None
+    keys.check_replug(keys.Reading(str(node), 8, *identity))   # a key without a sensor in that port
+    assert keys.plugged_bio() is False
+    (tmp_path / "state/pin-retries.json").write_text("not json")
+    assert keys.plugged_bio() is False
+
+
 def test_single_device_reading(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
     stub_token(tmp_path, monkeypatch, 8)
     assert keys.single_device_reading() is None          # no device
@@ -46,6 +102,7 @@ def test_single_device_reading(fake: FakeSystem, tmp_path: Path, monkeypatch: py
     reading = keys.single_device_reading()
     assert reading is not None
     assert (reading.device, reading.retries, reading.plug) == (str(fake.dev / "hidraw2"), 8, ":3:7")  # no boot id
+    assert (reading.bio, reading.uv_retries) == (False, None)
     (fake.proc / "sys/kernel/random").mkdir(parents=True)
     (fake.proc / "sys/kernel/random/boot_id").write_text("abc\n")
     reading = keys.single_device_reading()
@@ -141,3 +198,16 @@ def test_watch_paths_never_the_real_dev_in_tests(fake: FakeSystem, monkeypatch:
     assert keys.watch_paths() == [str(node)]                  # the fake tree
     monkeypatch.setattr(fido_locks, "DEV_DIR", "/dev")
     assert keys.watch_paths() == []
+
+
+def test_the_test_flag_never_sees_the_real_sysfs(monkeypatch: pytest.MonkeyPatch) -> None:
+    """Review m6: with the test flag set and the real /sys/class/hidraw, no device is listed (the
+    companion's `bio`, the askpass's key count and the plug record never read the real key's sysfs)."""
+    monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", keys.REAL_SYSFS_HIDRAW)
+
+    def never() -> object:
+        raise AssertionError("sysfs read")
+
+    monkeypatch.setattr(fido_locks, "fido_nodes", never)
+    assert keys.devices() == []
+    assert keys.plugged_bio() is False
```

```diff
diff --git a/tests/test_gate.py b/tests/test_gate.py
index a0f3e78..1177060 100644
--- a/tests/test_gate.py
+++ b/tests/test_gate.py
@@ -11,6 +11,7 @@ from typing import TYPE_CHECKING, Any
 import gate
 import keys
 import pytest
+import settings
 import turns
 
 if TYPE_CHECKING:
@@ -297,6 +298,39 @@ def test_waiting_notification_is_critical_with_a_token_and_a_click(fake: FakeSys
     assert f"notifications dismiss {token}" in shell.read_text()       # taken down at the limit
 
 
+def test_records_the_fingerprint_facts_of_the_reading(fake: FakeSystem, calls: Calls,
+                                                     monkeypatch: pytest.MonkeyPatch) -> None:
+    """Spec v2.2: bio and uv_retries go into the turn entry (the SSH card's wording and tries line)
+    and the plug record (the polkit companion's `bio`)."""
+    chain(fake, ["ssh", "old-tower"])
+
+    def reading() -> keys.Reading:
+        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7", bio=True, uv_retries=2)
+
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    tl = turns.TurnList()
+    run_gate(tl)
+    [entry] = tl.snapshot()
+    assert (entry.get("bio"), entry.get("uv_retries"), entry.get("pin_retries")) == (True, 2, 8)
+    stored = json.loads((settings.state_dir() / "pin-retries.json").read_text())["devices"]["/sys/usb1/1-4"]
+    assert (stored["bio"], stored["uv_retries"]) == (True, 2)
+
+
+def test_a_key_without_a_sensor_records_bio_false(fake: FakeSystem, calls: Calls,
+                                                  monkeypatch: pytest.MonkeyPatch) -> None:
+    chain(fake, ["ssh", "old-tower"])
+
+    def reading() -> keys.Reading:
+        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")
+
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    tl = turns.TurnList()
+    run_gate(tl)
+    [entry] = tl.snapshot()
+    assert entry.get("bio") is False
+    assert "uv_retries" not in entry
+
+
 def test_records_owner_token_and_plug(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch) -> None:
     chain(fake, ["ssh", "old-tower"])
 
```

```diff
diff --git a/tests/test_turns_v2.py b/tests/test_turns_v2.py
index 72b080d..01d4383 100644
--- a/tests/test_turns_v2.py
+++ b/tests/test_turns_v2.py
@@ -52,14 +52,24 @@ def test_v1_entries_with_new_fields_stay_readable_by_c1(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     e = tl.register("ssh", me(), "root@h", "x")
     assert tl.update(e["seq"], pin_retries=8, pin_plug="boot:1:7", checking=False, token="auth-a1b2",
-                     add_owner=(me(), 5))
+                     add_owner=(me(), 5), bio=True, uv_retries=3)
     data = json.loads((tl.dir / f"{e['seq']}.json").read_text())
     assert c1_valid(data)
+    assert (data["bio"], data["uv_retries"]) == (True, 3)
     assert data["owners"] == [[me(), 5]]
     tl.update(e["seq"], add_owner=(me(), 5))                    # owners are a set
     assert json.loads((tl.dir / f"{e['seq']}.json").read_text())["owners"] == [[me(), 5]]
 
 
+@pytest.mark.parametrize(("key", "value"), [("bio", "yes"), ("bio", 1), ("uv_retries", "3"), ("uv_retries", True)])
+def test_fingerprint_facts_of_the_wrong_type_are_not_an_entry(tmp_path: Path, key: str, value: object) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    e = tl.register("ssh", me(), "root@h", "x")
+    path = tl.dir / f"{e['seq']}.json"
+    path.write_text(json.dumps({**json.loads(path.read_text()), key: value}))
+    assert turns.read_entry(path) is None
+
+
 def test_polkit_entries_are_v2_and_invisible_to_c1(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     p = polkit(tl)
```

```diff
diff --git a/tests/test_askpass.py b/tests/test_askpass.py
index 21df378..9a97540 100644
--- a/tests/test_askpass.py
+++ b/tests/test_askpass.py
@@ -21,7 +21,9 @@ if TYPE_CHECKING:
     from conftest import FakeSystem
 
 BIN = Path(__file__).resolve().parent.parent / "bin/omarchy-ssh-askpass"
-CTX: askpass.Context = {"label": "root@h", "verified": True, "pinRetries": 8, "keyCount": 1}
+CTX: askpass.Context = {"label": "root@h", "verified": True, "pinRetries": 8, "keyCount": 1, "bio": False,
+                        "uvRetries": -1}
+SHELL_QML = (Path(__file__).resolve().parent.parent / "ssh-askpass/plugin/shell.qml").read_text()
 
 # A stand-in for omarchy-shell: logs every call; on "summon" with a reply FIFO, answers $ANSWER
 # (nothing when unset; $ANSWER_TAIL splits the answer in two writes; $SUMMON_DELAY slows the
@@ -69,7 +71,7 @@ def shell_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
 
 
 def unverified() -> askpass.Context:
-    return {"label": "h", "verified": False, "pinRetries": -1, "keyCount": 1}
+    return {"label": "h", "verified": False, "pinRetries": -1, "keyCount": 1, "bio": False, "uvRetries": -1}
 
 
 def test_classify() -> None:
@@ -89,13 +91,18 @@ def test_context_trusts_only_the_parent_ssh_entry(fake: FakeSystem, monkeypatch:
     fake.process(700, "ssh", start_ticks=42)
     fake.process(os.getpid(), "omarchy-ssh-ask", ppid=700)
     monkeypatch.setenv("SSH_ASKPASS_LABEL", "spoofed@elsewhere")
-    assert askpass.context() == {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": 1}
+    assert askpass.context() == {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": 1,
+                                 "bio": False, "uvRetries": -1}
     tl = turns.TurnList()
     e = tl.register("ssh", 700, "root@office-tower-omarchy", "claude (pid 1)")
     tl.update(e["seq"], pin_retries=3)
-    assert askpass.context() == {"label": "root@office-tower-omarchy", "verified": True, "pinRetries": 3, "keyCount": 1}
+    assert askpass.context() == {"label": "root@office-tower-omarchy", "verified": True, "pinRetries": 3, "keyCount": 1,
+                                 "bio": False, "uvRetries": -1}
+    tl.update(e["seq"], bio=True, uv_retries=2)
+    assert (askpass.context()["bio"], askpass.context()["uvRetries"]) == (True, 2)
     fake.hidraw("hidraw3", bytes([0x06, 0xD0, 0xF1]))
     assert askpass.context()["pinRetries"] == -1           # two keys: whose tries?
+    assert (askpass.context()["bio"], askpass.context()["uvRetries"]) == (False, -1)
     fake.process(700, "ssh", start_ticks=43)                # pid reused by another ssh
     assert askpass.context()["verified"] is False
 
@@ -107,6 +114,20 @@ def test_payload_cleans_and_marks_server_prompts() -> None:
     assert json.loads(askpass.payload("pin", "Enter PIN for ED25519-SK key k: ", CTX))["pinRetries"] == 8
 
 
+def test_payload_carries_the_fingerprint_facts() -> None:
+    ctx: askpass.Context = {**CTX, "bio": True, "uvRetries": 2}
+    data = json.loads(askpass.payload("touch", "Confirm user presence for key ED25519-SK x", ctx))
+    assert (data["bio"], data["uvRetries"]) == (True, 2)
+
+
+def test_the_card_reads_the_fingerprint_facts_and_words_the_touch_view() -> None:
+    """QML runs only in the live shell: pin the wiring of spec v2.2's SSH card."""
+    assert "bio = p.bio === true" in SHELL_QML
+    assert "AskpassModel.keyHint(waiting, keyCount, bio)" in SHELL_QML
+    assert "AskpassModel.fingerNote(bio && touchMode ? uvRetries : -1, keyCount)" in SHELL_QML
+    assert "finger: fingerNoteShown ? fingerInfo : null" in SHELL_QML
+
+
 HOST_KEY = ("The authenticity of host 'office-tower-omarchy (100.64.0.7)' can't be established.\r\n"
             "ED25519 key fingerprint is SHA256:Xq3yN0m0eL3lF6vQwJ1c5p8Tg2kR7sD9aB4hU0iZ1oE.\n"
             "This key is not known by any other names.\n\n"
```

```diff
diff --git a/tests/test_polkit_session.py b/tests/test_polkit_session.py
index 439d68d..af25618 100644
--- a/tests/test_polkit_session.py
+++ b/tests/test_polkit_session.py
@@ -64,6 +64,7 @@ class Harness:
         self.tl: turns.TurnList = turns.TurnList()
         self.toasts: Toasts = Toasts()
         self.out: list[dict[str, object]] = []
+        self.bio: bool = False                            # keys.plugged_bio, as the world says
         entry = self.tl.register_polkit(os.getpid(), LABEL, "", agent=(AGENT, 1), token="auth-0b1c",
                                         limit=60.0, now=self.clock())
         notice = notices.WaitingNotice("auth-0b1c", ["auth-turn", "cancel"], grace=1.5,
@@ -71,7 +72,7 @@ class Harness:
         self.session: ps.Session = ps.Session(self.tl, entry, may_hide=may_hide, notice=notice,
                                               emit=self.out.append, now=self.clock, mono=self.mono,
                                               claim_wait=2.0,
-                                              cancel_ack=1.0)
+                                              cancel_ack=1.0, bio=lambda: self.bio)
 
     def world(self, *, helpers: Sequence[tuple[int, int, int, int]] = (), busy: Sequence[keyuse.External] = (),
               locked: Sequence[tuple[int, int]] = (), no_waiter: Sequence[int] = ()) -> ps.World:
@@ -112,6 +113,18 @@ def test_ready_at_once_is_the_turn(tmp_path: Path) -> None:
     assert h.toasts.sent == []
 
 
+def test_every_message_says_bio_and_a_change_is_said_again(tmp_path: Path) -> None:
+    """Spec v2.2: the card hears the plugged-in key's latest reading with each state."""
+    h = Harness(tmp_path)
+    h.tick(helpers=[MINE], busy=[BRAVE])
+    assert (h.out[-1]["state"], h.out[-1]["bio"]) == ("waiting", False)
+    h.bio = True                                          # an ssh login read a key with a sensor
+    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
+    assert [(m["state"], m["bio"]) for m in h.out] == [("waiting", False), ("waiting", True)]
+    h.tick(0.1, helpers=[MINE])
+    assert (h.out[-1]["state"], h.out[-1]["bio"]) == ("turn", True)
+
+
 def test_helpers_of_another_agent_are_not_claimed(tmp_path: Path) -> None:
     h = Harness(tmp_path)
     h.tick(helpers=[(7001, 5001, 42, 999)], busy=[BRAVE])
@@ -195,7 +208,7 @@ def test_waiting_then_notification_then_turn(tmp_path: Path) -> None:
     h = Harness(tmp_path)
     h.tick(helpers=[MINE], busy=[BRAVE])
     assert h.out == [{"state": "waiting", "place": 1, "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 0,
-                      "reason": ""}]
+                      "reason": "", "bio": False}]
     h.tick(1.0, helpers=[MINE], busy=[BRAVE])
     assert h.toasts.sent == []                                # within the 1.5 s grace
     assert len(h.out) == 1                                    # nothing changed: nothing said
@@ -686,6 +699,25 @@ def test_run_always_passes_the_running_agents_pid_to_may_hide(
     assert seen == [{"args": (), "kwargs": {"agent": os.getppid()}}]
 
 
+def test_run_reads_bio_from_the_plug_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
+    monkeypatch.setattr(ps.keys, "plugged_bio", lambda: True)
+    r, w = os.pipe()
+    out_r, out_w = os.pipe()
+    os.write(w, json.dumps({"cookie": "c", "label": LABEL}).encode() + b"\n")
+    os.close(w)
+    old = signal.getsignal(signal.SIGTERM)
+    try:
+        assert ps.run(r, out_w) == 0
+        os.close(out_w)
+        lines = os.read(out_r, 4096).decode().splitlines()
+    finally:
+        signal.signal(signal.SIGTERM, old)
+        for fd in (r, out_r):
+            os.close(fd)
+    assert [json.loads(line)["bio"] for line in lines] == [True] * len(lines)
+    assert json.loads(lines[-1])["state"] == "done"
+
+
 def test_program_says_done_at_eof(tmp_path: Path) -> None:
     child = start()
     assert child.stdin is not None
```

```diff
diff --git a/tests/test_polkit_card_wiring.py b/tests/test_polkit_card_wiring.py
index 0bf4952..d2249a7 100644
--- a/tests/test_polkit_card_wiring.py
+++ b/tests/test_polkit_card_wiring.py
@@ -33,6 +33,18 @@ def test_a_flow_that_already_spoke_shows_the_card_when_it_begins() -> None:
     assert begin.index("startCompanion(") < begin.index("PolkitModel.pamSpoke(")
 
 
+def test_the_companions_bio_words_the_key_hint() -> None:
+    """Spec v2.2: `bio` from the companion (never from the key) picks the hint; a new request or a
+    preview starts without it."""
+    said = body("companionSaid")
+    assert "companionBio = msg.bio" in said
+    assert said.index("String(flow.cookie || \"\") !== cookie) return") < said.index("companionBio = msg.bio")
+    assert "companionBio = false" in body("resetSnapshot")
+    assert "companionBio = st.bio" in body("preview")
+    assert ('PolkitModel.securityKeyHint(Color.shellValues["polkit.security-key-hint"], securityKeyDeviceCount, '
+            'companionBio)') in QML
+
+
 def test_one_companion_per_cookie_and_flows_active_at_load() -> None:
     start = body("startCompanion")
     assert "if (companions[cookie]) return companions[cookie]" in start
```

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 5e6be31..5a2ccef 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -63,6 +63,11 @@ check(m.securityKeyHint(undefined, 2), "Touch the blinking key", "default, two d
 check(m.securityKeyHint("none", 2), "", "off")
 check(m.securityKeyHint("None", 1), "", "off, any case")
 check(m.securityKeyHint("Tap the YubiKey", 2), "Tap the YubiKey", "custom text wins")
+check(m.securityKeyHint(undefined, 1, true), "Scan your finger on the key", "a key with a fingerprint sensor")
+check(m.securityKeyHint(undefined, 2, true), "Touch the blinking key", "two keys: no finger hint")
+check(m.securityKeyHint(undefined, 1, false), "Touch your security key", "no reading: generic")
+check(m.securityKeyHint("Tap the YubiKey", 1, true), "Tap the YubiKey", "custom text still wins")
+check(m.securityKeyHint("none", 1, true), "", "off stays off")
 
 // security-key-icon-blink
 check(m.securityKeyBlink(undefined, 1), false, "default, one device")
@@ -233,6 +238,11 @@ check(start.label, "Authorize running '/usr/bin/true'", "start line carries the
 check(m.companionStartLine("c", "x", "a").slice(-1), "\n", "one line")
 check(m.companionMessage('{"state":"waiting","place":2,"blockedBy":"Brave (brave, pid 4120)","waitedMs":1800}').place, 2, "waiting parsed")
 check(m.companionMessage('{"state":"bogus"}'), null, "unknown state ignored")
+check(m.companionMessage('{"state":"turn","bio":true}').bio, true, "bio parsed")
+check(m.companionMessage('{"state":"turn","bio":"yes"}').bio, false, "bio only when true")
+check(m.companionMessage('{"state":"turn"}').bio, false, "no bio: false")
+check(m.previewState({mode: "key", deviceCount: 1, bio: true}).bio, true, "preview of a fingerprint key")
+check(m.previewState({mode: "password", bio: true}).bio, false, "bio only on the key view")
 check(m.companionMessage("not json"), null, "garbage ignored")
 const vis = (o) => m.cardVisible(Object.assign({previewing: false, closing: false, shownBeforeClose: false,
   active: true, pamSeen: false, companion: ""}, o))
diff --git a/ssh-askpass/plugin/test-model.js b/ssh-askpass/plugin/test-model.js
index e8ec7c7..c9bfcb2 100644
--- a/ssh-askpass/plugin/test-model.js
+++ b/ssh-askpass/plugin/test-model.js
@@ -72,6 +72,17 @@ check(m.keyHint(false, 2), "Touch the blinking key to log in", "touch, two keys"
 check(m.longestLine("ab\nabcd\nabc"), "abcd", "longest line")
 check(m.longestLine(""), "", "no text")
 check(m.keyHint(true, 1), "Waiting for security key", "waiting, like the polkit card")
+check(m.keyHint(false, 1, true), "Scan your finger on the key", "a key with a fingerprint sensor")
+check(m.keyHint(false, 2, true), "Touch the blinking key to log in", "two keys: today's wording")
+check(m.keyHint(true, 1, true), "Waiting for security key", "waiting: no finger yet")
+check(m.fingerNote(3, 1), {text: "3 fingerprint tries left", level: "muted"}, "fingerprint tries")
+check(m.fingerNote(1, 1), {text: "1 fingerprint try left", level: "warn"}, "last fingerprint try")
+check(m.fingerNote(0, 1), {text: "0 fingerprint tries left", level: "warn"}, "none left: the key asks for its PIN")
+check(m.fingerNote(-1, 1), {text: "", level: "none"}, "unknown")
+check(m.fingerNote(3, 2), {text: "", level: "none"}, "two keys: no line")
+check(m.cardMessages({keyView: true, hint: "Scan your finger on the key", finger: {text: "1 fingerprint try left", level: "warn"}}),
+      [{text: "Scan your finger on the key", level: "muted"}, {text: "1 fingerprint try left", level: "warn"}], "touch view: hint, then tries")
+check(m.cardMessages({keyView: false, finger: {text: "3 fingerprint tries left", level: "muted"}}), [], "no fingerprint tries off the key view")
 
 check(m.replyPathOk("/run/user/1000/omarchy-auth-prompts/ssh-askpass/r.0a1b2c3d4e5f"), true, "new path")
 check(m.replyPathOk("/run/user/1000/ssh-askpass/r.0a1b2c3d4e5f"), false, "old path refused")
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keys_args.py tests/test_gate.py tests/test_turns_v2.py \
    tests/test_askpass.py tests/test_polkit_session.py tests/test_polkit_card_wiring.py
(cd polkit-dialog && node test-model.js); (cd ssh-askpass/plugin && node test-model.js)
```

Expected: `55 failed, 147 passed` on `f021bc5` (with 16C already in, its extra Harness test fails the same way):
- `AttributeError: module 'keys' has no attribute 'parse_bio'` (and `REAL_SYSFS_HIDRAW`) (and `Reading.__init__() got an unexpected keyword argument 'bio'`) in `test_keys_args.py`
- `TypeError: TurnList.update() got an unexpected keyword argument 'bio'` and wrong-type entries still read in `test_turns_v2.py`
- `ValueError: not enough values to unpack` (the stub reading's `bio=` fails inside the gate, which then leaves no entry) and `assert None is False` (no `bio` in the entry) in `test_gate.py`
- `KeyError: 'bio'` and the context dicts in `test_askpass.py`
- `TypeError: Session.__init__() got an unexpected keyword argument 'bio'` for every Harness test in `test_polkit_session.py` (39)
- the missing `companionBio` wiring in `test_polkit_card_wiring.py`

Both JS runs stop at `AssertionError [ERR_ASSERTION]: a key with a fingerprint sensor`.

- [ ] **Step 3: Implement**

`lib/keys.py`, `lib/turns.py`, `lib/gate.py`, `lib/askpass.py`, `lib/polkit_session.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/lib/askpass.py b/lib/askpass.py
index e79da91..1e8f7bd 100644
--- a/lib/askpass.py
+++ b/lib/askpass.py
@@ -1,6 +1,7 @@
 """SSH_ASKPASS for the ntw.ssh-askpass dialog. Display only: the turn is taken by the ssh gate.
 
-The label, root warning and PIN tries come from the turn entry of this process's parent ssh
+The label, root warning, PIN tries and the key's fingerprint facts (bio, fingerprint tries) come
+from the turn entry of this process's parent ssh
 (pid and start time must match), never from the environment, which ProxyJump's inner ssh inherits;
 with no such entry the card says "unverified host". The PIN field is used only for ssh's own
 local prompt; anything a server sends is shown as text marked "Server asks:". Every prompt is
@@ -49,6 +50,8 @@ class Context(TypedDict):
     verified: bool
     pinRetries: int
     keyCount: int
+    bio: bool          # the gate's reading: a key with fingers enrolled (one key plugged in)
+    uvRetries: int     # its fingerprint tries, -1 when unknown
 
 
 def classify(prompt: str, askpass_prompt: str) -> Mode:
@@ -69,9 +72,12 @@ def context() -> Context:
     if parent is not None and parent.comm == "ssh":
         entry = TurnList().find_pid(parent.pid, parent.start)
     if entry is None:
-        return {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": count}
+        return {"label": "unverified host", "verified": False, "pinRetries": -1, "keyCount": count,
+                "bio": False, "uvRetries": -1}
+    one = count == 1
     return {"label": entry["label"], "verified": True,
-            "pinRetries": entry.get("pin_retries", -1) if count == 1 else -1, "keyCount": count}
+            "pinRetries": entry.get("pin_retries", -1) if one else -1, "keyCount": count,
+            "bio": one and entry.get("bio") is True, "uvRetries": entry.get("uv_retries", -1) if one else -1}
 
 
 def git_site(prompt: str, mode: Mode) -> str | None:
@@ -137,6 +143,7 @@ def payload(mode: Mode, prompt: str, ctx: Context, reply: str = "", clear: bool
                        "verified": ctx["verified"], "serverPrompt": mode == "server", "clear": clear,
                        "next": next_step(prompt) if mode in ("pin", "text") else "none",
                        "pinRetries": ctx["pinRetries"], "keyCount": ctx["keyCount"],
+                       "bio": ctx["bio"], "uvRetries": ctx["uvRetries"],
                        "labelStyle": os.environ.get("SSH_ASKPASS_LABEL_STYLE", ""), "reply": reply})
 
 
diff --git a/lib/gate.py b/lib/gate.py
index be0c208..9a83bb5 100644
--- a/lib/gate.py
+++ b/lib/gate.py
@@ -165,7 +165,8 @@ def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
             return
         reading = keys.single_device_reading()
         if reading is not None:
-            tl.update(seq, pin_retries=reading.retries, pin_plug=reading.plug)
+            tl.update(seq, pin_retries=reading.retries, pin_plug=reading.plug, bio=reading.bio,
+                      uv_retries=reading.uv_retries)
             if keys.check_replug(reading):
                 events.event("ssh-pin-blocked", "Unplug and replug the security key", f"SSH {label}",
                              who, detail="Three wrong PINs in a row: the key refuses PINs until it is "
diff --git a/lib/keys.py b/lib/keys.py
index 7632a51..fd0945f 100644
--- a/lib/keys.py
+++ b/lib/keys.py
@@ -5,6 +5,11 @@ Three wrong PINs in a row block a key's PIN until it is unplugged, but ssh tries
 login, so the drop shows only across turns: pin-retries.json keeps, per USB device (its sysfs
 path), the plug-in identity (busnum:devnum, new on every replug) and the highest count seen during
 that plug-in. A count 3 or more below it means the key wants a replug.
+
+The same record keeps the latest reading's fingerprint facts (spec v2.2): `bio` (the key reports
+`bioEnroll`: a fingerprint sensor with fingers enrolled, e.g. a YubiKey Bio) and `uv_retries` (its
+fingerprint tries). The polkit companion, which never opens the key, reads `bio` back for the one
+plugged-in key (plugged_bio).
 """
 
 from __future__ import annotations
@@ -22,6 +27,8 @@ import procs
 import settings
 
 _PIN = re.compile(r"^pin retries: (\d+)$", re.M)
+_UV = re.compile(r"^uv retries: (\d+)$", re.M)
+_OPTIONS = re.compile(r"^options: (.*)$", re.M)
 _AAGUID = re.compile(r"^aaguid: ([0-9a-f]{32})$", re.M)
 
 
@@ -31,9 +38,18 @@ class Reading:
     retries: int
     usb: str   # sysfs path of the USB device: the same key in the same port
     plug: str  # boot id + busnum:devnum: changes on every replug and every reboot
+    bio: bool = False                # `bioEnroll` among the options: fingers enrolled on the key
+    uv_retries: int | None = None    # fingerprint tries left ("uv retries: N"); None: undefined
+
+
+REAL_SYSFS_HIDRAW = "/sys/class/hidraw"
 
 
 def devices() -> list[str]:
+    """The FIDO nodes (from sysfs). None while the test flag is set and sysfs is the real one, so a
+    test never sees, reads the identity of, or counts the real key."""
+    if settings.test_flag() and fido_locks.SYSFS_HIDRAW == REAL_SYSFS_HIDRAW:
+        return []
     nodes, _ = fido_locks.fido_nodes()
     return sorted(nodes.values())
 
@@ -63,6 +79,18 @@ def parse_pin_retries(info: str) -> int | None:
     return int(m.group(1)) if m else None
 
 
+def parse_uv_retries(info: str) -> int | None:
+    m = _UV.search(info)
+    return int(m.group(1)) if m else None
+
+
+def parse_bio(info: str) -> bool:
+    """`bioEnroll` among the options (fido2-token prints a false option as `no<name>`: `nobioEnroll`
+    is a sensor with no finger enrolled, which cannot verify the user)."""
+    m = _OPTIONS.search(info)
+    return m is not None and "bioEnroll" in (o.strip() for o in m.group(1).split(","))
+
+
 def parse_aaguid(info: str) -> str | None:
     m = _AAGUID.search(info)
     return m.group(1) if m else None
@@ -94,37 +122,59 @@ def plug_identity(device: str) -> tuple[str, str] | None:
 
 
 def single_device_reading() -> Reading | None:
-    """PIN tries of the only FIDO device; None with no device, two or more, or no answer."""
+    """PIN tries (and the fingerprint facts) of the only FIDO device; None with no device, two or
+    more, or no answer."""
     found = devices()
     if len(found) != 1:
         return None
     info = token_info(found[0])
     retries = parse_pin_retries(info) if info else None
     identity = plug_identity(found[0])
-    if retries is None:
+    if info is None or retries is None:
         return None
     usb, plug = identity if identity is not None else ("", "")
-    return Reading(device=found[0], retries=retries, usb=usb, plug=plug)
+    return Reading(device=found[0], retries=retries, usb=usb, plug=plug, bio=parse_bio(info),
+                   uv_retries=parse_uv_retries(info))
 
 
 def _store() -> Path:
     return settings.state_dir() / "pin-retries.json"
 
 
+def _records() -> dict[str, object]:
+    """pin-retries.json's per-device records ({} when it is missing or not ours)."""
+    try:
+        data: object = json.loads(_store().read_text())
+    except (OSError, ValueError):
+        return {}
+    if isinstance(data, dict):
+        found = cast("dict[str, object]", data).get("devices")
+        if isinstance(found, dict):
+            return cast("dict[str, object]", found)
+    return {}
+
+
+def plugged_bio() -> bool:
+    """Whether the one plugged-in FIDO device's latest gate reading, during this plug-in, said `bio`.
+    Opens no device (sysfs and the state file). False with no device or two or more (the tries
+    line's single-key rule), no reading for this plug-in, or anything unreadable."""
+    found = devices()
+    identity = plug_identity(found[0]) if len(found) == 1 else None
+    if identity is None:
+        return False
+    rec = _records().get(identity[0])
+    if not isinstance(rec, dict):
+        return False
+    fields = cast("dict[str, object]", rec)
+    return fields.get("plug") == identity[1] and fields.get("bio") is True
+
+
 def check_replug(reading: Reading) -> bool:
     """Record this reading; True when the key's PIN is blocked until it is replugged."""
     if not reading.usb:
         return False
     path = _store()
-    records: dict[str, object] = {}
-    try:
-        data: object = json.loads(path.read_text())
-        if isinstance(data, dict):
-            found = cast("dict[str, object]", data).get("devices")
-            if isinstance(found, dict):
-                records = cast("dict[str, object]", found)
-    except (OSError, ValueError):
-        pass
+    records = _records()
     rec = records.get(reading.usb)
     baseline = reading.retries
     if isinstance(rec, dict):
@@ -132,7 +182,10 @@ def check_replug(reading: Reading) -> bool:
         old = fields.get("baseline")
         if fields.get("plug") == reading.plug and type(old) is int and old > reading.retries:
             baseline = old
-    records[reading.usb] = {"plug": reading.plug, "baseline": baseline}
+    record: dict[str, object] = {"plug": reading.plug, "baseline": baseline, "bio": reading.bio}
+    if reading.uv_retries is not None:
+        record["uv_retries"] = reading.uv_retries
+    records[reading.usb] = record
     try:
         path.parent.mkdir(parents=True, exist_ok=True)
         tmp = path.with_name(f".pin-retries.{os.getpid()}")
diff --git a/lib/polkit_session.py b/lib/polkit_session.py
index b82f2a2..d5a3dc5 100644
--- a/lib/polkit_session.py
+++ b/lib/polkit_session.py
@@ -32,6 +32,10 @@ Rules:
 - only stdin EOF (the flow really ended) leaves a tombstone. An internal error, or SIGTERM, shows
   the card and exits leaving the entry as it is: the waiter sees the companion gone and runs
   pam_u2f. At start, toasts of companions and waiters that were killed are dismissed.
+
+Every stdout line also carries `"bio": true|false` (spec v2.2): the one plugged-in key's latest gate
+reading (keys.plugged_bio, read from the state file: the companion never opens the key) says it has
+a fingerprint sensor with fingers enrolled; the card then asks for a finger.
 """
 
 from __future__ import annotations
@@ -88,8 +92,9 @@ class Session:
                  notice: notices.WaitingNotice, emit: Callable[[dict[str, object]], None],
                  now: Callable[[], float] = time.time, claim_wait: float | None = None,
                  cancel_ack: float | None = None, quiet: Callable[[], bool] | None = None,
-                 mono: Callable[[], float] = time.monotonic) -> None:
+                 mono: Callable[[], float] = time.monotonic, bio: Callable[[], bool] | None = None) -> None:
         self.tl: TurnList = tl
+        self.bio: Callable[[], bool] = bio or keys.plugged_bio
         # stdin has nothing unread: checked after the scan, right before a claim. Quickshell ends a
         # flow (our EOF) before it starts the next one, so a helper seen in a scan taken while
         # stdin was still quiet cannot be the next request's.
@@ -106,7 +111,7 @@ class Session:
         self.claim_wait: float = settings.seconds("claim_wait") if claim_wait is None else claim_wait
         self.cancel_ack: float = settings.seconds("cancel_ack") if cancel_ack is None else cancel_ack
         self.state: str = "starting"
-        self.shown: tuple[str, int, str, str] | None = None
+        self.shown: tuple[str, int, str, str, bool] | None = None
         self.cancel_at: float | None = None
         self.restart_at: float | None = None
         self.marked: bool = False
@@ -123,11 +128,12 @@ class Session:
         return max(0.0, self.now() - self.entry["since"])
 
     def _say(self, state: str, *, place: int = 0, blocked_by: str = "", reason: str = "") -> None:
-        if self.shown == (state, place, blocked_by, reason):
+        bio = self.bio()
+        if self.shown == (state, place, blocked_by, reason, bio):
             return
-        self.shown = (state, place, blocked_by, reason)
+        self.shown = (state, place, blocked_by, reason, bio)
         self.emit({"state": state, "place": place, "blockedBy": blocked_by,
-                   "waitedMs": round(self._waited() * 1000), "reason": reason})
+                   "waitedMs": round(self._waited() * 1000), "reason": reason, "bio": bio})
 
     def _ours_use_the_key(self, world: World) -> bool:
         """The scan classifies any key use for one of this request's listed helpers (F07): its flock,
@@ -377,7 +383,8 @@ def run(stdin: int = 0, stdout: int = 1) -> int:
             return not select.select([stdin], [], [], 0)[0]
 
         session = Session(tl, entry, may_hide=system_checks.may_hide(agent=agent.pid),
-                          notice=notices.WaitingNotice(token, click), emit=emit, quiet=quiet)
+                          notice=notices.WaitingNotice(token, click), emit=emit, quiet=quiet,
+                          bio=keys.plugged_bio)
         uid = os.getuid()
         debounce = keyuse.Debounce()
         watch = KeyWatch()
diff --git a/lib/turns.py b/lib/turns.py
index 8fd49a4..be5566a 100644
--- a/lib/turns.py
+++ b/lib/turns.py
@@ -5,8 +5,8 @@ turns/.lock. The lock is taken non-blocking with retries up to a deadline (LockT
 callers fail open) and is never held while sleeping.
 
 Two formats live side by side. ssh and pkexec entries stay version 1, so a C1 process still
-running reads them (C1's validator accepts extra keys: owners, checking, pin_plug, token,
-cancel_requested). An ssh/pkexec entry lives while its process lives (pid and start time, not a
+running reads them (C1's validator accepts extra keys: owners, checking, pin_plug, bio, uv_retries,
+token, cancel_requested). An ssh/pkexec entry lives while its process lives (pid and start time, not a
 zombie); a pkexec entry in state "locked" lives while a process *holds* (not waits for) an FLOCK
 on pkexec.lock; an ssh entry whose ssh has ended stays alive while `checking` (the wrong-PIN check
 inside the turn) and one of its `owners` lives. polkit entries are version 2 (a C1 process ignores
@@ -67,6 +67,8 @@ class Entry(TypedDict):
     pid_start: int
     pin_retries: NotRequired[int]
     pin_plug: NotRequired[str]              # keys.Reading.plug at the gate's reading
+    bio: NotRequired[bool]                  # keys.Reading.bio: the key has fingers enrolled
+    uv_retries: NotRequired[int]            # keys.Reading.uv_retries: its fingerprint tries
     owners: NotRequired[list[list[int]]]    # [pid, start] of our own processes on this entry
     checking: NotRequired[bool]             # the wrong-PIN check runs inside the turn
     token: NotRequired[str]                 # the waiting notification's fixed summary token
@@ -127,12 +129,13 @@ def _valid_v1(d: dict[str, object]) -> Entry | None:
         return None
     if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
         return None
-    if "pin_retries" in d and type(d["pin_retries"]) is not int:
-        return None
+    for key in ("pin_retries", "uv_retries"):
+        if key in d and type(d[key]) is not int:
+            return None
     for key in ("pin_plug", "token"):
         if key in d and not isinstance(d[key], str):
             return None
-    for key in ("checking", "cancel_requested"):
+    for key in ("checking", "cancel_requested", "bio"):
         if key in d and type(d[key]) is not bool:
             return None
     if "owners" in d:
@@ -433,7 +436,8 @@ class TurnList:
         return entry
 
     def update(self, seq: int, *, state: State | None = None, pin_retries: int | None = None,
-               pin_plug: str | None = None, checking: bool | None = None, token: str | None = None,
+               pin_plug: str | None = None, bio: bool | None = None, uv_retries: int | None = None,
+               checking: bool | None = None, token: str | None = None,
                add_owner: tuple[int, int] | None = None) -> bool:
         """Change an ssh or pkexec entry; False if it is gone (or is not one)."""
         with self.locked():
@@ -446,6 +450,10 @@ class TurnList:
                 entry["pin_retries"] = pin_retries
             if pin_plug is not None:
                 entry["pin_plug"] = pin_plug
+            if bio is not None:
+                entry["bio"] = bio
+            if uv_retries is not None:
+                entry["uv_retries"] = uv_retries
             if checking is not None:
                 entry["checking"] = checking
             if token is not None:
```

The SSH card: `ssh-askpass/plugin/AskpassModel.js` and `ssh-askpass/plugin/shell.qml` (a unified diff; `git apply` takes it as is). QML shows text only as `Text.PlainText`; the new lines reuse the existing message box:

```diff
diff --git a/ssh-askpass/plugin/AskpassModel.js b/ssh-askpass/plugin/AskpassModel.js
index 1c1eccc..c686212 100644
--- a/ssh-askpass/plugin/AskpassModel.js
+++ b/ssh-askpass/plugin/AskpassModel.js
@@ -9,6 +9,15 @@ function pinNote(retries, keyCount) {
   return {text: n + " PIN tries left", level: "muted"}
 }
 
+// The tries line of a key with a fingerprint sensor (spec v2.2), on the touch view: fingerprint tries
+// (when they run out the key asks for its PIN instead). Only with exactly one key plugged in.
+function fingerNote(retries, keyCount) {
+  var n = Number(retries)
+  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
+  if (n === 1) return {text: "1 fingerprint try left", level: "warn"}
+  return {text: n + " fingerprint tries left", level: n === 0 ? "warn" : "muted"}
+}
+
 // `auth-turn list --json` output -> its entries (an empty list for anything unexpected).
 function queueEntries(text) {
   try {
@@ -104,10 +113,12 @@ function afterSubmit(mode, next) {
   return {view: "close", ms: 0}
 }
 
-// The line under the key: the touch request, or, while the card holds for ssh's next prompt, the
-// polkit card's waiting text (the key dimmed and still, no field).
-function keyHint(waiting, keyCount) {
+// The line under the key: the touch request (a finger on a key with a fingerprint sensor, `bio`,
+// with one key plugged in), or, while the card holds for ssh's next prompt, the polkit card's
+// waiting text (the key dimmed and still, no field).
+function keyHint(waiting, keyCount, bio) {
   if (waiting) return "Waiting for security key"
+  if (bio === true && keyCount === 1) return "Scan your finger on the key"
   return keyCount > 1 ? "Touch the blinking key to log in" : "Touch your security key to log in"
 }
 
@@ -142,12 +153,15 @@ function previewQueue(entries) {
 
 // What the card says besides its field or icon, in one box under the card (the card itself keeps
 // two fixed sizes, the icon square and the input field): the touch or waiting line on the icon
-// card, the PIN tries, the prompt's detail (host, fingerprint, key file, a long question), and
-// the queue line. Each: {text, level} with level muted | text | warn | error.
+// card and a fingerprint key's tries under it, the PIN tries, the prompt's detail (host,
+// fingerprint, key file, a long question), and the queue line. Each: {text, level} with level
+// muted | text | warn | error.
 function cardMessages(o) {
   o = o || {}
   var out = []
   if (o.keyView && o.hint) out.push({text: String(o.hint), level: "muted"})
+  if (o.keyView && o.finger && o.finger.level !== "none" && o.finger.text)
+    out.push({text: String(o.finger.text), level: o.finger.level})
   if (!o.keyView && o.pin && o.pin.level !== "none" && o.pin.text)
     out.push({text: String(o.pin.text), level: o.pin.level === "critical" ? "error" : o.pin.level})
   if (!o.keyView && o.detail) out.push({text: String(o.detail), level: "text"})
@@ -163,6 +177,7 @@ function replyPathOk(path) {
 if (typeof module !== "undefined" && module.exports) {
   module.exports = {
     pinNote: pinNote,
+    fingerNote: fingerNote,
     queueEntries: queueEntries,
     nextLine: nextLine,
     labelText: labelText,
diff --git a/ssh-askpass/plugin/shell.qml b/ssh-askpass/plugin/shell.qml
index 217aeb1..a8989a5 100644
--- a/ssh-askpass/plugin/shell.qml
+++ b/ssh-askpass/plugin/shell.qml
@@ -3,7 +3,8 @@
 // omarchy-ssh-askpass (OpenSSH's SSH_ASKPASS) summons this panel with a JSON
 // payload; nothing secret travels in it:
 //   {"mode":"pin"|"text"|"touch", "prompt":"...", "label":"...", "verified":bool,
-//    "serverPrompt":bool, "clear":bool, "pinRetries":int, "keyCount":int, "labelStyle":"...", "reply":"<fifo>"}
+//    "serverPrompt":bool, "clear":bool, "pinRetries":int, "keyCount":int, "bio":bool, "uvRetries":int,
+//    "labelStyle":"...", "reply":"<fifo>"}
 // The label is trusted only when "verified" (it came from the ssh's turn entry). All text is
 // shown as plain text.
 // For pin/text the typed answer goes back through the reply FIFO (a 0600 pipe in
@@ -67,6 +68,10 @@ Item {
   // Answered, holding the card for the predicted next prompt.
   property bool waiting: false
   property int pinRetries: -1
+  // The gate's reading of the one plugged-in key (spec v2.2): a fingerprint sensor with fingers
+  // enrolled, and its fingerprint tries. The touch view then asks for a finger and counts those.
+  property bool bio: false
+  property int uvRetries: -1
   // "Next: ..." from `auth-turn list --json`, polled while the card is open.
   property string queueText: ""
   property string replyPath: ""
@@ -92,13 +97,15 @@ Item {
   readonly property bool rootLogin: AskpassModel.warnUnverified(verified, kind) || (kind !== "git" && /^root@/.test(label))
   readonly property var pinInfo: AskpassModel.pinNote(mode === "pin" ? pinRetries : -1, keyCount)
   readonly property bool pinNoteShown: pinInfo.level !== "none" && !waiting
+  readonly property var fingerInfo: AskpassModel.fingerNote(bio && touchMode ? uvRetries : -1, keyCount)
+  readonly property bool fingerNoteShown: fingerInfo.level !== "none" && !waiting
   // Shown in clear: a host-key question, or what the askpass marked "clear" (a git username);
   // every other answer (PIN, server password, key passphrase) is masked.
   readonly property bool clearText: AskpassModel.showClear(mode, serverPrompt, prompt, clearPrompt)
   // Same glyph and hint as the polkit dialog: [polkit] security-key-icon / -hint in shell.toml.
   readonly property string securityKeyGlyph: glyphFromSetting(Color.shellValues["polkit.security-key-icon"], "U+F43D")
   // Always shown (unlike polkit's optional hint): say what the touch is for.
-  readonly property string touchHint: AskpassModel.keyHint(waiting, keyCount)
+  readonly property string touchHint: AskpassModel.keyHint(waiting, keyCount, bio)
   // Two card sizes only, as in the polkit dialog: a square that frames the key, and a wide input
   // card (room for a long passphrase; longer input scrolls). Everything else the card says goes
   // in the message box under it.
@@ -112,6 +119,7 @@ Item {
   // The lines above the question (host, fingerprint), shown in full under the card.
   readonly property string promptDetail: AskpassModel.promptDetail(mode, prompt, serverPrompt, questionFits)
   readonly property var messages: AskpassModel.cardMessages({keyView: keyView, hint: touchHint,
+                                                              finger: fingerNoteShown ? fingerInfo : null,
                                                               pin: pinNoteShown ? pinInfo : null,
                                                               detail: promptDetail, queue: queueText})
 
@@ -160,6 +168,9 @@ Item {
     keyCount = isFinite(n) && n >= 0 && n < 100 ? n : 0
     var r = Math.round(Number(p.pinRetries))
     pinRetries = isFinite(r) && r >= 0 && r < 100 ? r : -1
+    bio = p.bio === true
+    var u = Math.round(Number(p.uvRetries))
+    uvRetries = isFinite(u) && u >= 0 && u < 100 ? u : -1
     labelStyleOverride = ["reverse", "plain"].indexOf(String(p.labelStyle || "")) === -1 ? "" : String(p.labelStyle)
     preview = p.preview === true
     previewOpts = AskpassModel.previewOptions(preview ? p : {})
```

The polkit card: `polkit-dialog/PolkitModel.js` and `polkit-dialog/PolkitAgent.qml` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitAgent.qml b/polkit-dialog/PolkitAgent.qml
index 0310f7e..78495aa 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -72,6 +72,9 @@ Item {
   // Any PAM conversation event shows the card at once, whatever the companion says
   // (PolkitModel.cardVisible): PAM speaks only after the root waiter let pam_u2f run or skipped it.
   property string companionState: ""
+  // The companion's `bio` (spec v2.2): the plugged-in key has a fingerprint sensor, so the hint asks
+  // for a finger. It never opens the key; false without a reading.
+  property bool companionBio: false
   property bool pamSeen: false
   property bool inputGuard: false
   property bool shownBeforeClose: false
@@ -135,7 +138,7 @@ Item {
   readonly property string securityKeyGlyph: PolkitModel.glyphFromSetting(Color.shellValues["polkit.security-key-icon"], "U+F43D")
   // FIDO devices plugged in, refreshed per request, to word the default hint.
   property int securityKeyDeviceCount: 0
-  readonly property string securityKeyHint: PolkitModel.securityKeyHint(Color.shellValues["polkit.security-key-hint"], securityKeyDeviceCount)
+  readonly property string securityKeyHint: PolkitModel.securityKeyHint(Color.shellValues["polkit.security-key-hint"], securityKeyDeviceCount, companionBio)
   // One line under the key: the touch hint in key mode (if enabled), or a status while pending.
   readonly property string statusText: PolkitModel.securityKeyStatusText({
     keyMode: showSecurityKeyGlyph,
@@ -199,6 +202,7 @@ Item {
 
   function resetSnapshot() {
     companionState = ""
+    companionBio = false
     pamSeen = false
     currentMessage = ""
     currentPrompt = ""
@@ -276,6 +280,7 @@ Item {
     responseRequired = st.responseRequired
     securityKeyCueSeen = st.cueSeen
     securityKeyDeviceCount = st.deviceCount
+    companionBio = st.bio
     securityKeyDevicesCounted = true
     pendingRevealed = st.mode === "waiting"
     securityKeyOtherHolder = st.otherHolder
@@ -377,6 +382,7 @@ Item {
     c.said = msg.state
     var flow = polkitAgent.flow
     if (!flow || String(flow.cookie || "") !== cookie) return
+    companionBio = msg.bio
     if (msg.state === "cancelled") cancelFromCompanion(msg.reason)
     else companionState = msg.state
   }
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index dd382e8..41b6e4e 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -100,11 +100,14 @@ function fidoDeviceCount(listOutput) {
 // [polkit] security-key-hint in shell.toml: custom text, or `none` for the
 // icon alone. PAM never says which device it is waiting on, and pam_u2f asks
 // plugged-in keys one at a time, so with several keys only the blinking one
-// is the right one to touch.
-function securityKeyHint(setting, deviceCount) {
+// is the right one to touch. `bio` (from the companion: the one plugged-in
+// key's latest reading says it has a fingerprint sensor with fingers enrolled)
+// asks for a finger instead, as the SSH card does.
+function securityKeyHint(setting, deviceCount, bio) {
   var s = String(setting || "").replace(/^\s+|\s+$/g, "")
   if (s.toLowerCase() === "none") return ""
   if (s) return s
+  if (bio === true && deviceCount === 1) return "Scan your finger on the key"
   return deviceCount > 1 ? "Touch the blinking key" : "Touch your security key"
 }
 
@@ -329,6 +332,7 @@ function previewState(p) {
     fingerprint: mode === "fingerprint",
     cueSeen: mode === "key" || mode === "pin",
     deviceCount: isFinite(n) && n >= 0 && n < 10 ? n : 1,
+    bio: mode === "key" && p.bio === true,
     otherHolder: mode === "waiting" ? previewText(p.otherHolder, 60) : "",
     inUseBy: mode === "password" ? previewText(p.inUseBy, 60) : "",
     orphanLabel: mode === "waiting" ? previewText(p.orphanLabel, 120) : "",
@@ -367,13 +371,13 @@ function companionStartLine(cookie, message, actionId) {
                          actionId: String(actionId || "")}) + "\n"
 }
 
-// One stdout line -> {state, place, blockedBy, waitedMs, reason}, or null for anything else.
+// One stdout line -> {state, place, blockedBy, waitedMs, reason, bio}, or null for anything else.
 function companionMessage(line) {
   var m
   try { m = JSON.parse(String(line || "")) } catch (e) { return null }
   if (!m || COMPANION_STATES.indexOf(m.state) === -1) return null
   return {state: m.state, place: Number(m.place) || 0, blockedBy: String(m.blockedBy || ""),
-          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || "")}
+          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || ""), bio: m.bio === true}
 }
 
 // Whether the card (its window) is up. companion: "" (started, nothing said yet), "none" (no
```

The contact sheet's preview cards, `tools/contact_sheet.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/tools/contact_sheet.py b/tools/contact_sheet.py
index 4a717d8..ecb851e 100755
--- a/tools/contact_sheet.py
+++ b/tools/contact_sheet.py
@@ -67,6 +67,10 @@ CARDS: list[Card] = [
     _ssh("SSH: PIN, plain label", labelStyle="plain"),
     _ssh("SSH: touch, one key", mode="touch", prompt="Confirm user presence for key ED25519-SK"),
     _ssh("SSH: touch, two keys", mode="touch", prompt="Confirm user presence for key ED25519-SK", keyCount=2),
+    _ssh("SSH: fingerprint key", mode="touch", prompt="Confirm user presence for key ED25519-SK", bio=True,
+         uvRetries=3),
+    _ssh("SSH: fingerprint key, last try", mode="touch", prompt="Confirm user presence for key ED25519-SK",
+         bio=True, uvRetries=1),
     _ssh("SSH: waiting for the key", waiting=True),
     _ssh("SSH: host-key question", mode="text", prompt=HOST_KEY),
     _ssh("SSH: key passphrase", mode="text", prompt=f"Enter passphrase for key '{KEY}': "),
@@ -83,6 +87,7 @@ CARDS: list[Card] = [
     _polkit("polkit: security key PIN", mode="pin"),
     _polkit("polkit: touch, one key", mode="key", deviceCount=1),
     _polkit("polkit: touch, two keys", mode="key", deviceCount=2),
+    _polkit("polkit: fingerprint key", mode="key", deviceCount=1, bio=True),
     _polkit("polkit: waiting for the key", mode="waiting"),
     _polkit("polkit: key held by ssh", mode="waiting", otherHolder="ssh"),
     _polkit("polkit: cancelled request holds the key", mode="waiting",
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keys_args.py tests/test_gate.py tests/test_turns_v2.py \
    tests/test_askpass.py tests/test_polkit_session.py tests/test_polkit_card_wiring.py
/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null
/usr/lib/qt6/bin/qmlformat ssh-askpass/plugin/shell.qml >/dev/null
make gate
make test
```

Expected: both `qmlformat` runs silent with exit 0; `make gate` clean; `make test` passes with **+15 pytest, +10 polkit model tests, +10 askpass model tests**: `707 passed`, `186 model tests pass`, `86 askpass model tests pass`, `all passed` after 16A (`633`/`186`/`86` on `f021bc5` alone).

- [ ] **Step 5: Commit**

```bash
git add lib/keys.py lib/turns.py lib/gate.py lib/askpass.py lib/polkit_session.py \
        ssh-askpass/plugin/AskpassModel.js ssh-askpass/plugin/shell.qml ssh-askpass/plugin/test-model.js \
        polkit-dialog/PolkitModel.js polkit-dialog/PolkitAgent.qml polkit-dialog/test-model.js tools/contact_sheet.py \
        tests/test_keys_args.py tests/test_gate.py tests/test_turns_v2.py tests/test_askpass.py \
        tests/test_polkit_session.py tests/test_polkit_card_wiring.py
git commit -q -m "C2 task 16B: keys with a fingerprint sensor: bio and fingerprint tries from the gate's reading to both cards

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FXZUZBQoWgpbf6kY7bDzZm"
```

---

### Task 16C: hold a new polkit card back up to 0.3 s while its companion confirms (no show-then-hide)

Spec v2.3 replaces the brief show-then-hide. Until it has confirmed, the companion says `starting`, not a provisional `turn`. The card keeps a new request without a window (no layer, scrim, focus or keyboard grab) for up to `HOLD_BACK_MS` = 300 ms after `beginFlow`, as long as the companion has said nothing or `starting`:
- confirmed `waiting` within that time: the card never appears;
- a PAM event first, `turn`, or no companion: shown at once (the PAM invariant is unchanged);
- no confirmation within 0.3 s: shown, as before.

The input guard still covers the first show. This task is independent of 16A and 16B.

**Files:**
- Modify: `lib/polkit_session.py` (`Session.show()` says `starting`; module and class docstrings)
- Modify: `polkit-dialog/PolkitModel.js` (`HOLD_BACK_MS`, `holdBackMs()`, `"starting"` in `COMPANION_STATES`, `cardVisible({..., holding})`)
- Modify: `polkit-dialog/PolkitAgent.qml` (`holdingBack`, `holdBackTimer`, `beginFlow`, the `dialogVisible` binding, `companionExited`)
- Test (modify): `tests/test_polkit_session.py`, `tests/test_polkit_card_wiring.py`, `polkit-dialog/test-model.js`

**Interfaces:**
- Consumes: `Session.show()` (its callers in `tick()` are unchanged: not claimed, or the waiter not seen, within `claim_wait`); the card's `beginFlow`, `armInputGuard`/`onDialogVisibleChanged`, `companionSaid`/`companionExited`.
- Produces:
  - companion stdout state `"starting"` (before anything is confirmed; never after `waiting` or `turn`)
  - `PolkitModel.HOLD_BACK_MS = 300`, `PolkitModel.holdBackMs() -> 300`
  - `PolkitModel.cardVisible(o)` with `o.holding`:
    - `""`/`"starting"` → `!holding`
    - `"waiting"`/`"cancelled"` → false
    - `"turn"`/`"none"`/PAM spoke → true
    - `o.appeared` (this request's card has been up) → true until `closing` (controller ruling: a late `waiting` never hides it)
  - QML `holdingBack` (true from `beginFlow` for 300 ms), `cardAppeared` (set when the window appears, reset only by `beginFlow`)

- [ ] **Step 1: Write the failing tests**

Modify the two test files and the polkit model test. Each block is a unified diff; `git apply` takes it as is on `f021bc5`, with or without 16A and 16B:

```diff
diff --git a/tests/test_polkit_session.py b/tests/test_polkit_session.py
index 439d68d..330e624 100644
--- a/tests/test_polkit_session.py
+++ b/tests/test_polkit_session.py
@@ -116,33 +116,34 @@ def test_helpers_of_another_agent_are_not_claimed(tmp_path: Path) -> None:
     h = Harness(tmp_path)
     h.tick(helpers=[(7001, 5001, 42, 999)], busy=[BRAVE])
     assert h.entry()["helpers"] == []
-    assert h.states() == [("turn", SHOWN)]                    # shown until its own helper is claimed
+    assert h.states() == [("starting", SHOWN)]                # not confirmed until its own helper is claimed
 
 
 SHOWN = "no helper with a running waiter claimed yet"
 
 
 def test_shown_until_claimed_then_the_turn_for_good_after_the_claim_wait(tmp_path: Path) -> None:
-    """Controller ruling 2: no hidden period before the claim; the card is shown (turn)."""
+    """Spec v2.3: `starting` until claimed (the card holds back 0.3 s, then shows), then the turn."""
     h = Harness(tmp_path)
     h.tick(busy=[BRAVE])
     h.tick(1.0, busy=[BRAVE])
-    assert h.states() == [("turn", SHOWN)]
+    assert h.states() == [("starting", SHOWN)]
     h.tick(1.1, busy=[BRAVE])
-    assert h.states() == [("turn", SHOWN), ("turn", "no helper claimed")]
+    assert h.states() == [("starting", SHOWN), ("turn", "no helper claimed")]
     h.tick(0.5, helpers=[MINE], busy=[BRAVE])                 # a claim now never hides it again
     assert h.states()[-1] == ("turn", "no helper claimed")
 
 
 def test_shown_then_hidden_once_the_helper_and_its_waiter_are_seen(tmp_path: Path) -> None:
-    """The brief show-then-hide: the card shows at once, the claim (and the waiter) arrive later."""
+    """Spec v2.3: `starting` (the card holds its window back), then `waiting` once the claim and
+    the waiter arrive (measured ≈ 0.1 s: within the card's 0.3 s, so it never appears)."""
     h = Harness(tmp_path)
     h.tick(busy=[BRAVE])
     h.tick(0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])   # claimed; pam_exec not started yet
-    assert h.states() == [("turn", SHOWN)]
+    assert h.states() == [("starting", SHOWN)]
     assert h.entry()["helpers"] == [[7000, 5000, 41]]
     h.tick(0.1, helpers=[MINE], busy=[BRAVE])
-    assert [m["state"] for m in h.out] == ["turn", "waiting"]
+    assert [m["state"] for m in h.out] == ["starting", "waiting"]
 
 
 def test_a_waiter_that_stops_running_shows_the_card_for_good(tmp_path: Path) -> None:
@@ -707,3 +708,13 @@ def test_no_claim_while_stdin_has_unread_words(tmp_path: Path) -> None:
     h.session.quiet = lambda: True
     h.tick(0.1, helpers=[MINE], busy=[BRAVE])
     assert h.entry()["helpers"] == [[7000, 5000, 41]]
+
+
+def test_starting_is_only_said_before_anything_is_confirmed(tmp_path: Path) -> None:
+    """Spec v2.3: `starting` never follows `waiting` or `turn`; a definite answer is said as such
+    (`turn` shows the card at once, whatever the hold-back)."""
+    h = Harness(tmp_path)
+    h.tick(helpers=[MINE], busy=[BRAVE])                       # confirmed in the first scan: waiting
+    h.tick(0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])   # its waiter gone: the turn for good
+    h.tick(0.1, busy=[BRAVE])
+    assert [m["state"] for m in h.out] == ["waiting", "turn"]
```

```diff
diff --git a/tests/test_polkit_card_wiring.py b/tests/test_polkit_card_wiring.py
index 0bf4952..7f14084 100644
--- a/tests/test_polkit_card_wiring.py
+++ b/tests/test_polkit_card_wiring.py
@@ -82,3 +82,34 @@ def test_a_companion_that_never_started_is_cleaned_up_and_state_resets() -> None
     reset = body("resetSnapshot")
     assert 'companionState = ""' in reset
     assert "pamSeen = false" in reset
+
+
+def test_a_new_request_holds_its_window_back_while_the_companion_confirms() -> None:
+    """Spec v2.3: up to 0.3 s without a window from beginFlow; the input guard is armed there too
+    and again when the window appears (onDialogVisibleChanged)."""
+    begin = body("beginFlow")
+    assert "holdingBack = true" in begin
+    assert "holdBackTimer.restart()" in begin
+    assert begin.index("holdingBack = true") < begin.index("startCompanion(")
+    assert "companion: companionState, holding: holdingBack," in QML
+    assert "interval: PolkitModel.holdBackMs()" in QML
+    assert "onTriggered: root.holdingBack = false" in QML
+    assert "armInputGuard()" in body("onDialogVisibleChanged")
+
+
+def test_a_companion_that_exits_before_confirming_shows_the_card() -> None:
+    assert 'companionState === "starting"' in body("companionExited")
+
+
+def test_a_card_that_appeared_stays_until_the_request_ends() -> None:
+    """Controller ruling on v2.3: a companion's "waiting" after the card appeared never hides it; the
+    flag is set whenever the window appears, reset only when a new request begins, and never by
+    what the companion says."""
+    assert "appeared: cardAppeared})" in QML
+    shown = body("onDialogVisibleChanged")
+    assert shown.index("cardAppeared = true") < shown.index("armInputGuard()")
+    begin = body("beginFlow")
+    assert begin.index("cardAppeared = false") < begin.index("startCompanion(")
+    assert begin.index("if (dialogVisible) cardAppeared = true") > begin.index("pamEvent()")
+    assert "cardAppeared" not in body("companionSaid")
+    assert "cardAppeared" not in body("cancelFromCompanion")
```

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 5e6be31..3458989 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -236,7 +236,20 @@ check(m.companionMessage('{"state":"bogus"}'), null, "unknown state ignored")
 check(m.companionMessage("not json"), null, "garbage ignored")
 const vis = (o) => m.cardVisible(Object.assign({previewing: false, closing: false, shownBeforeClose: false,
   active: true, pamSeen: false, companion: ""}, o))
-check(vis({}), true, "nothing said yet: shown (no hidden period before the claim)")
+check(vis({}), true, "nothing said yet, after the hold-back: shown")
+check(vis({holding: true}), false, "spec v2.3: nothing said yet within 0.3 s: held back")
+check(vis({holding: true, companion: "starting"}), false, "not confirmed within 0.3 s: held back")
+check(vis({holding: false, companion: "starting"}), true, "no confirmation within 0.3 s: shown")
+check(vis({holding: true, companion: "waiting"}), false, "confirmed waiting: never shown")
+check(vis({holding: false, companion: "waiting"}), false, "confirmed waiting stays hidden past 0.3 s")
+check(vis({holding: true, pamSeen: true}), true, "a PAM event first: shown at once")
+check(vis({holding: true, companion: "starting", pamSeen: true}), true, "a PAM event beats the hold-back")
+check(vis({holding: true, companion: "turn"}), true, "turn: shown at once")
+check(vis({holding: true, companion: "none"}), true, "no companion: shown at once")
+check(vis({holding: true, companion: "cancelled"}), false, "cancelled within 0.3 s: never flashes")
+check(m.holdBackMs(), 300, "the hold-back is 0.3 s")
+check(m.holdBackMs() < m.inputGuardMs(), true, "the input guard still covers the first show")
+check(m.companionMessage('{"state":"starting","reason":"x"}').state, "starting", "starting parsed")
 check(vis({companion: "waiting"}), false, "waiting: no window")
 check(vis({companion: "waiting", pamSeen: true}), true, "a PAM message while waiting shows the card")
 check(vis({companion: "turn"}), true, "turn: shown")
@@ -246,7 +259,12 @@ check(vis({active: false}), false, "no request")
 check(vis({closing: true, shownBeforeClose: false}), false, "closing a hidden request: no flash")
 check(vis({closing: true, shownBeforeClose: true, active: false}), true, "closing a shown card: fades as today")
 check(vis({previewing: true, active: false}), true, "preview")
-check(vis({companion: "turn"}) && !vis({companion: "waiting"}), true, "show, then hide once claimed")
+check(vis({appeared: true, companion: "waiting"}), true, "ruling: a waiting after the card appeared never hides it")
+check(vis({appeared: true, companion: "waiting", holding: true}), true, "appeared stays, whatever the hold-back")
+check(vis({appeared: true, companion: "cancelled"}), true, "cancelled: the card closes through closing, never by vanishing")
+check(vis({appeared: true, closing: true, shownBeforeClose: true}), true, "answered or cancelled: it fades as today")
+check(vis({appeared: true, active: false}), false, "no request: nothing")
+check(vis({appeared: false, companion: "waiting"}), false, "never appeared and waiting: hidden")
 check(m.pamSpoke(null), false, "no flow")
 check(m.pamSpoke({isResponseRequired: false, inputPrompt: "", supplementaryMessage: "", failed: false}), false, "silent flow")
 check(m.pamSpoke({isResponseRequired: true}), true, "a prompt")
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_polkit_session.py tests/test_polkit_card_wiring.py
(cd polkit-dialog && node test-model.js)
```

Expected: 6 failed:
- `test_helpers_of_another_agent_are_not_claimed`, `test_shown_until_claimed_then_the_turn_for_good_after_the_claim_wait` and `test_shown_then_hidden_once_the_helper_and_its_waiter_are_seen` (`"turn"` said where `"starting"` is expected)
- `test_a_new_request_holds_its_window_back_while_the_companion_confirms`, `test_a_companion_that_exits_before_confirming_shows_the_card` and `test_a_card_that_appeared_stays_until_the_request_ends` (the QML wiring is missing)

`test_starting_is_only_said_before_anything_is_confirmed` already passes; it guards the order. On `f021bc5` alone the run ends `6 failed, 61 passed`. The JS run stops at `AssertionError [ERR_ASSERTION]: spec v2.3: nothing said yet within 0.3 s: held back`.

- [ ] **Step 3: Implement**

The companion, `lib/polkit_session.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/lib/polkit_session.py b/lib/polkit_session.py
index b82f2a2..29a2143 100644
--- a/lib/polkit_session.py
+++ b/lib/polkit_session.py
@@ -12,16 +12,17 @@ stdin (from the card):  first line  {"cookie": "...", "label": "Authorize runnin
                         cancel      the card cancelled the flow (Escape, the lock screen)
                         EOF         the flow ended
 stdout (to the card), one JSON line per change ("done" once, at EOF, when the flow really ended):
-                        {"state": "waiting"|"turn"|"cancelled"|"done", "place": 2,
+                        {"state": "starting"|"waiting"|"turn"|"cancelled"|"done", "place": 2,
                          "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "..."}
 
 Rules:
-- the card is shown (`turn`) until this request's current helper is claimed and its root waiter
-  (auth-turn-pam) is seen running under it, and only then may it hide (`waiting`), and only if
-  `system_checks.may_hide` holds (the waiter installed right above pam_u2f with `cue`, no talking
-  module first, the running Quickshell is the patched build, the helper sandbox lets the waiter
-  see the list). So a card can show for a moment and then hide; with nothing claimed after
-  `claim_wait`, or a waiter that stops running, the turn is for good;
+- until this request's current helper is claimed and its root waiter (auth-turn-pam) is seen
+  running under it, the companion says `starting` (spec v2.3: the card holds its window back for
+  up to 0.3 s, then shows); only then may it say `waiting` (the card stays hidden), and only if
+  `system_checks.may_hide` holds (the waiter installed with its PAM lines, `cue` on pam_u2f, no
+  talking module first, the running Quickshell is the patched build, the helper sandbox lets the
+  waiter see the list). `turn` shows the card at once; with nothing claimed after `claim_wait`, or
+  a waiter that stops running, the turn is for good;
 - while waiting: after `notice_grace` a critical notification, replaced on change, dismissed at
   the turn, the end or a cancel; a click (auth-turn cancel) cancels;
 - at the deadline (`polkit_limit` of total waiting): cancel, notify, log;
@@ -80,9 +81,9 @@ def read_world(tl: TurnList, uid: int, debounce: keyuse.Debounce) -> World:
 
 
 class Session:
-    """One request's decisions. States: "starting" (shown, not claimed yet: it may still hide),
-    "waiting" (hidden), "turn" (shown for good), "cancelled" (asked the card to cancel); `done` is
-    only said at EOF."""
+    """One request's decisions. States: "starting" (not confirmed yet: the card holds back for up
+    to 0.3 s, then shows; it may still hide), "waiting" (hidden), "turn" (shown for good),
+    "cancelled" (asked the card to cancel); `done` is only said at EOF."""
 
     def __init__(self, tl: TurnList, entry: PolkitEntry, *, may_hide: tuple[bool, str],
                  notice: notices.WaitingNotice, emit: Callable[[dict[str, object]], None],
@@ -165,9 +166,10 @@ class Session:
         self.notice.close(wait=False)
 
     def show(self, reason: str) -> None:
-        """Shown for now (not claimed yet, or its waiter not seen yet); it may still hide."""
+        """Not confirmed yet (not claimed, or its waiter not seen yet): `starting`, which the card
+        holds back for up to 0.3 s and then shows (spec v2.3); it may still hide."""
         self.state = "starting"
-        self._say("turn", reason=reason)
+        self._say("starting", reason=reason)
         self.notice.close(wait=False)
 
     def cancel(self, reason: str, v: Verdict | None = None, taker: str = "") -> None:
```

The card, `polkit-dialog/PolkitModel.js` and `polkit-dialog/PolkitAgent.qml` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitAgent.qml b/polkit-dialog/PolkitAgent.qml
index 0310f7e..ae943c4 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -67,8 +67,9 @@ Item {
   property var previewOpts: PolkitModel.previewOptions({})
   property var previewSaved: ({})
   // C2: each request has a companion (auth-turn polkit-session, one per cookie) that decides whether
-  // its card is up. The card shows at once; it hides only while the companion says "waiting" (its
-  // helper claimed and the root waiter seen running): no layer, scrim, focus or keyboard grab then.
+  // its card is up. A new request's window is held back up to 0.3 s (holdingBack, spec v2.3) while
+  // the companion confirms; it stays hidden while the companion says "waiting" (its helper claimed
+  // and the root waiter seen running): no layer, scrim, focus or keyboard grab then.
   // Any PAM conversation event shows the card at once, whatever the companion says
   // (PolkitModel.cardVisible): PAM speaks only after the root waiter let pam_u2f run or skipped it.
   property string companionState: ""
@@ -79,7 +80,7 @@ Item {
   property string queueText: ""
   readonly property bool dialogVisible: PolkitModel.cardVisible({previewing: previewing, closing: closing,
     shownBeforeClose: shownBeforeClose, active: polkitAgent.isActive, pamSeen: pamSeen,
-    companion: companionState})
+    companion: companionState, holding: holdingBack, appeared: cardAppeared})
   // We show one method at a time. Fingerprint owns the dialog while PAM is
   // waiting on the reader (lid open, sensor enrolled); the moment PAM asks for
   // a password — including immediately when the lid is shut and the clamshell
@@ -339,6 +340,9 @@ Item {
     refreshLidState()
     requestStartedMs = Date.now()
     pamSeen = false
+    cardAppeared = false
+    holdingBack = true
+    holdBackTimer.restart()
     armInputGuard()
     var companion = startCompanion(polkitAgent.flow)
     companionState = companion ? companion.said : "none"
@@ -346,6 +350,7 @@ Item {
     syncFromFlow()
     // Quickshell starts PAM before QML hears of the request: it may have spoken already.
     if (PolkitModel.pamSpoke(polkitAgent.flow)) pamEvent()
+    if (dialogVisible) cardAppeared = true    // up at once (PAM spoke, no companion): no change signal
     Qt.callLater(refocus)
   }
 
@@ -390,7 +395,8 @@ Item {
     c.destroy()
     // A companion that died while its card was hidden: show the card (today's behaviour).
     var flow = polkitAgent.flow
-    if (flow && String(flow.cookie || "") === cookie && (companionState === "" || companionState === "waiting"))
+    if (flow && String(flow.cookie || "") === cookie
+        && (companionState === "" || companionState === "starting" || companionState === "waiting"))
       companionState = "none"
   }
 
@@ -423,7 +429,21 @@ Item {
     closeTimer.restart()
   }
 
-  // Each time a request's card appears (its first show, the brief show before it hides, a show
+  // Spec v2.3: true for the first 0.3 s of a request, while its companion confirms "waiting"; the
+  // window is held back meanwhile (PolkitModel.cardVisible), never past it.
+  property bool holdingBack: false
+  // This request's card has been up: it stays until the request is answered or cancelled (a later
+  // "waiting" from the companion never hides it again). Reset in beginFlow.
+  property bool cardAppeared: false
+
+  Timer {
+    id: holdBackTimer
+    interval: PolkitModel.holdBackMs()
+    repeat: false
+    onTriggered: root.holdingBack = false
+  }
+
+  // Each time a request's card appears (its first show, after the hold-back or at once, and a show
   // after a hidden wait) it ignores keys for a moment, then clears its field: typing meant for
   // another window never lands in it, and an Escape meant elsewhere never cancels the request.
   function armInputGuard() {
@@ -433,6 +453,7 @@ Item {
 
   onDialogVisibleChanged: {
     if (!dialogVisible || previewing || closing || !polkitAgent.isActive) return
+    cardAppeared = true
     armInputGuard()
     Qt.callLater(refocus)
   }
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index dd382e8..0a0a535 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -359,7 +359,8 @@ function cardMessages(o) {
 // speaks only after the root waiter has let pam_u2f run (or skipped it), so the key can never ask
 // for a touch behind a hidden card.
 var INPUT_GUARD_MS = 400          // every time a request's card appears: keys ignored, then field cleared
-var COMPANION_STATES = ["waiting", "turn", "cancelled", "done"]
+var HOLD_BACK_MS = 300            // spec v2.3: a new request's window waits this long for "waiting"
+var COMPANION_STATES = ["starting", "waiting", "turn", "cancelled", "done"]
 
 // The first stdin line: the cookie and the label (never argv, which every user can read).
 function companionStartLine(cookie, message, actionId) {
@@ -377,14 +378,26 @@ function companionMessage(line) {
 }
 
 // Whether the card (its window) is up. companion: "" (started, nothing said yet), "none" (no
-// companion: not installed, failed), or the last state it said. Shown unless the companion says
-// "waiting" (it says so only with its helper claimed and the root waiter running) or is cancelling.
+// companion: not installed, failed), or the last state it said. `holding`: the request began less
+// than HOLD_BACK_MS ago (spec v2.3). `appeared`: this request's card has been up; it then stays up
+// until the request is answered or cancelled (closing), whatever the companion says later (a
+// "waiting" that comes after the hold-back never hides it again). A PAM event or "turn" shows the
+// card at once; "waiting" (said only with the helper claimed and the root waiter running) and a
+// cancel keep a card that never appeared hidden; while the companion has not confirmed ("" or
+// "starting") the window is held back, then shown.
 function cardVisible(o) {
   if (o.previewing) return true
   if (o.closing) return !!o.shownBeforeClose
   if (!o.active) return false
-  if (o.pamSeen) return true
-  return o.companion !== "waiting" && o.companion !== "cancelled"
+  if (o.pamSeen || o.appeared) return true
+  if (o.companion === "waiting" || o.companion === "cancelled") return false
+  if (o.companion === "" || o.companion === "starting") return !o.holding
+  return true
+}
+
+// How long a new request's window is held back while its companion confirms (spec v2.3).
+function holdBackMs() {
+  return HOLD_BACK_MS
 }
 
 // PAM has spoken on this flow: a prompt, an info or error message, a failure. The card wires every
@@ -427,6 +440,8 @@ if (typeof module !== "undefined") {
   module.exports = {
     pamSpoke: pamSpoke,
     INPUT_GUARD_MS: INPUT_GUARD_MS,
+    HOLD_BACK_MS: HOLD_BACK_MS,
+    holdBackMs: holdBackMs,
     companionStartLine: companionStartLine,
     companionMessage: companionMessage,
     cardVisible: cardVisible,
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_polkit_session.py tests/test_polkit_card_wiring.py
/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null
make gate
make test
```

Expected: `qmlformat` silent with exit 0; `make gate` clean; `make test` passes with **+4 pytest and +18 polkit model tests**: `711 passed`, `204 model tests pass`, `86 askpass model tests pass`, `all passed` after 16A and 16B (`622`/`194`/`76` on `f021bc5` alone).

- [ ] **Step 5: Commit**

```bash
git add lib/polkit_session.py polkit-dialog/PolkitModel.js polkit-dialog/PolkitAgent.qml polkit-dialog/test-model.js \
        tests/test_polkit_session.py tests/test_polkit_card_wiring.py
git commit -q -m "C2 task 16C: hold a new polkit card back up to 0.3 s while its companion confirms (no show-then-hide)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FXZUZBQoWgpbf6kY7bDzZm"
```

---

### Task 16D: the key / fingerprint order: the root apply helper (`--order`), its polkit action, `auth-turn pam-settings`, the plugin setting

Spec v2.4, v2.6. With both a security key and a fingerprint reader, `[polkit] auth-order = "key-first" | "finger-first"` in the user's own `~/.config/omarchy/shell.toml` picks which one polkit tries first.

- **The helper.** `/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --order key-first|finger-first`, root-owned, reorders only the known lines (`pam_u2f` against the clamshell gate + `pam_fprintd` pair). It moves each line verbatim (options included) and rewrites our line's N. It keeps the installer's safety: shape checks, backup, temp + fsync + rename + directory fsync, post-conditions with restore.
  - Its argv is strict, it runs only as root, and it never takes a path from the caller or the environment.
  - It is named for v2.5 from the start; 16E adds `--pin required` and the separate `auth-prompts-pin-off`.
- **Hardening for passwordless runs** (review m1, m2, m8): every change to `polkit-1` holds an exclusive `flock` on the root-only `/var/lib/omarchy-auth-prompts/apply.lock`, in the helper and in the installer's root step. Temp files come from `mkstemp`, a failed restore is reported, the newest 10 backups are kept, and reads and writes are UTF-8.
- **The polkit action.** `org.ntw.auth-prompts.apply` (`exec.path` = the helper, `allow_active` yes, others `auth_admin`), one policy file per action:
  - written by `install --system` while the helper has something to do (`system_apply.wanted_actions`);
  - removed by `uninstall --system` (the order stays);
  - reported by `--check`, which also reports a mismatch with the setting.
- **The probe.** `auth-turn pam-settings` prints JSON, read as the user: the file's order, and `orderReady`. `orderReady` means the helper's own rules accept the file and its action is installed as this release writes it, with the helper present (review M3).
- **The plugin.**
  - It reads `Color.userShellValues["polkit.auth-order"]`, never the theme-merged values (review M1).
  - It probes, takes one step from the pure `PolkitModel.nextAuthStep`, and probes again until nothing is left, each setting on its own (review M2). It starts `/usr/bin/pkexec <helper> --order <order>` only when the probe says ready.
  - It acts once per value, never while a polkit request is active. Results are notifications posted without a shell or `PATH` lookup, and a helper that cannot be started is reported.
- **The proposal.** The upstream idea, Omarchy rendering its PAM files from a profile, is written up in `docs/proposals/omarchy-pam-profiles.md`.

**Depends on 16A** (the `fido2+fingerprint` shape, `pam_edit.analyse().planned`, the conftest samples). It is independent of 16B and 16C.

**Files:**
- Create: `lib/auth_apply.py`, `bin/auth-prompts-apply` (launcher, mode 0755), `tests/test_auth_apply.py`, `tests/test_polkit_auth_order_wiring.py`, `docs/proposals/omarchy-pam-profiles.md`
- Modify:
  - `lib/pam_edit.py` (`Order`, `ORDERS`, `order_of`, `needs_apply_action`, `order_problems`, `reorder`, `after_order_problems`)
  - `lib/system_apply.py` (`FILES` + the helper; `APPLY_ACTION`, `APPLY_HELPER`, `ACTIONS`, `policy_path`, `policy_text`, `wanted_actions`, `write_policies`, `remove_policies`, `action_ready`; `LOCK`, `locked`, `write_synced` with `mkstemp`, `BACKUPS_KEPT`, `prune_backups`, the restore in its own `try`, UTF-8; `main` holds the lock)
  - `lib/system_checks.py` (`auth_order_setting`)
  - `install.py` (`RELEASE_FILES`, `_check_apply` in `--check`)
  - `lib/auth_turn_cli.py` (`pam-settings`, `pam_settings()`)
  - `pyproject.toml` (ruff `extend-include`)
  - `polkit-dialog/PolkitModel.js` (`APPLY_HELPER`, `PKEXEC`, `NOTIFY`, `authOrderSetting`, `authProbe`, `nextAuthStep`, `authStepNotice`, at the end of the file)
  - `polkit-dialog/PolkitAgent.qml` (`checkAuthSettings`, `runAuthStep`, `postAuthNotice`, the probe and step processes)
- Test (modify): `tests/test_install_system.py`, `tests/test_cli.py`, `polkit-dialog/test-model.js`

**Interfaces:**
- Consumes:
  - `pam_edit.analyse().planned`, `install_problems`, `after_install_problems`, `after_remove_problems`, `SHAPES` (16A)
  - `system_apply.edit_pam`, `read_regular`, `pam_file_problem`, `fsync_dir`, `unlink_synced`, `PAM`, `TARGET`
  - `system_checks.pam_text`, `settings.file("system-root")`
  - the plugin's `InstallPaths.authTurn`, `Color.userShellValues`, `Quickshell.execDetached`
- Produces:
  - `pam_edit.Order = Literal["key-first", "finger-first"]`, `ORDERS = {"key-first": "fido2+fingerprint", "finger-first": "fingerprint+fido2"}`
  - `pam_edit.order_of(text) -> Order | None`, `needs_apply_action(text) -> bool`, `order_problems(text) -> list[str]`, `reorder(text, order) -> str`, `after_order_problems(before, after, order) -> list[str]`
  - `auth_apply.apply(order, root=Path("/"), owner=0, out=print) -> int` (0 done or already so, 1 refused and nothing changed; holds `system_apply.locked`)
  - `auth_apply.main(argv) -> int` (2 for any argv but `["--order", "key-first"|"finger-first"]`, before anything is read; 1 when not root)
  - `system_apply.APPLY_ACTION = "org.ntw.auth-prompts.apply"`, `APPLY_HELPER`, `ACTIONS: dict[id, (helper, allow_active, description)]`, `policy_path(id)`, `policy_text(id)`, `wanted_actions(text) -> set[str]`, `write_policies(root, text)`, `remove_policies(root)`, `action_ready(root, id) -> bool`
  - `system_apply.locked(root)` (context manager), `LOCK`, `BACKUPS_KEPT = 10`, `prune_backups(dir, keep)`
  - `system_checks.auth_order_setting() -> "key-first" | "finger-first" | ""`
  - CLI `auth-turn pam-settings` prints `{"order": "key-first"|"finger-first"|null, "orderReady": bool}` (16E adds the PIN fields)
  - JS: `PolkitModel.authOrderSetting(value)`, `authProbe(text) -> {order, orderReady}`, `nextAuthStep({settings, probe, active, attempted}) -> {kind: ""|"run"|"notify", key, value, command|notice}`, `authStepNotice(step, exitCode) -> {urgency, summary, body}`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_auth_apply.py`:

```python
"""Spec v2.4: the key / fingerprint order. pam_edit.order_of/reorder (pure), the root helper
auth-prompts-apply (strict argv, root only, the installer's safety), and its polkit action."""

from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING

import auth_apply
import pam_edit
import pytest
import system_apply
from conftest import (
    FIDO2_AFTER_FINGERPRINT,
    FIDO2_ONLY,
    FINGERPRINT_AND_FIDO2,
    FINGERPRINT_BEFORE_GATE,
    FINGERPRINT_ONLY,
    OMARCHY_FPRINTD,
    OMARCHY_GATE,
    OMARCHY_REST,
    OMARCHY_U2F,
    U2F_WITH_OPTIONS,
)
from pam_waiter import waiter_line

if TYPE_CHECKING:
    from collections.abc import Callable

    from pam_edit import Order

HELPER = Path(__file__).resolve().parent.parent / "bin/auth-prompts-apply"
KEY_FIRST, FINGER_FIRST = FIDO2_AFTER_FINGERPRINT, FINGERPRINT_AND_FIDO2


def installed(text: str) -> str:
    return pam_edit.insert(text)


# ---- the file's order (pure) ---------------------------------------------------------------

@pytest.mark.parametrize(("text", "order"), [
    (KEY_FIRST, "key-first"), (FINGER_FIRST, "finger-first"),
    (installed(KEY_FIRST), "key-first"), (installed(FINGER_FIRST), "finger-first"),
    (FIDO2_ONLY, None), (FINGERPRINT_ONLY, None), (installed(FIDO2_ONLY), None), (installed(FINGERPRINT_ONLY), None),
    (FINGERPRINT_BEFORE_GATE, None), (f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}", None),
])
def test_order_of(text: str, order: str | None) -> None:
    assert pam_edit.order_of(text) == order


@pytest.mark.parametrize("ours", [False, True])
def test_reorder_both_ways_moves_only_the_known_lines(ours: bool) -> None:
    key, finger = (installed(KEY_FIRST), installed(FINGER_FIRST)) if ours else (KEY_FIRST, FINGER_FIRST)
    assert pam_edit.reorder(finger, "key-first") == key          # Omarchy's own other order, byte for byte
    assert pam_edit.reorder(key, "finger-first") == finger
    assert pam_edit.reorder(key, "key-first") == key             # already so: unchanged
    assert pam_edit.after_order_problems(finger, key, "key-first") == []
    if ours:
        assert key.startswith(waiter_line(3))
        assert finger.startswith(waiter_line(3))


@pytest.mark.parametrize("u2f", U2F_WITH_OPTIONS)
def test_reorder_moves_the_pam_u2f_line_with_its_options_verbatim(u2f: str, tmp_path: Path) -> None:
    """C3's `pinverification=1` and any other option, in any order or spacing, move unchanged."""
    key, finger = (installed(KEY_FIRST.replace(OMARCHY_U2F, u2f)), installed(FINGER_FIRST.replace(OMARCHY_U2F, u2f)))
    assert pam_edit.order_of(key) == "key-first"
    assert pam_edit.reorder(finger, "key-first") == key
    assert pam_edit.reorder(key, "finger-first") == finger
    assert u2f + "\n" in pam_edit.reorder(finger, "key-first").splitlines(keepends=True)
    root = pam_root(tmp_path, finger)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_text() == key


def test_reorder_keeps_comments_between_the_lines_and_everything_around_them() -> None:
    text = "#%PAM-1.0\n# top\n" + FINGER_FIRST.replace(OMARCHY_FPRINTD, f"{OMARCHY_FPRINTD}\n# between")
    new = pam_edit.reorder(installed(text), "key-first")
    assert new.startswith(f"#%PAM-1.0\n# top\n{waiter_line(3)}\n{OMARCHY_U2F}\n{OMARCHY_GATE}\n{OMARCHY_FPRINTD}\n# between\n")
    assert pam_edit.analyse(new).shape == "fido2+fingerprint"
    assert pam_edit.after_order_problems(installed(text), new, "key-first") == []


@pytest.mark.parametrize("text", [FIDO2_ONLY, FINGERPRINT_ONLY, installed(FIDO2_ONLY), installed(FINGERPRINT_ONLY),
                                  FINGERPRINT_BEFORE_GATE, "auth required pam_unix.so\n",
                                  f"{waiter_line(2)}\n{FINGER_FIRST}",                     # our line, a wrong N
                                  FINGER_FIRST + f"{OMARCHY_U2F}\n"])                       # a second pam_u2f
def test_nothing_to_reorder_is_refused(text: str) -> None:
    assert pam_edit.order_problems(text)
    for order in ("key-first", "finger-first"):
        assert pam_edit.reorder(text, order) == text


def test_post_conditions_catch_a_lost_line_or_the_wrong_order() -> None:
    assert pam_edit.after_order_problems(FINGER_FIRST, FINGER_FIRST, "key-first") == ["the order is not key-first"]
    lost = KEY_FIRST.replace("session   required pam_unix.so\n", "")
    assert "a line other than ours changed" in pam_edit.after_order_problems(FINGER_FIRST, lost, "key-first")
    dropped = installed(KEY_FIRST).replace(waiter_line(3) + "\n", "")
    assert "our line is not directly above a known shape" in pam_edit.after_order_problems(
        installed(FINGER_FIRST), dropped, "key-first")


# ---- the helper ----------------------------------------------------------------------------

def pam_root(tmp_path: Path, text: str) -> Path:
    pam = tmp_path / system_apply.PAM
    pam.parent.mkdir(parents=True, exist_ok=True)
    pam.write_text(text)
    pam.chmod(0o644)
    return tmp_path


def backups(root: Path) -> list[Path]:
    return sorted((root / system_apply.BACKUPS).glob("polkit-1.*"))


@pytest.mark.parametrize(("before", "order", "after"), [
    (installed(FINGER_FIRST), "key-first", installed(KEY_FIRST)),
    (installed(KEY_FIRST), "finger-first", installed(FINGER_FIRST)),
    (FINGER_FIRST, "key-first", KEY_FIRST),                       # without our line too
])
def test_apply_changes_the_order_with_a_backup(tmp_path: Path, before: str, order: Order, after: str) -> None:
    root = pam_root(tmp_path, before)
    assert auth_apply.apply(order, root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_text() == after
    assert oct((root / system_apply.PAM).stat().st_mode & 0o777) == "0o644"
    [backup] = backups(root)
    assert backup.read_text() == before


def test_apply_in_the_order_already_there_changes_nothing(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(KEY_FIRST))
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert backups(root) == []


@pytest.mark.parametrize("text", [FIDO2_ONLY, FINGERPRINT_ONLY, installed(FIDO2_ONLY), installed(FINGERPRINT_ONLY),
                                  FINGERPRINT_BEFORE_GATE, f"{OMARCHY_GATE}\n{OMARCHY_U2F}\n{OMARCHY_FPRINTD}\n{OMARCHY_REST}",
                                  "", "auth required pam_unix.so\n"])
@pytest.mark.parametrize("order", ["key-first", "finger-first"])
def test_apply_refuses_every_other_shape_and_changes_nothing(tmp_path: Path, text: str, order: Order) -> None:
    root = pam_root(tmp_path, text)
    said: list[str] = []
    assert auth_apply.apply(order, root, owner=os.getuid(), out=said.append) == 1
    assert (root / system_apply.PAM).read_text() == text
    assert not (root / system_apply.BACKUPS).exists()
    assert "refusing" in said[0]


def test_apply_refuses_a_file_it_should_not_trust(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    pam = root / system_apply.PAM
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid() + 1, out=said.append) == 1   # not root's
    pam.chmod(0o664)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # group-writable
    pam.chmod(0o644)
    real = tmp_path / "elsewhere"
    real.write_text(installed(FINGER_FIRST))
    pam.unlink()
    pam.symlink_to(real)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # a symlink
    pam.unlink()
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1       # missing
    assert real.read_text() == installed(FINGER_FIRST)
    assert not (root / system_apply.BACKUPS).exists()


def test_a_wrong_result_is_never_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    def lossy(text: str, order: Order) -> str:
        del order
        return text.replace("session   required pam_unix.so\n", "")

    monkeypatch.setattr(pam_edit, "reorder", lossy)
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1
    assert (root / system_apply.PAM).read_text() == installed(FINGER_FIRST)
    assert any("refusing, the result would be wrong" in s for s in said)


@pytest.mark.parametrize("argv", [[], ["key-first"], ["--order"], ["--order", "key"], ["--order", "KEY-FIRST"],
                                  ["--order", "key-first "], ["--order=key-first"], ["--order", "key-first", "x"],
                                  ["--order", "key-first", "--order", "finger-first"], ["key-first", "--order"],
                                  ["--order", "key-first", "--root", "/tmp"], ["--root", "/tmp", "--order", "key-first"],
                                  ["-h"], ["--help"], ["--order", ""], ["--order", "key-first\n"],
                                  ["--order", "/etc/pam.d/polkit-1"], ["--ORDER", "key-first"]])
def test_every_other_argv_exits_2_before_reading_anything(argv: list[str], monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    def never(*_a: object, **_k: object) -> int:
        raise AssertionError("apply ran")

    monkeypatch.setattr(auth_apply, "apply", never)
    assert auth_apply.main(argv) == 2
    assert auth_apply.USAGE in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason="the not-root refusal")
@pytest.mark.parametrize("word", ["key-first", "finger-first"])
def test_not_root_exits_1_before_reading_anything(word: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*_a: object, **_k: object) -> int:
        raise AssertionError("apply ran")

    monkeypatch.setattr(auth_apply, "apply", never)
    assert auth_apply.main(["--order", word]) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="the not-root refusal")
def test_the_launcher_runs_main_with_strict_argv() -> None:
    def run(*args: str) -> int:
        return subprocess.run([str(HELPER), *args], capture_output=True, timeout=30, check=False,
                              stdin=subprocess.DEVNULL).returncode

    assert run() == 2
    assert run("key-first") == 2
    assert run("--order", "key-first", "x") == 2
    assert run("--order", "key-first") == 1                       # not root: refused before any read


# ---- the polkit action ---------------------------------------------------------------------

def test_the_apply_action_allows_exactly_its_helper_in_the_active_session() -> None:
    action_id = "org.ntw.auth-prompts.apply"
    root = ET.fromstring(system_apply.policy_text(action_id).encode())   # well-formed, with polkit's DOCTYPE
    [action] = root.findall("action")
    assert action.get("id") == action_id == system_apply.APPLY_ACTION
    defaults = action.find("defaults")
    assert defaults is not None
    assert {d.tag: d.text for d in defaults} == {"allow_any": "auth_admin", "allow_inactive": "auth_admin",
                                                 "allow_active": "yes"}
    [exec_path] = [a.text for a in action.findall("annotate") if a.get("key") == "org.freedesktop.policykit.exec.path"]
    assert exec_path == system_apply.APPLY_HELPER == "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply"
    assert system_apply.FILES["bin/auth-prompts-apply"] == ("bin/auth-prompts-apply", 0o755)
    assert system_apply.policy_path(action_id) == "usr/share/polkit-1/actions/org.ntw.auth-prompts.apply.policy"


def test_action_ready_needs_the_exact_policy_and_the_helper(tmp_path: Path) -> None:
    action = system_apply.APPLY_ACTION
    assert not system_apply.action_ready(tmp_path, action)
    policy = tmp_path / system_apply.policy_path(action)
    policy.parent.mkdir(parents=True)
    policy.write_text(system_apply.policy_text(action))
    assert not system_apply.action_ready(tmp_path, action)              # no helper
    helper = tmp_path / system_apply.APPLY_HELPER.lstrip("/")
    helper.parent.mkdir(parents=True)
    helper.write_text("")
    assert system_apply.action_ready(tmp_path, action)
    policy.write_text(system_apply.policy_text(action).replace("yes", "no"))
    assert not system_apply.action_ready(tmp_path, action)              # not the policy this release writes


# ---- review m1/m2/m8: concurrent runs, backups, encoding ----------------------------------------

def test_parallel_runs_never_share_a_temp_file_or_restore_a_stale_backup(tmp_path: Path) -> None:
    """Review m1: the helpers can run in parallel without a password. The lock serialises them and
    every run's temp file is its own, so each run succeeds and the file is always a valid result."""
    from concurrent.futures import ThreadPoolExecutor

    root = pam_root(tmp_path, installed(FINGER_FIRST))
    orders: list[Order] = ["key-first", "finger-first"] * 10
    with ThreadPoolExecutor(4) as pool:                 # flock is per open file: threads contend as processes do
        codes = list(pool.map(_run_apply, [str(root)] * len(orders), orders))
    assert codes == [0] * 20
    assert (root / system_apply.PAM).read_text() in (installed(KEY_FIRST), installed(FINGER_FIRST))
    assert sorted(p.name for p in (root / system_apply.PAM).parent.iterdir()) == ["polkit-1"]   # no temp left


def _run_apply(root: str, order: Order) -> int:
    return auth_apply.apply(order, Path(root), owner=os.getuid(), out=lambda _: None)


def test_the_lock_is_held_around_read_check_and_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    root = pam_root(tmp_path, installed(FINGER_FIRST))
    seen: list[bool] = []
    real_edit = system_apply.edit_pam

    def edit(root_: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
             out: Callable[[str], None]) -> bool:
        fd = os.open(root / system_apply.LOCK, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append(False)
            except BlockingIOError:
                seen.append(True)                                      # held by the run itself
        finally:
            os.close(fd)
        return real_edit(root_, change, problems, out)

    monkeypatch.setattr(system_apply, "edit_pam", edit)
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert seen == [True]
    assert oct((root / system_apply.LOCK).stat().st_mode & 0o777) == "0o600"


def test_backups_keep_the_newest_ten(tmp_path: Path) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    for i in range(14):
        order: Order = "key-first" if i % 2 == 0 else "finger-first"
        assert auth_apply.apply(order, root, owner=os.getuid(), out=lambda _: None) == 0
    kept = backups(root)
    assert len(kept) == system_apply.BACKUPS_KEPT == 10
    assert kept[-1].read_text() == installed(KEY_FIRST)               # the newest: the file before the last run


def test_a_failed_restore_says_so_and_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = pam_root(tmp_path, installed(FINGER_FIRST))
    real_write = system_apply.write_synced
    calls: list[Path] = []

    def write(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
        calls.append(path)
        if path.name == "polkit-1" and len([c for c in calls if c.name == "polkit-1"]) == 2:
            raise OSError("disk full")                                 # the restore
        real_write(path, text, like, mode)

    checks: list[str] = []

    def after(before: str, new: str, order: Order) -> list[str]:
        del before, new, order
        checks.append("check")
        return [] if len(checks) == 1 else ["forced"]                   # the dry check passes, the re-check fails

    monkeypatch.setattr(system_apply, "write_synced", write)
    monkeypatch.setattr(pam_edit, "after_order_problems", after)
    said: list[str] = []
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=said.append) == 1
    assert any("putting the backup back failed (disk full): restore" in line for line in said)


def test_the_file_is_read_and_written_as_utf8_whatever_the_locale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review m8: pkexec keeps LANG/LC_*; a comment with a non-ASCII character must survive."""
    text = installed(FINGER_FIRST) + "# Schlüssel zuerst\n"
    root = pam_root(tmp_path, text)
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.setenv("PYTHONIOENCODING", "ascii")
    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
    assert (root / system_apply.PAM).read_bytes().decode("utf-8").endswith("# Schlüssel zuerst\n")
```

Create `tests/test_polkit_auth_order_wiring.py`:

```python
"""The polkit card's wiring for the [polkit] settings (spec v2.4, v2.6): QML runs only in the live
shell, so these read PolkitAgent.qml and pin what the handlers call."""

from __future__ import annotations

import re

from test_polkit_card_wiring import QML, body


def test_the_settings_come_from_the_users_own_file_never_a_theme() -> None:
    """Review M1: Color.shellValues merges the theme's shell.toml; only userShellValues is the user's."""
    assert 'Color.userShellValues["polkit.auth-order"]' in QML
    assert not re.search(r'Color\.shellValues\["polkit\.(auth-order|security-key-pin)"\]', QML)


def test_one_probe_then_one_step_then_a_new_probe() -> None:
    """Spec v2.6: each setting on its own, never while a request is active, no retry loop."""
    check = body("checkAuthSettings")
    assert 'InstallPaths.authTurn === "" || polkitAgent.isActive' in check
    assert "authProbe.running || authStepProc.running" in check            # one helper at a time
    assert "command: [InstallPaths.authTurn, \"pam-settings\"]" in QML
    probe = QML[QML.index("id: authProbe"):QML.index("id: authStepProc")]
    assert "var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text)," in probe
    assert "active: polkitAgent.isActive, attempted: root.authAttempted" in probe
    assert "root.runAuthStep(PolkitModel.nextAuthStep(state))" in probe
    run = body("runAuthStep")
    assert run.index("done[step.key] = step.value") < run.index("authStepProc.running = true")
    assert "Qt.callLater(checkAuthSettings)" in run                         # a notice-only step goes on too
    step = QML[QML.index("id: authStepProc"):QML.index("PolkitAgent {")]
    assert "PolkitModel.authStepNotice(root.authStep, exitCode)" in step
    assert step.count("Qt.callLater(root.checkAuthSettings)") == 2         # after an exit, and a failed start
    assert "if (!running && !root.authStepStarted)" in step
    assert "root.checkAuthSettings()" in body("onIsActiveChanged")
    assert "onAuthOrderSettingChanged: checkAuthSettings()" in QML


def test_programs_by_absolute_path_and_notices_without_a_shell() -> None:
    """Review m8: pkexec and the notifier are not looked up on the user's PATH."""
    assert "Quickshell.execDetached([PolkitModel.NOTIFY," in body("postAuthNotice")
    assert '"pkexec"' not in QML.split("Spec v2.4/v2.6", 1)[1]
```

Modify `tests/test_install_system.py`, `tests/test_cli.py` and `polkit-dialog/test-model.js`. Each block is a unified diff against 16A's tree; `git apply` takes it as is, with or without 16B and 16C:

```diff
diff --git a/tests/test_install_system.py b/tests/test_install_system.py
index e156f9d..3bc9c65 100644
--- a/tests/test_install_system.py
+++ b/tests/test_install_system.py
@@ -648,3 +648,78 @@ def test_cli_uninstall_and_rollback_print_the_commands_and_take_force(user_side:
     assert install.main(["rollback", "--no-restart", "--force"]) == 0
     assert install.main(["uninstall", "--no-restart", "--force"]) == 0
     assert install.load_manifest(install.Layout(user_side.home)) is None
+
+
+# ---- spec v2.4/v2.6: the apply helper's polkit action ------------------------------------
+
+def policy(s: Sys, action: str = system_apply.APPLY_ACTION) -> Path:
+    return s.root / system_apply.policy_path(action)
+
+
+def test_install_writes_the_apply_action_only_with_something_to_apply(user_side: Sys) -> None:
+    import auth_apply
+
+    user_side.pam.write_text(FINGERPRINT_AND_FIDO2)
+    out = Out()
+    install.system_install(home=user_side.home, out=out)
+    assert policy(user_side).read_text() == system_apply.policy_text(system_apply.APPLY_ACTION)
+    assert oct(policy(user_side).stat().st_mode & 0o777) == "0o644"
+    assert (user_side.target / "bin/auth-prompts-apply").is_file()
+    assert system_apply.action_ready(user_side.root, system_apply.APPLY_ACTION)
+    assert f"ok   {policy(user_side)} (order now: finger-first)" in out.lines
+    # the helper, as installed, puts the key first (run in-process: tests are not root)
+    assert auth_apply.apply("key-first", user_side.root, owner=os.getuid(), out=lambda _: None) == 0
+    assert user_side.pam.read_text() == f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}"
+    out = Out()
+    assert install.system_check(home=user_side.home, out=out) == 0
+    assert f"ok   {policy(user_side)} (order now: key-first)" in out.lines
+    install.system_uninstall(home=user_side.home, out=Out())
+    assert not policy(user_side).exists()
+    assert user_side.pam.read_text() == FIDO2_AFTER_FINGERPRINT   # uninstall leaves the chosen order
+
+
+def test_no_apply_action_with_one_method(user_side: Sys) -> None:
+    install.system_install(home=user_side.home, out=Out())
+    assert not policy(user_side).exists()
+    policy(user_side).parent.mkdir(parents=True)
+    policy(user_side).write_text(system_apply.policy_text(system_apply.APPLY_ACTION))
+    out = Out()
+    install.system_check(home=user_side.home, out=out)
+    assert f"warn {policy(user_side)}: present, but its helper has nothing to change in polkit-1" in out.lines
+
+
+def test_check_reports_a_missing_action_and_an_order_mismatch(user_side: Sys) -> None:
+    user_side.pam.write_text(FINGERPRINT_AND_FIDO2)
+    install.system_install(home=user_side.home, out=Out())
+    config = user_side.home / ".config/omarchy/shell.toml"
+    config.parent.mkdir(parents=True, exist_ok=True)
+    config.write_text('[polkit]\nauth-order = "key-first"\n')
+    out = Out()
+    install.system_check(home=user_side.home, out=out)
+    assert ("warn [polkit] auth-order is key-first but /etc/pam.d/polkit-1 is finger-first (the polkit plugin "
+            "applies it when no request is active)") in out.lines
+    policy(user_side).unlink()
+    out = Out()
+    assert install.system_check(home=user_side.home, out=out) == 1
+    assert (f"FAIL {policy(user_side)}: missing (install.py install --system writes it; until then the polkit "
+            "plugin ignores the [polkit] settings)") in out.lines
+
+
+def test_install_and_uninstall_hold_the_apply_lock(user_side: Sys, monkeypatch: pytest.MonkeyPatch) -> None:
+    """Review m1: the root step takes the same lock as the helpers."""
+    held: list[str] = []
+    real = system_apply.locked
+
+    @contextlib.contextmanager
+    def spy(root: Path) -> Generator[None]:
+        with real(root):
+            held.append("in")
+            yield
+            held.append("out")
+
+    monkeypatch.setattr(system_apply, "locked", spy)
+    release = install.active_release(install.Layout(user_side.home))
+    assert release is not None
+    assert system_apply.main(["install", "--release", str(release), "--root", str(user_side.root)]) == 0
+    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 0
+    assert held == ["in", "out", "in", "out"]
```

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 5e6be31..675d5e9 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -260,4 +260,31 @@ check(m.nextLine(m.queueEntries("garbage")), "", "no queue line")
 check(m.previewState({mode: "password", queue: [{state: "waiting", label: "root@h", requester: "x"}]}).queue, "Next: root@h (x)", "preview queue line")
 checkDeep(m.cardMessages({queue: "Next: root@h (x)"}), [{text: "Next: root@h (x)", level: "muted"}], "queue line under the card")
 
+// spec v2.4/v2.6: [polkit] auth-order
+check(m.authOrderSetting(" Key-First "), "key-first", "setting, trimmed, any case")
+check(m.authOrderSetting("finger-first"), "finger-first", "finger first")
+check(m.authOrderSetting("fingerprint-first"), "", "anything else: leave the file alone")
+check(m.authOrderSetting(undefined), "", "unset")
+const pr = (t) => { const p = m.authProbe(t); return p.order + "/" + p.orderReady }
+check(pr('{"order": "key-first", "orderReady": true}'), "key-first/true", "probe")
+check(pr('{"order": null, "orderReady": false}'), "/false", "no pair")
+check(pr("Traceback"), "/false", "a failure: nothing to do")
+const ready = m.authProbe('{"order": "finger-first", "orderReady": true}')
+const step = (o) => m.nextAuthStep(Object.assign({settings: {order: "key-first"}, probe: ready, active: false, attempted: {}}, o))
+check(step({}).kind, "run", "a mismatch the helper would apply: run it")
+check(JSON.stringify(step({}).command), JSON.stringify(["/usr/bin/pkexec", "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply", "--order", "key-first"]), "absolute paths, one word")
+check(step({}).key + "=" + step({}).value, "order=key-first", "the attempt it records")
+check(step({probe: m.authProbe('{"order": "key-first", "orderReady": true}')}).kind, "", "already in that order")
+check(step({probe: m.authProbe('{"order": "finger-first", "orderReady": false}')}).kind, "", "the helper would refuse, or no action: never pkexec")
+check(step({settings: {order: ""}}).kind, "", "unset: nothing")
+check(step({active: true}).kind, "", "never while a polkit request is active")
+check(step({attempted: {order: "key-first"}}).kind, "", "once per value: no retry loop")
+check(step({attempted: {order: "finger-first"}}).kind, "run", "a changed setting is tried again")
+check(JSON.stringify(step({settings: {order: "rm -rf"}})), JSON.stringify({kind: ""}), "never anything but the two words")
+const run = step({})
+check(m.authStepNotice(run, 0).summary, "Security key first for polkit", "success")
+check(m.authStepNotice(run, 0).urgency, "normal", "success is normal")
+check(m.authStepNotice(run, 126).urgency, "critical", "a failure is critical")
+check(m.authStepNotice(run, 126).body.indexOf("/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --order key-first exited 126") === 0, true, "a failure names the real command")
+check(m.authStepNotice(run, -1).body.indexOf("could not be started") !== -1, true, "a failed start")
 console.log(passed + " model tests pass")
diff --git a/tests/test_cli.py b/tests/test_cli.py
index 290c047..6f18eee 100644
--- a/tests/test_cli.py
+++ b/tests/test_cli.py
@@ -235,3 +235,45 @@ def test_no_type_checker_suppressions() -> None:
              for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1)
              if any(m in line for m in marks)]
     assert found == []
+
+
+def test_pam_settings_says_what_the_apply_helper_would_do(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
+                                                          capsys: pytest.CaptureFixture[str]) -> None:
+    """Spec v2.4/v2.6 (review M3): the order, and whether the helper would apply one (its own rules,
+    its action installed). The plugin never starts pkexec otherwise."""
+    import pam_edit
+    import system_apply
+    from conftest import (
+        FIDO2_AFTER_FINGERPRINT,
+        FIDO2_ONLY,
+        FINGERPRINT_AND_FIDO2,
+        FINGERPRINT_ONLY,
+        omarchy_setup_fido2,
+    )
+
+    pam, root = tmp_path / "polkit-1", tmp_path / "root"
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", str(root))
+
+    def said(text: str) -> dict[str, object]:
+        pam.write_text(text)
+        assert auth_turn_cli.main(["pam-settings"]) == 0
+        data: dict[str, object] = json.loads(capsys.readouterr().out)
+        return data
+
+    installed = pam_edit.insert(FINGERPRINT_AND_FIDO2)
+    assert said(installed) == {"order": "finger-first", "orderReady": False}    # no action installed
+    policy = root / system_apply.policy_path(system_apply.APPLY_ACTION)
+    policy.parent.mkdir(parents=True)
+    policy.write_text(system_apply.policy_text(system_apply.APPLY_ACTION))
+    helper = root / system_apply.APPLY_HELPER.lstrip("/")
+    helper.parent.mkdir(parents=True)
+    helper.write_text("")
+    assert said(installed) == {"order": "finger-first", "orderReady": True}
+    assert said(pam_edit.insert(FIDO2_AFTER_FINGERPRINT)) == {"order": "key-first", "orderReady": True}
+    assert said(FIDO2_ONLY) == {"order": None, "orderReady": False}
+    # the review's case: FIDO2 set up over a fingerprint-only install: an order, but the helper would refuse
+    assert said(omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY))) == {"order": "key-first", "orderReady": False}
+    pam.unlink()
+    assert auth_turn_cli.main(["pam-settings"]) == 0
+    assert json.loads(capsys.readouterr().out) == {"order": None, "orderReady": False}
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_auth_apply.py
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q -n auto tests/test_install_system.py tests/test_cli.py tests/test_polkit_auth_order_wiring.py
(cd polkit-dialog && node test-model.js)
```

Expected:
- the first run: 1 collection error, `ModuleNotFoundError: No module named 'auth_apply'`;
- the second run: `4 failed, 20 passed, 28 errors`. The errors are collection errors, `AttributeError: module 'system_apply' has no attribute 'APPLY_ACTION'`. The failures are `pam-settings` (an argparse error) and the wiring tests (no `checkAuthSettings`, no `userShellValues`);
- the JS run: `TypeError: m.authOrderSetting is not a function`.

- [ ] **Step 3: Implement**

`lib/pam_edit.py`, `lib/system_apply.py`, `lib/system_checks.py`, `install.py`, `lib/auth_turn_cli.py` and `pyproject.toml` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index 6f344e4..fe48a64 100755
--- a/install.py
+++ b/install.py
@@ -91,6 +91,7 @@ RELEASE_FILES: list[str] = [
     "bin/auth-turn",
     "bin/omarchy-ssh-askpass",
     "bin/auth-turn-pam",
+    "bin/auth-prompts-apply",
     "ssh/omarchy-auth-prompts.conf.in",
     "ssh-askpass/yk-ssh",
     "ssh-askpass/plugin/shell.qml",
@@ -1103,6 +1104,7 @@ def system_check(*, home: Path | None = None, out: Callable[[str], None] = print
     if state.talker_first:
         out("warn /etc/pam.d/polkit-1: a module that talks to the user, the clamshell gate or an included "
             "stack runs before our line: polkit cards never hide")
+    bad += _check_apply(root, system_checks.pam_text(), out)
     if system_checks.quickshell_patched():
         out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
         for problem in agent_problems():
@@ -1113,6 +1115,34 @@ def system_check(*, home: Path | None = None, out: Callable[[str], None] = print
     return 1 if bad else 0
 
 
+def _check_apply(root: Path, text: str, out: Callable[[str], None]) -> int:
+    """Spec v2.4, v2.6: each root helper's polkit action (present exactly while its helper has
+    something to do in polkit-1) and the [polkit] settings against the file. The number of failures."""
+    bad = 0
+    wanted = system_apply.wanted_actions(text)
+    order = pam_edit.order_of(text)
+    for action in system_apply.ACTIONS:
+        policy = root / system_apply.policy_path(action)
+        try:
+            written = policy.read_text(encoding="utf-8")
+        except (OSError, UnicodeDecodeError):
+            written = None
+        if action not in wanted:
+            if written is not None:
+                out(f"warn {policy}: present, but its helper has nothing to change in polkit-1")
+        elif written == system_apply.policy_text(action):
+            out(f"ok   {policy} (order now: {order or 'n/a'})")
+        else:
+            out(f"FAIL {policy}: {'missing' if written is None else 'differs'} (install.py install --system "
+                "writes it; until then the polkit plugin ignores the [polkit] settings)")
+            bad += 1
+    setting = system_checks.auth_order_setting()
+    if setting and order is not None and setting != order:
+        out(f"warn [polkit] auth-order is {setting} but /etc/pam.d/polkit-1 is {order} (the polkit plugin "
+            "applies it when no request is active)")
+    return bad
+
+
 def main(argv: list[str]) -> int:
     if argv == ["--version"]:
         print(settings.release_version())
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index 05901b2..2007101 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -7,6 +7,8 @@
   list [--json]              entries by place, and the programs outside the list using the key
   cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
   polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
+  pam-settings               JSON: /etc/pam.d/polkit-1's order, and whether the apply helper would
+                             change it (its own checks, its polkit action installed) (spec v2.4, v2.6)
   ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
   watchdog SEQ PID START     started by the gate, detached
   self-test                  exercise the list in a temporary directory (the installer runs it)
@@ -24,8 +26,11 @@ from pathlib import Path
 import events
 import keyuse
 import notices
+import pam_edit
 import polkit_session
 import settings
+import system_apply
+import system_checks
 import waiting
 import watchdog
 from gate import ENTRY, ssh_gate
@@ -65,6 +70,7 @@ def _parser() -> argparse.ArgumentParser:
     c.add_argument("--seq", type=int, required=True)
     c.add_argument("--start", type=int, required=True)
     sub.add_parser("polkit-session")
+    sub.add_parser("pam-settings")
     sub.add_parser("self-test")
     return p
 
@@ -129,6 +135,18 @@ def list_turns(tl: TurnList, *, as_json: bool) -> int:
     return 0
 
 
+def pam_settings() -> dict[str, object]:
+    """What the polkit plugin needs before it runs a root helper (as the user: polkit-1 and the
+    policy files are world-readable): the file's order, and whether the helper would apply an order
+    (its own refusals: pam_edit.order_problems) with its action installed. The plugin never starts
+    pkexec otherwise, so no unexpected admin card can appear."""
+    text = system_checks.pam_text()
+    root = settings.file("system-root")
+    apply_ready = system_apply.action_ready(root, system_apply.APPLY_ACTION)
+    return {"order": pam_edit.order_of(text),
+            "orderReady": apply_ready and pam_edit.order_of(text) is not None and not pam_edit.order_problems(text)}
+
+
 def main(argv: list[str]) -> int:
     args = _parser().parse_args(argv)
     if args.version:
@@ -144,6 +162,9 @@ def main(argv: list[str]) -> int:
         return self_test()
     if cmd == "polkit-session":
         return polkit_session.run()
+    if cmd == "pam-settings":
+        print(json.dumps(pam_settings()))
+        return 0
     tl = TurnList()
     if cmd == "register":
         print(tl.register(args.kind, args.pid, args.label, describe(args.pid))["seq"])
diff --git a/lib/pam_edit.py b/lib/pam_edit.py
index 6694d0b..acd87a2 100644
--- a/lib/pam_edit.py
+++ b/lib/pam_edit.py
@@ -11,12 +11,14 @@ line (a backup restore would undo Omarchy's later edits).
 from __future__ import annotations
 
 from dataclasses import dataclass
-from typing import TYPE_CHECKING
+from typing import TYPE_CHECKING, Literal
 
 from pam_waiter import (
     GATE,
     MARK,
     SHAPES,
+    is_fprintd_line,
+    is_gate_line,
     is_u2f_line,
     is_unix_line,
     is_waiter_line,
@@ -30,6 +32,8 @@ from pam_waiter import (
 if TYPE_CHECKING:
     from pam_waiter import Shape
 
+type Order = Literal["key-first", "finger-first"]
+
 # Modules that talk to the user or use the key: above our line, one runs before the waiter can hold
 # it back, so a request never waits hidden.
 TALKERS = frozenset({"pam_fprintd.so", "pam_u2f.so"})
@@ -181,6 +185,75 @@ def after_install_problems(text: str) -> list[str]:
     return found
 
 
+# Spec v2.4: with both a key and a reader the file has one of two orders ([polkit] auth-order).
+ORDERS: dict[Order, Shape] = {"key-first": "fido2+fingerprint", "finger-first": "fingerprint+fido2"}
+_ORDER_LINES: dict[Order, tuple[str, ...]] = {"key-first": ("u2f", "gate", "fprintd"),
+                                              "finger-first": ("gate", "fprintd", "u2f")}
+
+
+def order_of(text: str) -> Order | None:
+    """The file's key / fingerprint order, from the shape where our line goes (our line itself is not
+    needed); None without both a key and a reader in a known shape."""
+    planned = analyse(text).planned
+    return next((order for order, shape in ORDERS.items() if shape == planned), None)
+
+
+def needs_apply_action(text: str) -> bool:
+    """Whether the apply helper has anything it could do to this file (its polkit action is installed
+    only then): a key / fingerprint order to choose."""
+    return order_of(text) is not None
+
+
+def order_problems(text: str) -> list[str]:
+    """Why the file's order cannot be changed (an empty list: it can): the installer's own checks,
+    and both a key and a reader."""
+    state = analyse(text)
+    found = install_problems(state)
+    if state.planned is not None and state.planned not in ORDERS.values():
+        found.append(f"only a file with both pam_u2f and the fingerprint reader has an order (this one: {state.planned})")
+    return found
+
+
+def _kind(line: str) -> str:
+    if is_waiter_line(line):
+        return "ours"
+    if is_u2f_line(line):
+        return "u2f"
+    if is_gate_line(line):
+        return "gate"
+    return "fprintd" if is_fprintd_line(line) else ""
+
+
+def reorder(text: str, order: Order) -> str:
+    """The key / fingerprint lines in `order`, our line (when there) directly above them with the new
+    shape's N; every other line, and comments or blanks between them, unchanged and in place.
+    Unchanged when order_problems finds anything."""
+    if order_problems(text):
+        return text
+    lines = text.splitlines(keepends=True)
+    at = [i for i, line in enumerate(lines) if _kind(line)]
+    block = lines[at[0] : at[-1] + 1]
+    known = {_kind(line): line for line in block if _kind(line)}
+    new = [waiter_line(len(SHAPES[ORDERS[order]])) + "\n"] if "ours" in known else []
+    new += [known[k] for k in _ORDER_LINES[order]]
+    return "".join([*lines[: at[0]], *new, *(line for line in block if not _kind(line)), *lines[at[-1] + 1 :]])
+
+
+def after_order_problems(before: str, after: str, order: Order) -> list[str]:
+    """Post-conditions of a reorder: the order asked for, our line still right (or still absent),
+    and no other line changed (only moved)."""
+    found = after_install_problems(after) if analyse(before).ours else after_remove_problems(after)
+    if order_of(after) != order:
+        found.append(f"the order is not {order}")
+
+    def others(text: str) -> list[str]:
+        return sorted(line.strip() for line in text.splitlines() if not is_waiter_line(line))
+
+    if others(before) != others(after):
+        found.append("a line other than ours changed")
+    return found
+
+
 def after_remove_problems(text: str) -> list[str]:
     s = analyse(text)
     found = [] if text.strip() else ["the file is empty"]
diff --git a/lib/system_apply.py b/lib/system_apply.py
index 91f8e37..28270c7 100755
--- a/lib/system_apply.py
+++ b/lib/system_apply.py
@@ -11,6 +11,15 @@ uninstall, from the root-owned copy this script installs next to the waiter:
                                           before the real file changes)
   system_apply.py trial-remove            the trial service, and the files unless polkit-1 uses them
 
+Install also writes the polkit action of each root helper while it has something to do in polkit-1
+(spec v2.4, v2.6; ACTIONS, wanted_actions): /usr/share/polkit-1/actions/<id>.policy, exec.path = that
+helper. org.ntw.auth-prompts.apply (auth-prompts-apply: the order, and turning the PIN on) is
+allow_active yes. Uninstall removes them (and leaves the file's settings as they are).
+
+Every change to polkit-1 holds an exclusive flock on /var/lib/omarchy-auth-prompts/apply.lock (the
+helpers may run in parallel, without a password), writes through a temp file of its own, and keeps
+the newest BACKUPS_KEPT backups.
+
 The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
 up under /var/lib/omarchy-auth-prompts/backups/ (not in /etc/pam.d, where every file is a PAM
 service), the new text is checked before it is written (the dry run) and the file after (post-
@@ -35,12 +44,15 @@ O_NOFOLLOW and must be a regular file; anything else is refused.
 from __future__ import annotations
 
 import argparse
+import contextlib
 import datetime
+import fcntl
 import os
 import shutil
 import stat
 import subprocess
 import sys
+import tempfile
 from pathlib import Path
 from typing import TYPE_CHECKING
 
@@ -51,7 +63,7 @@ sys.path[:0] = [str(HERE), *(str(d) for d in [HERE.parent / "polkit-dialog"] if
 import pam_edit  # noqa: E402
 
 if TYPE_CHECKING:
-    from collections.abc import Callable
+    from collections.abc import Callable, Generator
 
 TARGET = "usr/local/lib/omarchy-auth-prompts"
 PAM = "etc/pam.d/polkit-1"
@@ -65,7 +77,83 @@ FILES: dict[str, tuple[str, int]] = {
     "lib/fido_locks.py": ("polkit-dialog/fido_locks.py", 0o644),
     "lib/pam_edit.py": ("lib/pam_edit.py", 0o644),
     "lib/system_apply.py": ("lib/system_apply.py", 0o644),
+    "bin/auth-prompts-apply": ("bin/auth-prompts-apply", 0o755),
+    "lib/auth_apply.py": ("lib/auth_apply.py", 0o644),
 }
+# The polkit actions of the root helpers (spec v2.6: split by security direction). One action per
+# helper program: pkexec matches `exec.path` against the realpath of the program it runs, so which
+# action authorised a run is which program runs, never anything the caller passes.
+APPLY_ACTION = "org.ntw.auth-prompts.apply"     # the order, and (v2.5) turning the PIN on: no password
+APPLY_HELPER = f"/{TARGET}/bin/auth-prompts-apply"
+ACTIONS: dict[str, tuple[str, str, str]] = {    # id -> (helper, allow_active, description)
+    APPLY_ACTION: (APPLY_HELPER, "yes",
+                   "Put the security key or the fingerprint reader first, or require the security key PIN, for polkit"),
+}
+ACTIONS_DIR = "usr/share/polkit-1/actions"
+
+
+def policy_path(action: str) -> str:
+    return f"{ACTIONS_DIR}/{action}.policy"
+
+
+def policy_text(action: str) -> str:
+    helper, active, description = ACTIONS[action]
+    return f"""<?xml version="1.0" encoding="UTF-8"?>
+<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
+ "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
+<policyconfig>
+  <vendor>omarchy-auth-prompts</vendor>
+  <action id="{action}">
+    <description>{description}</description>
+    <message>Authentication is required to change how polkit asks for the security key and the fingerprint reader</message>
+    <defaults>
+      <allow_any>auth_admin</allow_any>
+      <allow_inactive>auth_admin</allow_inactive>
+      <allow_active>{active}</allow_active>
+    </defaults>
+    <annotate key="org.freedesktop.policykit.exec.path">{helper}</annotate>
+  </action>
+</policyconfig>
+"""
+
+
+def wanted_actions(polkit: str) -> set[str]:
+    """The actions whose helper has something to do in this polkit-1."""
+    return {APPLY_ACTION} if pam_edit.needs_apply_action(polkit) else set()
+
+
+def write_policies(root: Path, polkit: str) -> None:
+    """Each helper's polkit action while it has something to do in polkit-1; the others removed."""
+    wanted = wanted_actions(polkit)
+    for action in ACTIONS:
+        path = root / policy_path(action)
+        if action not in wanted:
+            if path.exists() or path.is_symlink():
+                unlink_synced(path)
+                print(f"{path}: removed (nothing for its helper to change)")
+            continue
+        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
+        write_synced(path, policy_text(action), mode=0o644)
+        print(f"{path}: written (polkit action {action})")
+
+
+def remove_policies(root: Path) -> None:
+    for action in ACTIONS:
+        path = root / policy_path(action)
+        if path.exists() or path.is_symlink():
+            unlink_synced(path)
+            print(f"{path}: removed (the file's settings stay as they are)")
+
+
+def action_ready(root: Path, action: str) -> bool:
+    """The action's policy file is installed as this release writes it and its helper is there (read
+    as the user: both are world-readable). The plugin runs a helper only then."""
+    helper = ACTIONS[action][0]
+    try:
+        written = (root / policy_path(action)).read_text(encoding="utf-8")
+    except (OSError, UnicodeDecodeError):
+        return False
+    return written == policy_text(action) and (root / helper.lstrip("/")).is_file()
 
 
 def remove_tree(path: Path) -> None:
@@ -137,34 +225,64 @@ def install_files(release: Path, root: Path, as_root: bool) -> None:
     remove_tree(old)
 
 
-def write_synced(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
-    """Replace `path` with `text`: temp file, fsync, owner and mode (of `like`), rename, fsync dir."""
-    tmp = path.with_name(f".{path.name}.new")
-    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
+LOCK = "var/lib/omarchy-auth-prompts/apply.lock"
+BACKUPS_KEPT = 10
+
+
+@contextlib.contextmanager
+def locked(root: Path) -> Generator[None]:
+    """One writer of polkit-1 at a time (the helpers can run without a password, in parallel): an
+    exclusive flock on a root-only lock file around read, check, write and re-check."""
+    lock = root / LOCK
+    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
+    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
     try:
-        os.write(fd, text.encode())
-        os.fsync(fd)
+        fcntl.flock(fd, fcntl.LOCK_EX)
+        yield
     finally:
         os.close(fd)
-    tmp.chmod(stat.S_IMODE(like.st_mode) if like is not None else mode)
-    if like is not None and os.geteuid() == 0:
-        os.chown(tmp, like.st_uid, like.st_gid)
-    tmp.replace(path)
+
+
+def write_synced(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
+    """Replace `path` with `text`: a temp file of its own (mkstemp: never shared with another run),
+    fsync, owner and mode (of `like`), rename, fsync dir."""
+    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
+    tmp = Path(name)
+    try:
+        try:
+            os.write(fd, text.encode("utf-8"))
+            os.fsync(fd)
+        finally:
+            os.close(fd)
+        tmp.chmod(stat.S_IMODE(like.st_mode) if like is not None else mode)
+        if like is not None and os.geteuid() == 0:
+            os.chown(tmp, like.st_uid, like.st_gid)
+        tmp.replace(path)
+    except BaseException:
+        tmp.unlink(missing_ok=True)
+        raise
     fsync_dir(path.parent)
 
 
+def prune_backups(backups: Path, keep: int = BACKUPS_KEPT) -> None:
+    """The newest `keep` backups stay (the names sort by time)."""
+    for old in sorted(backups.glob("polkit-1.*"))[:-keep]:
+        old.unlink(missing_ok=True)
+
+
 def edit_pam(root: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
              out: Callable[[str], None]) -> bool:
-    """Back up, check the new text, write it in place of the old, check again; undo on failure."""
+    """Back up, check the new text, write it in place of the old, check again; undo on failure.
+    The caller holds `locked(root)`."""
     pam = root / PAM
     problem = pam_file_problem(pam)
     if problem:
         out(f"{pam}: {problem}; nothing changed")
         return False
     try:
-        text = pam.read_text()
+        text = pam.read_text(encoding="utf-8")
         st = pam.stat()
-    except OSError as e:
+    except (OSError, UnicodeDecodeError) as e:
         out(f"{pam}: cannot read it ({e}); nothing changed")
         return False
     new = change(text)
@@ -184,13 +302,19 @@ def edit_pam(root: Path, change: Callable[[str], str], problems: Callable[[str],
         n += 1
         backup = backups / f"polkit-1.{stamp}-{n}"
     write_synced(backup, text, mode=0o600)
+    prune_backups(backups)
     try:
         write_synced(pam, new, like=st)
-        found = problems(pam.read_text())
-    except OSError as e:
+        found = problems(pam.read_text(encoding="utf-8"))
+    except (OSError, UnicodeDecodeError) as e:
         found = [f"writing failed: {e}"]
     if found:
-        write_synced(pam, text, like=st)
+        try:
+            write_synced(pam, text, like=st)
+        except OSError as e:
+            out(f"{pam}: the written file was wrong ({'; '.join(found)}) and putting the backup back failed "
+                f"({e}): restore {backup} by hand")
+            return False
         out(f"{pam}: put the backup back, the written file was wrong: {'; '.join(found)}")
         return False
     out(f"{pam}: changed (backup {backup})")
@@ -213,12 +337,13 @@ def main(argv: list[str]) -> int:
         print(f"system_apply.py: {root / PAM}: {problem}; nothing changed", file=sys.stderr)
         return 1
     try:
-        polkit = (root / PAM).read_text()
+        polkit = (root / PAM).read_text(encoding="utf-8")
     except OSError as e:
         print(f"system_apply.py: cannot read {root / PAM} ({e}); nothing changed", file=sys.stderr)
         return 1
     try:
-        return run(args, root, polkit, as_root)
+        with locked(root):
+            return run(args, root, polkit, as_root)
     except (OSError, subprocess.CalledProcessError) as e:
         print(f"system_apply.py: FAILED: {e}", file=sys.stderr)
         return 1
@@ -252,9 +377,13 @@ def run(args: argparse.Namespace, root: Path, polkit: str, as_root: bool) -> int
             write_synced(root / TRIAL, text)
             print(f"{root / TRIAL}: written (a copy of polkit-1 with our line)")
             return 0
-        return 0 if edit_pam(root, pam_edit.insert, pam_edit.after_install_problems, print) else 1
+        if not edit_pam(root, pam_edit.insert, pam_edit.after_install_problems, print):
+            return 1
+        write_policies(root, (root / PAM).read_text(encoding="utf-8"))
+        return 0
     if not edit_pam(root, pam_edit.remove, pam_edit.after_remove_problems, print):
         return 1
+    remove_policies(root)
     remove_tree(root / TARGET)
     print(f"{root / TARGET}: removed")
     unlink_synced(root / TRIAL)
diff --git a/lib/system_checks.py b/lib/system_checks.py
index 984fbc8..7399244 100644
--- a/lib/system_checks.py
+++ b/lib/system_checks.py
@@ -9,7 +9,9 @@ import os
 import re
 import stat as stat_mod
 import subprocess
+import tomllib
 from pathlib import Path
+from typing import cast
 
 import busy
 import pam_edit
@@ -125,6 +127,18 @@ def helper_sandbox_problems() -> list[str]:
             for k, v in SANDBOX_WANTED.items() if values.get(k) not in v]
 
 
+def auth_order_setting() -> str:
+    """[polkit] auth-order in ~/.config/omarchy/shell.toml (spec v2.4): "key-first", "finger-first",
+    or "" (unset or anything else: the file's order is left as it is)."""
+    try:
+        data = tomllib.loads((Path.home() / ".config/omarchy/shell.toml").read_text())
+    except (OSError, ValueError):
+        return ""
+    polkit: object = data.get("polkit")
+    value = cast("dict[str, object]", polkit).get("auth-order") if isinstance(polkit, dict) else None
+    return value if isinstance(value, str) and value in ("key-first", "finger-first") else ""
+
+
 def pam_text() -> str:
     try:
         return settings.file("pam-polkit").read_text(errors="replace")
diff --git a/pyproject.toml b/pyproject.toml
index 963679f..b579c2b 100644
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -21,7 +21,8 @@ testpaths = ["tests"]
 [tool.ruff]
 target-version = "py314"
 # The Python entry points in bin/ have no .py suffix; they are thin, the logic is in lib/.
-extend-include = ["bin/yk-has-cred", "bin/auth-turn", "bin/omarchy-ssh-askpass", "bin/auth-turn-pam"]
+extend-include = ["bin/yk-has-cred", "bin/auth-turn", "bin/omarchy-ssh-askpass", "bin/auth-turn-pam",
+                  "bin/auth-prompts-apply"]
 extend-exclude = [
     # Not in the gate, each for a reason (see README "Python and the gate"):
     "polkit-dialog/fido-wait-free.py",        # replaced by the PAM turn waiter in project C
```

Create `lib/auth_apply.py` (the helper's logic; it runs as root and imports only the standard library, `pam_edit` and `system_apply`):

```python
"""auth-prompts-apply: change how /etc/pam.d/polkit-1 asks for the security key and the fingerprint
reader, from the user's [polkit] settings (spec v2.4: auth-order). Installed root-owned with the
waiter (install.py --system) and run through pkexec: the polkit action
org.ntw.auth-prompts.apply (exec.path = this helper, allow_active yes) needs no password in the
active session, so it only ever makes changes that do not weaken authentication (spec v2.6).

  auth-prompts-apply --order key-first|finger-first

Exactly that argv; anything else exits 2 before anything is read. Not root: exit 1. It reads and
writes only /etc/pam.d/polkit-1 (a regular root-owned file, not writable by group or others) and
the backup directory, under the installer's lock and with its own safety (system_apply.edit_pam): the file must be a
known shape with both pam_u2f and the clamshell gate + pam_fprintd pair (pam_edit.order_problems),
the new text is checked before it is written, a backup is taken, temp + fsync + rename + directory
fsync, and a failed post-condition puts the backup back. Only the known lines move, verbatim, and
our line's N is rewritten; nothing else in the file changes. No path comes from the caller or the
environment.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pam_edit
import system_apply

if TYPE_CHECKING:
    from collections.abc import Callable

    from pam_edit import Order

USAGE = "usage: auth-prompts-apply --order key-first|finger-first"


def apply(order: Order, root: Path = Path("/"), owner: int = 0, out: Callable[[str], None] = print) -> int:
    """Reorder root/etc/pam.d/polkit-1; 0 when it is in `order` afterwards, 1 when nothing changed
    because it could not be done. `root` and `owner` are for tests; main() passes / and 0."""
    pam = root / system_apply.PAM
    problem = system_apply.pam_file_problem(pam)
    if problem:
        out(f"{pam}: {problem}; nothing changed")
        return 1
    st = pam.lstat()
    if st.st_uid != owner or st.st_mode & 0o022:
        out(f"{pam}: not owned by uid {owner} or writable by group/others; nothing changed")
        return 1
    with system_apply.locked(root):            # one writer at a time: read, check, write, re-check
        try:
            text = system_apply.read_regular(pam).decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            out(f"{pam}: cannot read it ({e}); nothing changed")
            return 1
        found = pam_edit.order_problems(text)
        if found:
            out(f"{pam}: refusing: {'; '.join(found)}")
            return 1
        ok = system_apply.edit_pam(root, lambda t: pam_edit.reorder(t, order),
                                   lambda new: pam_edit.after_order_problems(text, new, order), out)
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if argv == ["--order", "key-first"]:
        order: Order = "key-first"
    elif argv == ["--order", "finger-first"]:
        order = "finger-first"
    else:
        print(USAGE, file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("auth-prompts-apply: run it as root (through pkexec); nothing changed", file=sys.stderr)
        return 1
    try:
        return apply(order)
    except (OSError, ValueError) as e:
        print(f"auth-prompts-apply: FAILED: {e}", file=sys.stderr)
        return 1
```

Create `bin/auth-prompts-apply` and make it executable (`chmod 0755 bin/auth-prompts-apply`):

```python
#!/usr/bin/python3 -I
"""auth-prompts-apply: the root helper behind [polkit] auth-order; the logic is in lib/auth_apply.py."""

import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

from auth_apply import main  # noqa: E402

sys.exit(main(sys.argv[1:]))
```

The plugin, `polkit-dialog/PolkitModel.js` and `polkit-dialog/PolkitAgent.qml` (a unified diff; `git apply` takes it as is). The JS goes at the end of the file and adds its exports with `Object.assign`, so it never touches the lines 16C changes:

```diff
diff --git a/polkit-dialog/PolkitAgent.qml b/polkit-dialog/PolkitAgent.qml
index 0310f7e..40e54da 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -870,6 +870,80 @@ Item {
   // fire again: begin it (and start its companion) here.
   Component.onCompleted: if (polkitAgent.isActive && polkitAgent.flow) beginFlow()
 
+  // Spec v2.4/v2.6: the [polkit] settings in the user's own ~/.config/omarchy/shell.toml (never a
+  // theme's: Color.userShellValues), applied by a root helper. Checked shortly after the plugin
+  // loads, when a setting changes and when a request ends: one probe (`auth-turn pam-settings`, as
+  // the user), then the next step (PolkitModel.nextAuthStep), then a new probe, until nothing is
+  // left. Never while a polkit request is active; each value once; results are notifications.
+  readonly property string authOrderSetting: PolkitModel.authOrderSetting(Color.userShellValues["polkit.auth-order"])
+  property var authAttempted: ({})
+  property var authStep: ({})
+  property bool authStepStarted: false
+  onAuthOrderSettingChanged: checkAuthSettings()
+
+  function authSettings() {
+    return {order: authOrderSetting}
+  }
+
+  function checkAuthSettings() {
+    if (InstallPaths.authTurn === "" || polkitAgent.isActive) return
+    if (authProbe.running || authStepProc.running) return
+    authProbe.running = true
+  }
+
+  function postAuthNotice(n) {
+    Quickshell.execDetached([PolkitModel.NOTIFY, "-u", n.urgency, n.summary, n.body])
+  }
+
+  function runAuthStep(step) {
+    if (!step.kind) return
+    var done = Object.assign({}, authAttempted)
+    done[step.key] = step.value
+    authAttempted = done
+    authStep = step
+    if (step.kind === "notify") {
+      postAuthNotice(step.notice)
+      Qt.callLater(checkAuthSettings)
+      return
+    }
+    authStepStarted = false
+    authStepProc.command = step.command
+    authStepProc.running = true
+  }
+
+  Timer {
+    interval: 3000
+    running: true
+    repeat: false
+    onTriggered: root.checkAuthSettings()
+  }
+
+  Process {
+    id: authProbe
+    command: [InstallPaths.authTurn, "pam-settings"]
+    stdout: StdioCollector { id: authProbeOut; waitForEnd: true }
+    onExited: {
+      var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text),
+                   active: polkitAgent.isActive, attempted: root.authAttempted}
+      root.runAuthStep(PolkitModel.nextAuthStep(state))
+    }
+  }
+
+  Process {
+    id: authStepProc
+    onStarted: root.authStepStarted = true
+    onExited: (exitCode, exitStatus) => {
+      console.log("omarchy polkit: " + root.authStep.command.join(" ") + ": exit " + exitCode)
+      root.postAuthNotice(PolkitModel.authStepNotice(root.authStep, exitCode))
+      Qt.callLater(root.checkAuthSettings)
+    }
+    // A program that cannot be started emits no exited: say so, and go on with the next step.
+    onRunningChanged: if (!running && !root.authStepStarted) {
+      root.postAuthNotice(PolkitModel.authStepNotice(root.authStep, -1))
+      Qt.callLater(root.checkAuthSettings)
+    }
+  }
+
   PolkitAgent {
     id: polkitAgent
     path: "/org/omarchy/PolkitAgent"
@@ -881,6 +955,7 @@ Item {
       else {
         root.begunFlow = null
         if (!root.closing) root.resetSnapshot()
+        root.checkAuthSettings()
       }
     }
     onIsRegisteredChanged: {
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index dd382e8..fc1a265 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -467,3 +467,63 @@ if (typeof module !== "undefined") {
     PREVIEW_BACKDROP: PREVIEW_BACKDROP
   }
 }
+
+// ---- spec v2.4/v2.6: [polkit] settings applied by a root helper ---------------------------------
+// The settings come from the user's own shell.toml only (Color.userShellValues), never from a theme.
+// The plugin runs a helper only when `auth-turn pam-settings` (as the user, with the helper's own
+// rules) says it would succeed with its polkit action installed, one step at a time, each setting on
+// its own, once per value; never while a polkit request is active.
+var APPLY_HELPER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply"
+var PKEXEC = "/usr/bin/pkexec"
+var NOTIFY = "/usr/bin/omarchy-notification-send"
+var AUTH_ORDERS = ["key-first", "finger-first"]
+
+// The setting: "key-first", "finger-first", or "" (unset or anything else: leave the file alone).
+function authOrderSetting(value) {
+  var s = String(value || "").replace(/^\s+|\s+$/g, "").toLowerCase()
+  return AUTH_ORDERS.indexOf(s) === -1 ? "" : s
+}
+
+// `auth-turn pam-settings` output -> {order, orderReady} ("" / false for anything unexpected).
+function authProbe(text) {
+  var d = {}
+  try { d = JSON.parse(String(text || "")) || {} } catch (e) { d = {} }
+  return {order: AUTH_ORDERS.indexOf(d.order) === -1 ? "" : d.order, orderReady: d.orderReady === true}
+}
+
+// The next thing to do, or {kind: ""}: {kind: "run", key, value, command} or {kind: "notify", key,
+// value, notice}. `attempted` holds the value each key was last acted on; the runner records it, so
+// nothing repeats (no retry loop) and each setting is decided on its own.
+function nextAuthStep(o) {
+  o = o || {}
+  var p = o.probe || authProbe("")
+  var done = o.attempted || {}
+  if (o.active) return {kind: ""}
+  var order = authOrderSetting((o.settings || {}).order)
+  if (order !== "" && p.order !== "" && order !== p.order && p.orderReady && done.order !== order)
+    return {kind: "run", key: "order", value: order, command: [PKEXEC, APPLY_HELPER, "--order", order]}
+  return {kind: ""}
+}
+
+// The result notification of one helper run (exit -1: it could not be started).
+function authStepNotice(step, exitCode) {
+  var command = (step.command || []).slice(1).join(" ")
+  if (exitCode === 0 && step.key === "order")
+    return {urgency: "normal", summary: (step.value === "key-first" ? "Security key" : "Fingerprint") + " first for polkit",
+            body: "The order in /etc/pam.d/polkit-1 now follows [polkit] auth-order."}
+  return {urgency: "critical", summary: "Could not change the polkit sign-in settings",
+          body: command + (exitCode < 0 ? " could not be started" : " exited " + exitCode) +
+                ". It is not tried again until the setting changes; install.py install --system --check says why."}
+}
+
+if (typeof module !== "undefined") {
+  Object.assign(module.exports, {
+    APPLY_HELPER: APPLY_HELPER,
+    PKEXEC: PKEXEC,
+    NOTIFY: NOTIFY,
+    authOrderSetting: authOrderSetting,
+    authProbe: authProbe,
+    nextAuthStep: nextAuthStep,
+    authStepNotice: authStepNotice
+  })
+}
```

- [ ] **Step 4: Write the proposal**

Create `docs/proposals/omarchy-pam-profiles.md`:

````markdown
# Proposal: Omarchy owns its PAM files and renders them from a profile

Status: an idea for Omarchy upstream, not built here. This project (omarchy-auth-prompts, C2 spec
amendment v2.4) works with the files as Omarchy's scripts leave them today, and documents here how
the same result could be had more simply if Omarchy rendered them itself.

## The problem today

Omarchy configures authentication by editing PAM files in place with `sed`:

| script | file | edit |
|---|---|---|
| `omarchy-setup-security-fido2` | `/etc/pam.d/sudo`, `/etc/pam.d/polkit-1` | `sed -i '1i auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2'` (or a heredoc when polkit-1 is missing) |
| `omarchy-setup-security-fingerprint` | the same two | `sed -i '1i auth sufficient pam_fprintd.so'`, then the clamshell gate inserted before `pam_fprintd` |
| migration `1784818437.sh` | the same two | the clamshell gate, for setups from before it existed |
| `omarchy-remove-security-fido2` / `-fingerprint` | the same two | `sed -i '/pam_u2f\.so/d'`, `'/pam_fprintd\.so/d'`, `'/omarchy-hw-laptop-closed/d'` |
| `install/config/increase-lockout-limit.sh` | `system-auth`, `sddm-autologin` | `pam_faillock` options |
| `install/login/sddm.sh` | `sddm` | drops `pam_gnome_keyring` |

What follows from that:

- **The order is an accident of history.** FIDO2 set up first and then the reader gives `gate, pam_fprintd, pam_u2f`. The other way round, `1i` puts `pam_u2f` on top: `pam_u2f, gate, pam_fprintd`. The user never chose either.
- **Nobody owns the file.** `/etc/pam.d/polkit-1` belongs to no package; the polkit package ships `/usr/lib/pam.d/polkit-1`, and `/etc` shadows it once anything writes there. Every tool that wants a line (this project's queue waiter, a future PIN option) must recognise every shape the scripts can leave, and must survive later `sed` edits made under it. `install.py --system` here does exactly that: it recognises four known shapes and refuses the rest.
- **Removal is a pattern delete.** A `/pam_u2f\.so/d` also takes out any other line that mentions the module, such as a commented example or a second, deliberately different entry.
- **There is no record of intent.** The file is the only state, so no tool can answer "what did the user ask for", and nothing can repair drift.

## The proposal: one declarative profile, one renderer

Like Fedora's `authselect`, Omarchy keeps a small **profile** of what the user chose and **renders** the files it owns from it. It never edits them in place.

### The profile

`/etc/omarchy/auth.toml` (root-owned, 0644):

```toml
# Written only by omarchy-auth; edit with `omarchy-auth set ...` or the settings menu.
version = 1

[methods]
fido2 = true            # pam_u2f with the key list in /etc/fido2/fido2
fingerprint = true      # pam_fprintd, behind the clamshell gate on laptops
order = "key-first"     # "key-first" | "finger-first"; only used when both are on
fido2_pin = false       # pam_u2f pinverification=1 (C3's optional PIN)

[services]              # which stacks get the methods
sudo = true
polkit = true

[extensions]            # lines other projects may place, at fixed slots (see below)
polkit_queue = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
```

### The renderer

One tool, `omarchy-auth`, the only writer of `/etc/pam.d/{sudo,polkit-1}` (and of
`/etc/pam.d/omarchy-lock-fingerprint`):

```
omarchy-auth show                      # the profile, and whether each file matches it
omarchy-auth set fido2 on|off
omarchy-auth set fingerprint on|off
omarchy-auth set order key-first|finger-first
omarchy-auth set fido2-pin on|off
omarchy-auth extension set polkit_queue <absolute root-owned path> | unset
omarchy-auth apply [--dry-run]         # render, diff, back up, write (temp + fsync + rename)
omarchy-auth check                     # exit 1 on drift (a file edited by hand); never rewrites
omarchy-auth adopt                     # migration: read today's files into a profile
```

Each `set` changes the profile and runs `apply`. `apply` renders each owned file from a template
with fixed **slots**:

```
#%PAM-1.0
# Rendered by omarchy-auth from /etc/omarchy/auth.toml. Do not edit: run omarchy-auth.
{{ slot "before-methods" }}            # extensions (the polkit queue waiter, N computed)
{{ methods in profile order }}         # pam_u2f cue [pinverification=1] / gate + pam_fprintd
auth      required  pam_unix.so        # polkit-1; sudo: auth include system-auth
account   required  pam_unix.so
password  required  pam_unix.so
session   required  pam_unix.so
```

The renderer computes every jump itself. The clamshell gate's `success=1` skips `pam_fprintd`;
an extension in `before-methods` that must skip the methods gets `success=N`, with N the number
of method lines. No other tool has to count lines or recognise shapes.

### What the scripts and the menu become

- `omarchy-setup-security-fido2`: register the key, then `omarchy-auth set fido2 on`.
- `omarchy-setup-security-fingerprint`: enroll and verify, then `omarchy-auth set fingerprint on`.
- `omarchy-remove-security-*`: `omarchy-auth set fido2 off` / `set fingerprint off`, then the package and data clean-up as today.
- **Settings menu** (`omarchy-menu`, Security): "Sign-in order: key first / fingerprint first", which runs `omarchy-auth set order ...` through the menu's usual privileged path, plus "FIDO2 PIN for sudo/polkit: on/off".
- `omarchy-auth check` runs in `omarchy update`'s health checks and reports drift instead of
  silently fighting it.

### Migration from today's sed edits

A one-time migration runs `omarchy-auth adopt`:

1. Read `/etc/pam.d/{sudo,polkit-1}` and recognise the shapes the old scripts produce: `pam_u2f` alone; gate + `pam_fprintd`; both, in either order; old fingerprint setups without the gate. Read `pinverification=1` from the `pam_u2f` line. The order comes from which method is on top.
2. If a file is a recognised shape plus only known extra lines (this project's waiter line, which it maps to `extensions.polkit_queue`), write the profile and render. The rendered file must be identical to the adopted one, apart from the header comment and normalised whitespace. Otherwise `adopt` refuses, and the migration says so.
3. If a file has anything else (hand edits), leave it alone, write the profile with `managed = false` for that service, and print the diff the renderer would make. The user opts in with `omarchy-auth apply --force <service>` after reading it.
4. Back up every file before the first render under `/var/lib/omarchy-auth/backups/`, as this project does today.

Because rendering is deterministic, a later `omarchy-auth check` catches any `sed` an old script or a user still runs, and `apply` fixes it.

## How this project would plug in

- **The queue waiter** (`auth-turn-pam`) would stop editing `polkit-1`. `install.py install --system` would run `omarchy-auth extension set polkit_queue /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam`, and `uninstall --system` would run `extension unset`. The renderer places the line in the `before-methods` slot and computes N. The waiter's own runtime check (`pam_waiter.waiter_shape`) stays as defence in depth, but it would only ever see rendered shapes.
- **The root helpers** (`auth-prompts-apply --order … | --pin required` behind `org.ntw.auth-prompts.apply`, `allow_active` yes, and `auth-prompts-pin-off` behind `org.ntw.auth-prompts.pin-off`, `auth_admin`) would be replaced by Omarchy's own `omarchy-auth set order` / `set fido2-pin`. Its polkit actions would be split the same way, by security direction: changes that keep or strengthen authentication need no password in the active session, and any change that weakens it (the PIN off, a method removed) needs an administrator. The settings menu and the polkit plugin's `[polkit] auth-order` and `security-key-pin` would call `pkexec omarchy-auth set …`. This project would drop its helper, its policy file and the shape-recognition code in `pam_edit.reorder`.
- **C3's optional PIN** (`[polkit] security-key-pin`) would be `omarchy-auth set fido2-pin on|off`, instead of this project's helper adding or removing `pinverification=1` on the `pam_u2f` line.
- **`install --system --check`** would ask `omarchy-auth check` and `omarchy-auth show`, instead of parsing the file.

Until Omarchy has something like this, this project keeps its narrow, shape-checked edits: a
single line inserted, a reorder of exactly the known lines, both with backups and post-conditions.
Everything else it refuses.
````

- [ ] **Step 5: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q -n auto tests/test_auth_apply.py tests/test_install_system.py tests/test_cli.py tests/test_polkit_auth_order_wiring.py
/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null
make gate
make test
```

Expected: `qmlformat` silent with exit 0; `make gate` clean; `make test` passes with **+83 pytest and +22 polkit model tests**: `775 passed`, `198 model tests pass`, `76 askpass model tests pass`, `all passed` on 16A alone, and `794`/`226`/`86` with 16A to 16D all in.

- [ ] **Step 6: Commit**

```bash
git add lib/auth_apply.py bin/auth-prompts-apply lib/pam_edit.py lib/system_apply.py lib/system_checks.py \
        install.py lib/auth_turn_cli.py pyproject.toml polkit-dialog/PolkitModel.js polkit-dialog/PolkitAgent.qml \
        polkit-dialog/test-model.js tests/test_auth_apply.py tests/test_polkit_auth_order_wiring.py \
        tests/test_install_system.py tests/test_cli.py docs/proposals/omarchy-pam-profiles.md
git commit -q -m "C2 task 16D: the key / fingerprint order: the root apply helper (--order), its polkit action, auth-turn pam-settings, the plugin setting

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FXZUZBQoWgpbf6kY7bDzZm"
```

---

### Task 16E: the optional polkit PIN (C3 folded in): on through the apply helper, off only through `auth-prompts-pin-off` (admin), the tries at the turn, the wrong-PIN notice

Spec v2.5, v2.6. `[polkit] security-key-pin = "required" | "off"` in the user's own `~/.config/omarchy/shell.toml` puts `pinverification=1` on the `sufficient` `pam_u2f` line, or takes it off. The password stays the fallback.

- **Split by security direction (spec v2.6, review B1).**
  - `auth-prompts-apply` gains `--pin required` only. It adds exactly `pinverification=1` (at the end of the options, before a trailing comment) and nothing else changes. Its argvs are exactly `--order X`, `--pin required`, or both in either order. `--pin off` exits 2.
  - Turning the PIN off is a separate root program, `auth-prompts-pin-off` (no arguments), behind its own action `org.ntw.auth-prompts.pin-off` (`auth_admin` everywhere). Its launcher fixes the mode, so which action authorised a run is which program pkexec ran.
  - It removes exactly the option, and refuses while a credential in the line's authfile was registered with `+pin` (review m7).
  - Both keep the same safety (refusals, lock, backup, post-conditions with restore).
- **FIDO2-only files.** The PIN works on them: both actions are written for any file with a single `sufficient` `pam_u2f` in a known shape. The order part still needs both methods.
- **The plugin** reads `Color.userShellValues["polkit.security-key-pin"]`. `auth-turn pam-settings` gains `pin`, `pinOnReady`, `pinOffReady`, `keyPin` and `keyPlug`. `PolkitModel.nextAuthStep` decides the PIN after the order, each on its own:
  - **PIN wanted on, file off:** run `pkexec auth-prompts-apply --pin required` once, when ready.
  - **The key has no PIN:** when its latest reading of this plug says `noclientPin`, refuse with a notice and no `pkexec`. The notice is said once per plug and reading, and the plugin re-checks every 60 s while the refusal is pending (review m4).
  - **Drift:** a PIN this shell turned on that is off again gets a critical notice, never a silent re-apply.
  - **PIN wanted off, file on:** never run. A notice gives the admin command.
- **The companion.**
  - At the turn of a request whose root waiter is still holding `pam_u2f` back, it reads the one plugged-in key's tries before it lets `pam_u2f` run.
  - It records the reading in the plug record and says the tries as `pinRetries`. The card's PIN mode shows them under the field in the SSH card's wording (a twin, compared in the model test).
  - After a PIN answer that PAM moved on from (`pin-failed` from the card), it re-reads the tries inside its turn. "Moved on" includes the fingerprint reader's message, key first with a reader (review m5). It uses the watchdog's rule, now one shared function (`wrong_pin.reread`): same plug-in, `Wrong PIN for your security key: N tries left`, and the replug reminder at 3 or fewer.
- **The flaky gate test.** `tests/test_gate.py::test_waiting_notification_is_critical_with_a_token_and_a_click` is made deterministic (see below).

**Depends on 16A–16D** (the apply helper, its action and the plugin's runner from 16D, the `bio`/plug record code of 16B in `keys.py` and the companion's `_say`, 16C's companion and card). It runs last.

**Why the gate test flaked:** at the 0.5 s limit the gate posts the "ssh-turn-timeout" notice through `events.event`, which runs the notifier **detached** (`Popen`, not waited for). The test's notifier stub appended every call to one log file. When the detached call finished before the test read the log (rare, under load), its arguments followed the waiting toast's, and `args[9:]` held extra items: `['cancel', …, '--app-name', …]`. That is reproduced deterministically by sleeping 1 s before the read. The fix: the stub writes one file per call (`$$`), and the test takes the one call with `--exec`, the waiting toast, which is sent synchronously before the gate returns.

**Files:**
- Create: `lib/wrong_pin.py`, `bin/auth-prompts-pin-off` (launcher, mode 0755), `tests/test_wrong_pin.py`
- Modify:
  - `lib/keys.py` (`Reading.client_pin`, `parse_client_pin`, `_plugged_record`, `plugged_reading`, `plugged_pin_set`, the record)
  - `lib/watchdog.py` (`wrong_pin_check` calls `wrong_pin.reread`)
  - `lib/pam_edit.py` (`Pin`, `PIN_OPTION`, `pin_of`, `authfile_of`, `pin_problems`, `set_pin`, `after_pin_problems`; `needs_apply_action` also for a PIN to turn on)
  - `lib/auth_apply.py` (`Mode`, `parse(argv, mode)`, `apply(..., pin=)`, `pin_off_problems`, `_step`, `main(argv, mode)`), `bin/auth-prompts-apply` (docstring)
  - `lib/system_apply.py` (`FILES` + `auth-prompts-pin-off`, `PIN_OFF_ACTION`, `PIN_OFF_HELPER`, `ACTIONS`, `wanted_actions`)
  - `lib/system_checks.py` (`security_key_pin_setting`), `install.py` (`RELEASE_FILES`, `_check_apply`: PIN, mismatch, admin command), `lib/auth_turn_cli.py` (`pam_settings`: the PIN fields), `pyproject.toml`
  - `lib/polkit_session.py` (`Session(pin=, read_key=, reread=)`, `_read_tries`, `_pin_failed`, `pinRetries`, the `pin-failed` word)
  - `polkit-dialog/PolkitModel.js` (`authProbe` PIN fields, `nextAuthStep` → `nextPinStep`, `pinRefusalPending`, `pinTriesNote`, `pinAnswerFailed`, `pinSetting`, `PIN_OFF_HELPER`, `cardMessages` `pin`, `companionMessage().pinRetries`, `authStepNotice` for the PIN)
  - `polkit-dialog/PolkitAgent.qml` (`authPinSetting`, `authApplied`, `authRefusalPending` and its timer, `companionPinRetries`, the tries line, `pin-failed`)
- Test (modify): `tests/test_keys_args.py`, `tests/test_auth_apply.py`, `tests/test_install_system.py`, `tests/test_cli.py`, `tests/test_polkit_session.py`, `tests/test_polkit_auth_order_wiring.py`, `tests/test_gate.py`, `polkit-dialog/test-model.js`

**Interfaces:**
- Consumes:
  - `keys.single_device_reading`, `keys.check_replug`, `_records` (16B)
  - `notices.wrong_pin_summary`, `replug_detail`
  - `auth_apply`, `system_apply.ACTIONS`/`wanted_actions`/`action_ready`/`locked`, `_check_apply`, `pam_settings`, `nextAuthStep`, the QML runner (16D)
  - `Session._current_waiter_runs`, `_say` (16B/16C)
  - the card's `pinSubmitted`, `pinRequested`, `syncFromFlow`
- Produces:
  - `keys.Reading.client_pin: bool | None`, `keys.parse_client_pin(info) -> bool | None`, `keys.plugged_reading() -> (plug, client_pin) | None`, `keys.plugged_pin_set() -> bool | None`
  - `wrong_pin.reread(retries, plug, event, action, requester) -> keys.Reading | None` (the one wrong-PIN rule; the watchdog and the companion call it)
  - `pam_edit.Pin = Literal["required", "off"]`, `pin_of(text) -> Pin | None`, `authfile_of(text) -> str | None`, `pin_problems(text)`, `set_pin(text, pin)`, `after_pin_problems(before, after, pin)`
  - `auth_apply.parse(argv, mode="apply"|"pin-off") -> (order | None, pin | None) | None`, `auth_apply.apply(order, root, owner, out, pin=None)`, `auth_apply.pin_off_problems(text, root, owner)`
  - `system_apply.PIN_OFF_ACTION = "org.ntw.auth-prompts.pin-off"`, `PIN_OFF_HELPER`
  - CLI `auth-turn pam-settings` adds `"pin": "required"|"off"|null, "pinOnReady", "pinOffReady", "keyPin": "set"|"unset"|"unknown", "keyPlug": str`
  - `system_checks.security_key_pin_setting()`
  - companion stdin word `pin-failed`; stdout `"pinRetries": int` (-1 unknown) on every line
  - JS: `nextPinStep(o)`, `pinRefusalPending(o)`, `pinTriesNote`, `pinAnswerFailed({pinSubmitted, responseRequired, prompt, failed, message})`, `pinSetting`, `PIN_OFF_HELPER`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_wrong_pin.py`:

```python
"""wrong_pin.reread: the one wrong-PIN rule, shared by the ssh watchdog and the polkit companion
(spec v2.5)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import events
import keys
import notices
import pytest
import turns
import watchdog
import wrong_pin

if TYPE_CHECKING:
    from collections.abc import Callable

Posted = list[tuple[str, str, str, str, str]]


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> Posted:
    found: Posted = []

    def event(kind: str, summary: str, action: str, requester: str, detail: str = "", urgency: str = "normal",
              *, wait: bool = False) -> None:
        del urgency, wait
        found.append((kind, summary, action, requester, detail))

    monkeypatch.setattr(events, "event", event)
    return found


def reading_of(retries: int, plug: str = "boot:1:7") -> Callable[[], keys.Reading]:
    return lambda: keys.Reading("/dev/hidraw2", retries, "/sys/usb1/1-4", plug)


def test_a_drop_on_the_same_plug_posts_the_notice_with_the_replug_reminder_at_3(
        monkeypatch: pytest.MonkeyPatch, posted: Posted) -> None:
    monkeypatch.setattr(keys, "single_device_reading", reading_of(7))
    new = wrong_pin.reread(8, "boot:1:7", "polkit-wrong-pin", "Authorize running '/usr/bin/true'", "bash (pid 9)")
    assert new is not None
    assert new.retries == 7
    assert posted == [("polkit-wrong-pin", "Wrong PIN for your security key: 7 tries left",
                       "Authorize running '/usr/bin/true'", "bash (pid 9)", "")]
    monkeypatch.setattr(keys, "single_device_reading", reading_of(3))
    wrong_pin.reread(4, "boot:1:7", "polkit-wrong-pin", "a", "r")
    assert posted[-1][1:] == ("Wrong PIN for your security key: 3 tries left", "a", "r", notices.replug_reminder(3))


@pytest.mark.parametrize(("reading", "said"), [
    (reading_of(8), True),                     # same tries: the reading, nothing said
    (reading_of(7, "boot:1:8"), False),        # replugged: not this plug-in's count
    (lambda: None, False),                     # two keys, none, or no answer
])
def test_no_drop_or_another_plug_says_nothing(monkeypatch: pytest.MonkeyPatch, posted: Posted,
                                              reading: Callable[[], keys.Reading | None], said: bool) -> None:
    monkeypatch.setattr(keys, "single_device_reading", reading)
    assert (wrong_pin.reread(8, "boot:1:7", "x", "a", "r") is not None) is said
    assert posted == []


def test_the_watchdog_uses_the_shared_rule(monkeypatch: pytest.MonkeyPatch, tmp_path: object) -> None:
    del tmp_path
    seen: list[tuple[object, ...]] = []

    def reread(*args: object) -> None:
        seen.append(args)

    monkeypatch.setattr(wrong_pin, "reread", reread)
    tl = turns.TurnList()
    import os

    e = tl.register("ssh", os.getpid(), "root@h", "claude (pid 1)")
    tl.update(e["seq"], state="active", pin_retries=8, pin_plug="boot:1:7")
    watchdog.wrong_pin_check(tl, e["seq"], "root@h", "claude (pid 1)")
    assert seen == [(8, "boot:1:7", "ssh-wrong-pin", "SSH login to root@h", "claude (pid 1)")]
```

Modify the other test files and the polkit model test (a unified diff against the tree with 16A–16D; `git apply` takes it as is):

```diff
diff --git a/tests/test_auth_apply.py b/tests/test_auth_apply.py
index 66517b2..084ca93 100644
--- a/tests/test_auth_apply.py
+++ b/tests/test_auth_apply.py
@@ -4,6 +4,7 @@ auth-prompts-apply (strict argv, root only, the installer's safety), and its pol
 from __future__ import annotations
 
 import os
+import re
 import subprocess
 import xml.etree.ElementTree as ET
 from pathlib import Path
@@ -30,7 +31,7 @@ from pam_waiter import waiter_line
 if TYPE_CHECKING:
     from collections.abc import Callable
 
-    from pam_edit import Order
+    from pam_edit import Order, Pin
 
 HELPER = Path(__file__).resolve().parent.parent / "bin/auth-prompts-apply"
 KEY_FIRST, FINGER_FIRST = FIDO2_AFTER_FINGERPRINT, FINGERPRINT_AND_FIDO2
@@ -188,7 +189,11 @@ def test_a_wrong_result_is_never_written(tmp_path: Path, monkeypatch: pytest.Mon
                                   ["--order", "key-first", "--order", "finger-first"], ["key-first", "--order"],
                                   ["--order", "key-first", "--root", "/tmp"], ["--root", "/tmp", "--order", "key-first"],
                                   ["-h"], ["--help"], ["--order", ""], ["--order", "key-first\n"],
-                                  ["--order", "/etc/pam.d/polkit-1"], ["--ORDER", "key-first"]])
+                                  ["--order", "/etc/pam.d/polkit-1"], ["--ORDER", "key-first"],
+                                  ["--pin"], ["--pin", "on"], ["--pin", "Required"], ["--pin", "required", "x"],
+                                  ["--pin", "required", "--pin", "required"], ["--order", "key-first", "--pin"],
+                                  ["--pin", "off"], ["--order", "key-first", "--pin", "off"],    # spec v2.6
+                                  ["--pin", "off", "--order"], ["--pin=required"], ["--pin", "required", "--root", "/tmp"]])
 def test_every_other_argv_exits_2_before_reading_anything(argv: list[str], monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
     def never(*_a: object, **_k: object) -> int:
@@ -342,3 +347,164 @@ def test_the_file_is_read_and_written_as_utf8_whatever_the_locale(tmp_path: Path
     monkeypatch.setenv("PYTHONIOENCODING", "ascii")
     assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None) == 0
     assert (root / system_apply.PAM).read_bytes().decode("utf-8").endswith("# Schlüssel zuerst\n")
+
+
+# ---- spec v2.5/v2.6: the PIN, split by security direction ---------------------------------------
+
+@pytest.mark.parametrize(("argv", "parsed"), [
+    (["--order", "key-first"], ("key-first", None)),
+    (["--pin", "required"], (None, "required")),
+    (["--order", "finger-first", "--pin", "required"], ("finger-first", "required")),
+    (["--pin", "required", "--order", "key-first"], ("key-first", "required")),
+])
+def test_the_apply_helpers_argvs(argv: list[str], parsed: tuple[str | None, str | None]) -> None:
+    assert auth_apply.parse(argv) == parsed
+
+
+@pytest.mark.parametrize("argv", [[], ["--pin", "off"], ["off"], ["--order", "key-first"], ["-h"], [""]])
+def test_the_pin_off_helper_takes_no_argument(argv: list[str]) -> None:
+    """auth-prompts-pin-off: the only way to turn the PIN off; its mode comes from the program pkexec
+    ran (its launcher), so the passwordless helper can never be asked to weaken anything."""
+    assert auth_apply.parse(argv, "pin-off") == ((None, "off") if argv == [] else None)
+    assert auth_apply.parse(["--pin", "off"], "apply") is None
+
+
+@pytest.mark.skipif(os.geteuid() == 0, reason="the not-root refusal")
+def test_the_launchers_fix_the_mode() -> None:
+    def run(program: str, *args: str) -> int:
+        return subprocess.run([str(HELPER.parent / program), *args], capture_output=True, timeout=30, check=False,
+                              stdin=subprocess.DEVNULL).returncode
+
+    assert run("auth-prompts-apply", "--pin", "off") == 2            # never through the passwordless helper
+    assert run("auth-prompts-pin-off", "--pin", "off") == 2
+    assert run("auth-prompts-pin-off") == 1                          # not root: refused before any read
+    assert run("auth-prompts-apply", "--pin", "required") == 1
+
+
+def authfile(root: Path, data: str = "ntw:key,pub,es256,+presence\n") -> Path:
+    path = root / "etc/fido2/fido2"
+    path.parent.mkdir(parents=True, exist_ok=True)
+    path.write_text(data)
+    path.chmod(0o600)
+    return path
+
+
+@pytest.mark.parametrize("original", [FIDO2_ONLY, FINGER_FIRST, KEY_FIRST])
+@pytest.mark.parametrize("ours", [False, True])
+def test_pin_on_and_off_changes_exactly_the_option(tmp_path: Path, original: str, ours: bool) -> None:
+    """The PIN works for FIDO2-only files too; only `pinverification=1` changes."""
+    off = installed(original) if ours else original
+    on = off.replace(OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
+    assert pam_edit.pin_of(off) == "off"
+    assert pam_edit.set_pin(off, "required") == on
+    assert pam_edit.set_pin(on, "off") == off
+    assert pam_edit.after_pin_problems(off, on, "required") == []
+    root = pam_root(tmp_path, off)
+    authfile(root)
+    assert auth_apply.apply(None, root, owner=os.getuid(), out=lambda _: None, pin="required") == 0
+    assert (root / system_apply.PAM).read_text() == on
+    assert auth_apply.apply(None, root, owner=os.getuid(), out=lambda _: None, pin="off") == 0
+    assert (root / system_apply.PAM).read_text() == off
+    assert len(backups(root)) == 2
+
+
+def test_pin_off_refuses_while_a_credential_needs_the_pin_by_itself(tmp_path: Path) -> None:
+    """Review m7: pam_u2f asks for the PIN of a credential registered with +pin (pamu2fcfg -N) whatever
+    the line says; turning the line's PIN off would only claim to."""
+    on = FIDO2_ONLY.replace(OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
+    root = pam_root(tmp_path, on)
+    authfile(root, "ntw:key,pub,es256,+presence+pin\n")
+    said: list[str] = []
+    assert auth_apply.apply(None, root, owner=os.getuid(), out=said.append, pin="off") == 1
+    assert "registered with +pin" in said[0]
+    assert (root / system_apply.PAM).read_text() == on
+    (root / "etc/fido2/fido2").unlink()
+    assert auth_apply.apply(None, root, owner=os.getuid(), out=said.append, pin="off") == 1    # unreadable: refuse
+    assert "cannot read the authfile /etc/fido2/fido2" in said[-1]
+
+
+@pytest.mark.parametrize("u2f", U2F_WITH_OPTIONS)
+def test_pin_off_takes_out_only_the_option_and_keeps_the_rest_verbatim(u2f: str) -> None:
+    text = installed(FINGER_FIRST.replace(OMARCHY_U2F, u2f))
+    assert pam_edit.pin_of(text) == "required"
+    off = pam_edit.set_pin(text, "off")
+    [line] = [x for x in off.splitlines() if "pam_u2f" in x]
+    assert line == re.sub(r"[ \t]+pinverification=1", "", u2f, count=1)   # the option and the space before it
+    assert off.replace(line, u2f) == text                                   # nothing else changed
+    again = pam_edit.set_pin(off, "required")                               # back on: at the end of the options
+    assert [x for x in again.splitlines() if "pam_u2f" in x] == [f"{line} pinverification=1"]
+
+
+def test_pin_goes_before_a_trailing_comment() -> None:
+    text = FIDO2_ONLY.replace(OMARCHY_U2F, OMARCHY_U2F + "   # the key")
+    on = pam_edit.set_pin(text, "required")
+    assert OMARCHY_U2F + " pinverification=1   # the key\n" in on
+    assert pam_edit.set_pin(on, "off") == text
+
+
+def test_order_and_pin_together(tmp_path: Path) -> None:
+    root = pam_root(tmp_path, installed(FINGER_FIRST))
+    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None, pin="required") == 0
+    assert (root / system_apply.PAM).read_text() == installed(KEY_FIRST).replace(
+        OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
+
+
+@pytest.mark.parametrize("text", [FINGERPRINT_ONLY, installed(FINGERPRINT_ONLY), FINGERPRINT_BEFORE_GATE,
+                                  "auth required pam_unix.so\n", FIDO2_ONLY.replace("cue", "cue pinverification=0"),
+                                  FIDO2_ONLY + f"{OMARCHY_U2F}\n", f"{waiter_line(3)}\n{FIDO2_ONLY}",
+                                  FIDO2_ONLY.replace("sufficient pam_u2f", "required pam_u2f")])   # review m3
+@pytest.mark.parametrize("pin", ["required", "off"])
+def test_pin_refuses_every_file_without_one_sufficient_pam_u2f_in_a_known_shape(tmp_path: Path, text: str,
+                                                                               pin: Pin) -> None:
+    assert pam_edit.pin_problems(text)
+    assert pam_edit.set_pin(text, pin) == text
+    root = pam_root(tmp_path, text)
+    authfile(root)
+    assert auth_apply.apply(None, root, owner=os.getuid(), out=lambda _: None, pin=pin) == 1
+    assert (root / system_apply.PAM).read_text() == text
+    assert not (root / system_apply.BACKUPS).exists()
+
+
+def test_a_refused_order_applies_no_pin(tmp_path: Path) -> None:
+    root = pam_root(tmp_path, FIDO2_ONLY)                         # no order to choose
+    assert auth_apply.apply("key-first", root, owner=os.getuid(), out=lambda _: None, pin="required") == 1
+    assert (root / system_apply.PAM).read_text() == FIDO2_ONLY
+
+
+def test_pin_post_conditions_catch_any_other_change() -> None:
+    on = FIDO2_ONLY.replace(OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
+    assert pam_edit.after_pin_problems(FIDO2_ONLY, FIDO2_ONLY, "required") == ["the PIN is not required"]
+    moved = on.replace("cue authfile", "authfile").replace("pinverification=1", "pinverification=1 cue")
+    assert "a line changed beyond the PIN option" in pam_edit.after_pin_problems(FIDO2_ONLY, moved, "required")
+    lost = on.replace("session   required pam_unix.so\n", "")
+    assert "a line changed beyond the PIN option" in pam_edit.after_pin_problems(FIDO2_ONLY, lost, "required")
+
+
+def test_the_pin_off_action_needs_an_administrator_everywhere() -> None:
+    """Spec v2.6 (review B1): turning the PIN off weakens authentication: auth_admin, its own program."""
+    action_id = "org.ntw.auth-prompts.pin-off"
+    root = ET.fromstring(system_apply.policy_text(action_id).encode())
+    [action] = root.findall("action")
+    assert action.get("id") == action_id == system_apply.PIN_OFF_ACTION
+    defaults = action.find("defaults")
+    assert defaults is not None
+    assert {d.tag: d.text for d in defaults} == {"allow_any": "auth_admin", "allow_inactive": "auth_admin",
+                                                 "allow_active": "auth_admin"}
+    [exec_path] = [a.text for a in action.findall("annotate") if a.get("key") == "org.freedesktop.policykit.exec.path"]
+    assert exec_path == system_apply.PIN_OFF_HELPER == "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off"
+    assert system_apply.FILES["bin/auth-prompts-pin-off"] == ("bin/auth-prompts-pin-off", 0o755)
+    helpers = [system_apply.ACTIONS[a][0] for a in system_apply.ACTIONS]
+    assert len(set(helpers)) == len(helpers)                       # one program per action: no argv matching
+
+
+BOTH_ACTIONS = ["org.ntw.auth-prompts.apply", "org.ntw.auth-prompts.pin-off"]
+
+
+@pytest.mark.parametrize(("text", "wanted"), [
+    (FIDO2_ONLY, BOTH_ACTIONS),                                    # the PIN, no order
+    (FINGER_FIRST, BOTH_ACTIONS),
+    (FINGERPRINT_ONLY, []),
+    (FIDO2_ONLY.replace("cue", "cue pinverification=0"), []),
+])
+def test_the_actions_installed_for_each_file(text: str, wanted: list[str]) -> None:
+    assert sorted(system_apply.wanted_actions(text)) == wanted
diff --git a/tests/test_cli.py b/tests/test_cli.py
index 6f18eee..e7ac510 100644
--- a/tests/test_cli.py
+++ b/tests/test_cli.py
@@ -237,10 +237,12 @@ def test_no_type_checker_suppressions() -> None:
     assert found == []
 
 
-def test_pam_settings_says_what_the_apply_helper_would_do(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
-                                                          capsys: pytest.CaptureFixture[str]) -> None:
-    """Spec v2.4/v2.6 (review M3): the order, and whether the helper would apply one (its own rules,
-    its action installed). The plugin never starts pkexec otherwise."""
+def test_pam_settings_says_what_the_helpers_would_do(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
+                                                     capsys: pytest.CaptureFixture[str]) -> None:
+    """Spec v2.4-v2.6 (review M3): the order and the PIN, whether each helper would change them (its
+    own rules, its action installed), and the plugged-in key's PIN. The plugin never starts pkexec
+    otherwise."""
+    import keys
     import pam_edit
     import system_apply
     from conftest import (
@@ -248,12 +250,14 @@ def test_pam_settings_says_what_the_apply_helper_would_do(tmp_path: Path, monkey
         FIDO2_ONLY,
         FINGERPRINT_AND_FIDO2,
         FINGERPRINT_ONLY,
+        OMARCHY_U2F,
         omarchy_setup_fido2,
     )
 
     pam, root = tmp_path / "polkit-1", tmp_path / "root"
     monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
     monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", str(root))
+    nothing = {"keyPin": "unknown", "keyPlug": ""}
 
     def said(text: str) -> dict[str, object]:
         pam.write_text(text)
@@ -261,19 +265,36 @@ def test_pam_settings_says_what_the_apply_helper_would_do(tmp_path: Path, monkey
         data: dict[str, object] = json.loads(capsys.readouterr().out)
         return data
 
-    installed = pam_edit.insert(FINGERPRINT_AND_FIDO2)
-    assert said(installed) == {"order": "finger-first", "orderReady": False}    # no action installed
-    policy = root / system_apply.policy_path(system_apply.APPLY_ACTION)
-    policy.parent.mkdir(parents=True)
-    policy.write_text(system_apply.policy_text(system_apply.APPLY_ACTION))
-    helper = root / system_apply.APPLY_HELPER.lstrip("/")
-    helper.parent.mkdir(parents=True)
-    helper.write_text("")
-    assert said(installed) == {"order": "finger-first", "orderReady": True}
-    assert said(pam_edit.insert(FIDO2_AFTER_FINGERPRINT)) == {"order": "key-first", "orderReady": True}
-    assert said(FIDO2_ONLY) == {"order": None, "orderReady": False}
-    # the review's case: FIDO2 set up over a fingerprint-only install: an order, but the helper would refuse
-    assert said(omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY))) == {"order": "key-first", "orderReady": False}
-    pam.unlink()
-    assert auth_turn_cli.main(["pam-settings"]) == 0
-    assert json.loads(capsys.readouterr().out) == {"order": None, "orderReady": False}
+    def install_action(action: str) -> None:
+        policy = root / system_apply.policy_path(action)
+        policy.parent.mkdir(parents=True, exist_ok=True)
+        policy.write_text(system_apply.policy_text(action))
+        helper = root / system_apply.ACTIONS[action][0].lstrip("/")
+        helper.parent.mkdir(parents=True, exist_ok=True)
+        helper.write_text("")
+
+    both = pam_edit.insert(FINGERPRINT_AND_FIDO2)
+    assert said(both) == {"order": "finger-first", "orderReady": False, "pin": "off", "pinOnReady": False,
+                          "pinOffReady": False, **nothing}                      # no action installed
+    install_action(system_apply.APPLY_ACTION)
+    assert said(both) == {"order": "finger-first", "orderReady": True, "pin": "off", "pinOnReady": True,
+                          "pinOffReady": False, **nothing}
+    assert said(pam_edit.insert(FIDO2_AFTER_FINGERPRINT))["order"] == "key-first"
+    fido2 = pam_edit.insert(FIDO2_ONLY)                                       # the PIN without an order
+    assert said(fido2) == {"order": None, "orderReady": False, "pin": "off", "pinOnReady": True,
+                           "pinOffReady": False, **nothing}
+    install_action(system_apply.PIN_OFF_ACTION)
+    on = fido2.replace(OMARCHY_U2F, OMARCHY_U2F + " pinverification=1")
+    assert said(on) == {"order": None, "orderReady": False, "pin": "required", "pinOnReady": False,
+                        "pinOffReady": True, **nothing}
+    assert said(FINGERPRINT_ONLY)["pin"] is None
+    # the review's case: FIDO2 set up over a fingerprint-only install: the helper would refuse both
+    late = said(omarchy_setup_fido2(pam_edit.insert(FINGERPRINT_ONLY)))
+    assert (late["order"], late["orderReady"], late["pinOnReady"]) == ("key-first", False, False)
+    node = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]), usb=(3, 7))
+    identity = keys.plug_identity(str(node))
+    assert identity is not None
+    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=False))
+    assert (said(fido2)["keyPin"], said(fido2)["keyPlug"]) == ("unset", identity[1])
+    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=True))
+    assert said(fido2)["keyPin"] == "set"
diff --git a/tests/test_install_system.py b/tests/test_install_system.py
index 3bc9c65..ce9242f 100644
--- a/tests/test_install_system.py
+++ b/tests/test_install_system.py
@@ -500,7 +500,9 @@ def test_full_uninstall_removes_the_trial_service_and_check_reports_it(user_side
     monkeypatch.setattr(system_apply, "edit_pam", edit_then_forget)
     assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 0
     assert not trial.exists()
-    assert synced == [trial.parent]           # the trial unlink's own directory fsync
+    # the two polkit actions' unlinks (FIDO2 alone has the PIN's, spec v2.5/v2.6), then the trial unlink's
+    actions = user_side.root / system_apply.ACTIONS_DIR
+    assert synced == [actions, actions, trial.parent]
 
 
 def test_trial_remove_syncs_the_directory(user_side: Sys, monkeypatch: pytest.MonkeyPatch) -> None:
@@ -666,22 +668,36 @@ def test_install_writes_the_apply_action_only_with_something_to_apply(user_side:
     assert oct(policy(user_side).stat().st_mode & 0o777) == "0o644"
     assert (user_side.target / "bin/auth-prompts-apply").is_file()
     assert system_apply.action_ready(user_side.root, system_apply.APPLY_ACTION)
-    assert f"ok   {policy(user_side)} (order now: finger-first)" in out.lines
+    assert f"ok   {policy(user_side)} (order now: finger-first, PIN: off)" in out.lines
     # the helper, as installed, puts the key first (run in-process: tests are not root)
     assert auth_apply.apply("key-first", user_side.root, owner=os.getuid(), out=lambda _: None) == 0
     assert user_side.pam.read_text() == f"{waiter_line(3)}\n{FIDO2_AFTER_FINGERPRINT}"
     out = Out()
     assert install.system_check(home=user_side.home, out=out) == 0
-    assert f"ok   {policy(user_side)} (order now: key-first)" in out.lines
+    assert f"ok   {policy(user_side)} (order now: key-first, PIN: off)" in out.lines
     install.system_uninstall(home=user_side.home, out=Out())
     assert not policy(user_side).exists()
     assert user_side.pam.read_text() == FIDO2_AFTER_FINGERPRINT   # uninstall leaves the chosen order
 
 
-def test_no_apply_action_with_one_method(user_side: Sys) -> None:
-    install.system_install(home=user_side.home, out=Out())
+def test_fido2_alone_gets_both_pin_actions_and_the_reader_alone_none(user_side: Sys) -> None:
+    """Spec v2.5/v2.6: the PIN works for FIDO2-only files (on: apply; off: pin-off); the order part
+    still needs both methods."""
+    out = Out()
+    install.system_install(home=user_side.home, out=out)          # FIDO2 alone
+    pin_off = policy(user_side, system_apply.PIN_OFF_ACTION)
+    assert policy(user_side).read_text() == system_apply.policy_text(system_apply.APPLY_ACTION)
+    assert pin_off.read_text() == system_apply.policy_text(system_apply.PIN_OFF_ACTION)
+    assert f"ok   {policy(user_side)} (order now: n/a, PIN: off)" in out.lines
+    assert (user_side.target / "bin/auth-prompts-pin-off").is_file()
+    install.system_uninstall(home=user_side.home, out=Out())
     assert not policy(user_side).exists()
-    policy(user_side).parent.mkdir(parents=True)
+    assert not pin_off.exists()
+    user_side.pam.write_text(FINGERPRINT_ONLY)
+    install.system_install(home=user_side.home, out=Out())
+    assert not policy(user_side).exists()                        # nothing for the helpers to change
+    assert not pin_off.exists()
+    policy(user_side).parent.mkdir(parents=True, exist_ok=True)
     policy(user_side).write_text(system_apply.policy_text(system_apply.APPLY_ACTION))
     out = Out()
     install.system_check(home=user_side.home, out=out)
@@ -698,6 +714,17 @@ def test_check_reports_a_missing_action_and_an_order_mismatch(user_side: Sys) ->
     install.system_check(home=user_side.home, out=out)
     assert ("warn [polkit] auth-order is key-first but /etc/pam.d/polkit-1 is finger-first (the polkit plugin "
             "applies it when no request is active)") in out.lines
+    config.write_text('[polkit]\nsecurity-key-pin = "required"\n')
+    out = Out()
+    install.system_check(home=user_side.home, out=out)
+    assert ("warn [polkit] security-key-pin is required but the pam_u2f line is off (the polkit plugin "
+            "applies it when no request is active)") in out.lines
+    user_side.pam.write_text(user_side.pam.read_text().replace("pam_u2f.so cue", "pam_u2f.so cue pinverification=1"))
+    config.write_text('[polkit]\nsecurity-key-pin = "off"\n')
+    out = Out()
+    install.system_check(home=user_side.home, out=out)
+    assert any(line.startswith("warn [polkit] security-key-pin is off but the pam_u2f line requires the PIN: "
+                               "turning it off needs an administrator") for line in out.lines)
     policy(user_side).unlink()
     out = Out()
     assert install.system_check(home=user_side.home, out=out) == 1
diff --git a/tests/test_keys_args.py b/tests/test_keys_args.py
index 9602b3e..8082894 100644
--- a/tests/test_keys_args.py
+++ b/tests/test_keys_args.py
@@ -58,13 +58,39 @@ def test_parse_the_fingerprint_facts() -> None:
     assert keys.parse_bio("nothing\nbioEnroll\n") is False                          # only on the options line
 
 
+def test_parse_client_pin() -> None:
+    assert keys.parse_client_pin(INFO) is True                          # "clientPin": a PIN is set
+    assert keys.parse_client_pin(INFO.replace("clientPin", "noclientPin")) is False
+    assert keys.parse_client_pin("options: rk, up\n") is None            # no PIN support
+    assert keys.parse_client_pin("nothing\n") is None
+
+
+def test_plugged_pin_set_reads_the_latest_reading_of_this_plug(fake: FakeSystem, tmp_path: Path) -> None:
+    """Spec v2.5: the polkit PIN setting is refused for a plugged-in key whose latest reading (the
+    gate's or the companion's) says it has no PIN."""
+    del tmp_path
+    node = fake.hidraw("hidraw2", FIDO, usb=(3, 7))
+    identity = keys.plug_identity(str(node))
+    assert identity is not None
+    assert keys.plugged_pin_set() is None                               # no reading yet
+    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=False))
+    assert keys.plugged_pin_set() is False
+    keys.check_replug(keys.Reading(str(node), 8, *identity, client_pin=True))
+    assert keys.plugged_pin_set() is True
+    fake.hidraw("hidraw3", FIDO)
+    assert keys.plugged_pin_set() is None                               # two keys
+    (fake.sys_hidraw / "hidraw3").rename(fake.sys_hidraw / "gone")
+    (fake.sys_hidraw / "hidraw2" / "devnum").write_text("8\n")          # replugged: not this plug-in
+    assert keys.plugged_pin_set() is None
+
+
 def test_single_device_reading_of_a_key_with_a_fingerprint_sensor(fake: FakeSystem, tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
     stub_token(tmp_path, monkeypatch, 8, BIO_INFO)
     fake.hidraw("hidraw2", FIDO, usb=(3, 7))
     reading = keys.single_device_reading()
     assert reading is not None
-    assert (reading.retries, reading.bio, reading.uv_retries) == (8, True, 3)
+    assert (reading.retries, reading.bio, reading.uv_retries, reading.client_pin) == (8, True, 3, True)
 
 
 def test_the_plug_record_keeps_bio_for_the_companion(fake: FakeSystem, tmp_path: Path) -> None:
```

```diff
diff --git a/tests/test_gate.py b/tests/test_gate.py
index 1177060..dc78fc4 100644
--- a/tests/test_gate.py
+++ b/tests/test_gate.py
@@ -278,8 +278,11 @@ def test_waiting_notification_is_critical_with_a_token_and_a_click(fake: FakeSys
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
     chain(fake, ["ssh", "old-tower"])
     key_user(fake, tmp_path, 4120, "brave")
-    sent, shell = tmp_path / "notify.log", tmp_path / "shell.log"
-    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\necho 31\n')
+    # One file per notifier call: the limit notice at the timeout (events.event) runs detached and
+    # may land before or after this test reads, so it must never mix into the waiting toast's call.
+    calls_dir, shell = tmp_path / "notify-calls", tmp_path / "shell.log"
+    calls_dir.mkdir()
+    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {calls_dir}/$$\necho 31\n')
     (tmp_path / "shell").write_text(f'#!/bin/sh\necho "$@" >> {shell}\n')
     for stub in ("notify", "shell"):
         (tmp_path / stub).chmod(0o755)
@@ -287,7 +290,8 @@ def test_waiting_notification_is_critical_with_a_token_and_a_click(fake: FakeSys
     monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
     monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
     run_gate(turns.TurnList(), timeout=0.5)
-    args = sent.read_text().splitlines()
+    # the waiting toast is the one posted with -p and a click (sent synchronously, before the gate returns)
+    [args] = [lines for f in calls_dir.iterdir() if "--exec" in (lines := f.read_text().splitlines())]
     assert args[:5] == ["--app-name", "omarchy-action", "-p", "-u", "critical"]
     summary = args[5]
     assert summary.startswith("SSH login waiting · next in line · auth-")
diff --git a/tests/test_polkit_auth_order_wiring.py b/tests/test_polkit_auth_order_wiring.py
index 258e712..f05dbfd 100644
--- a/tests/test_polkit_auth_order_wiring.py
+++ b/tests/test_polkit_auth_order_wiring.py
@@ -11,6 +11,7 @@ from test_polkit_card_wiring import QML, body
 def test_the_settings_come_from_the_users_own_file_never_a_theme() -> None:
     """Review M1: Color.shellValues merges the theme's shell.toml; only userShellValues is the user's."""
     assert 'Color.userShellValues["polkit.auth-order"]' in QML
+    assert 'Color.userShellValues["polkit.security-key-pin"]' in QML
     assert not re.search(r'Color\.shellValues\["polkit\.(auth-order|security-key-pin)"\]', QML)
 
 
@@ -39,3 +40,27 @@ def test_programs_by_absolute_path_and_notices_without_a_shell() -> None:
     """Review m8: pkexec and the notifier are not looked up on the user's PATH."""
     assert "Quickshell.execDetached([PolkitModel.NOTIFY," in body("postAuthNotice")
     assert '"pkexec"' not in QML.split("Spec v2.4/v2.6", 1)[1]
+
+
+def test_the_pin_setting_runs_through_the_same_steps() -> None:
+    """Spec v2.5/v2.6: what this shell applied is remembered (a later drift is noticed, never silently
+    re-applied), and a refusal keeps the plugin checking until the key's reading changes."""
+    assert "return {order: authOrderSetting, pin: authPinSetting}" in body("authSettings")
+    assert "onAuthPinSettingChanged: checkAuthSettings()" in QML
+    probe = QML[QML.index("id: authProbe"):QML.index("id: authStepProc")]
+    assert "applied: root.authApplied" in probe
+    assert "root.authRefusalPending = PolkitModel.pinRefusalPending(state)" in probe
+    step = QML[QML.index("id: authStepProc"):QML.index("PolkitAgent {")]
+    assert step.index("if (exitCode === 0) {") < step.index("ok[root.authStep.key] = root.authStep.value")
+    assert "running: root.authRefusalPending" in QML
+    assert "auth-prompts-pin-off" not in QML                               # the plugin never runs it
+
+
+def test_the_pin_tries_line_and_the_wrong_pin_word() -> None:
+    assert "companionPinRetries = msg.pinRetries" in body("companionSaid")
+    assert "companionPinRetries = -1" in body("resetSnapshot")
+    assert ("pin: pinRequested && !errorFlash ? PolkitModel.pinTriesNote(companionPinRetries, "
+            "securityKeyDeviceCount) : null") in QML
+    sync = body("syncFromFlow")
+    assert sync.index('pc.send("pin-failed")') < sync.index("if (responseRequired) {")   # before pinSubmitted resets
+    assert "prompt: currentPrompt, failed: failed, message: currentSupplementary" in sync
diff --git a/tests/test_polkit_session.py b/tests/test_polkit_session.py
index 26e7ff1..36d0c0b 100644
--- a/tests/test_polkit_session.py
+++ b/tests/test_polkit_session.py
@@ -13,6 +13,7 @@ import subprocess
 from pathlib import Path
 from typing import TYPE_CHECKING
 
+import keys
 import keyuse
 import notices
 import pam_waiter
@@ -209,7 +210,7 @@ def test_waiting_then_notification_then_turn(tmp_path: Path) -> None:
     h = Harness(tmp_path)
     h.tick(helpers=[MINE], busy=[BRAVE])
     assert h.out == [{"state": "waiting", "place": 1, "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 0,
-                      "reason": "", "bio": False}]
+                      "reason": "", "bio": False, "pinRetries": -1}]
     h.tick(1.0, helpers=[MINE], busy=[BRAVE])
     assert h.toasts.sent == []                                # within the 1.5 s grace
     assert len(h.out) == 1                                    # nothing changed: nothing said
@@ -750,3 +751,87 @@ def test_starting_is_only_said_before_anything_is_confirmed(tmp_path: Path) -> N
     h.tick(0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])   # its waiter gone: the turn for good
     h.tick(0.1, busy=[BRAVE])
     assert [m["state"] for m in h.out] == ["waiting", "turn"]
+
+
+# ---- spec v2.5: the polkit PIN -------------------------------------------------------------------
+
+class Key:
+    """A stand-in for the key reading (and the shared wrong-PIN re-read); records when it was read."""
+
+    def __init__(self, h: Harness, retries: int) -> None:
+        self.h: Harness = h
+        self.retries: int = retries
+        self.read_while: list[str] = []
+        self.rereads: list[tuple[object, ...]] = []
+
+    def read(self) -> keys.Reading:
+        self.read_while.append(self.h.entry()["state"])
+        return keys.Reading("/dev/hidraw2", self.retries, "/sys/usb1/1-4", "boot:1:7")
+
+    def reread(self, *args: object) -> keys.Reading:
+        self.rereads.append(args)
+        return keys.Reading("/dev/hidraw2", self.retries, "/sys/usb1/1-4", "boot:1:7")
+
+
+def pin_harness(tmp_path: Path, retries: int = 3) -> tuple[Harness, Key]:
+    h = Harness(tmp_path)
+    key = Key(h, retries)
+    h.session.pin = True
+    h.session.read_key = key.read
+    h.session.reread = key.reread
+    return h, key
+
+
+def test_the_tries_are_read_at_the_turn_before_pam_u2f_runs_and_said(tmp_path: Path) -> None:
+    h, key = pin_harness(tmp_path)
+    h.tick(helpers=[MINE], busy=[BRAVE])                         # waiting: claimed, its waiter holds pam_u2f
+    h.tick(0.1, helpers=[MINE])                                  # the turn
+    assert key.read_while == ["waiting"]                         # read before "turn" reaches the waiter
+    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", 3)
+    assert h.out[0]["pinRetries"] == -1
+
+
+def test_no_read_without_the_pin_or_without_a_waiter_holding_pam_u2f(tmp_path: Path) -> None:
+    h, key = pin_harness(tmp_path)
+    h.tick(helpers=[MINE])                                       # ready at once: nothing holds pam_u2f yet
+    assert key.read_while == []
+    assert h.out[-1]["pinRetries"] == -1
+    h, key = pin_harness(tmp_path / "b")
+    h.session.pin = False
+    h.tick(helpers=[MINE], busy=[BRAVE])
+    h.tick(0.1, helpers=[MINE])
+    assert key.read_while == []
+
+
+def test_a_wrong_pin_rereads_inside_the_turn_with_the_shared_rule(tmp_path: Path) -> None:
+    h, key = pin_harness(tmp_path, retries=4)
+    h.tick(helpers=[MINE], busy=[BRAVE])
+    h.tick(0.1, helpers=[MINE])
+    key.retries = 3
+    h.session.line("pin-failed")
+    assert key.rereads == [(4, "boot:1:7", "polkit-wrong-pin", LABEL, "")]
+    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", 3)    # the card's tries line follows
+    assert h.entry()["state"] == "turn"                                    # the turn is kept
+    h.session.line("pin-failed")
+    assert key.rereads[-1][0] == 3                                         # the new baseline
+
+
+def test_pin_failed_without_a_turn_reading_does_nothing(tmp_path: Path) -> None:
+    h, key = pin_harness(tmp_path)
+    h.session.line("pin-failed")                                 # not the turn
+    h.tick(helpers=[MINE])                                       # the turn, but no reading
+    h.session.line("pin-failed")
+    assert key.rereads == []
+
+
+def test_a_failed_read_leaves_the_tries_unknown(tmp_path: Path) -> None:
+    h, _ = pin_harness(tmp_path)
+
+    def broken() -> keys.Reading:
+        raise OSError("busy")
+
+    h.session.read_key = broken
+    h.tick(helpers=[MINE], busy=[BRAVE])
+    h.tick(0.1, helpers=[MINE])
+    assert (h.out[-1]["state"], h.out[-1]["pinRetries"]) == ("turn", -1)
+    assert "polkit-pin-read-failed" in (tmp_path / "state/events.log").read_text()
```

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 1b14c14..1581e29 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -315,4 +315,64 @@ check(m.authStepNotice(run, 0).urgency, "normal", "success is normal")
 check(m.authStepNotice(run, 126).urgency, "critical", "a failure is critical")
 check(m.authStepNotice(run, 126).body.indexOf("/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --order key-first exited 126") === 0, true, "a failure names the real command")
 check(m.authStepNotice(run, -1).body.indexOf("could not be started") !== -1, true, "a failed start")
+// spec v2.5/v2.6: the polkit PIN
+const askpass = require("../ssh-askpass/plugin/AskpassModel.js")
+for (const n of [-1, 0, 1, 2, 3, 4, 8, 99]) for (const k of [0, 1, 2])
+  check(JSON.stringify(m.pinTriesNote(n, k)), JSON.stringify(askpass.pinNote(n, k)), "the SSH card's wording: " + n + "/" + k)
+check(m.pinTriesNote(3, 1).level, "warn", "warn at 3")
+check(m.pinTriesNote(1, 1).level, "critical", "critical at 1")
+check(m.companionMessage('{"state":"turn","pinRetries":3}').pinRetries, 3, "tries parsed")
+check(m.companionMessage('{"state":"turn","pinRetries":"3"}').pinRetries, -1, "only a number")
+check(m.companionMessage('{"state":"turn"}').pinRetries, -1, "none: unknown")
+check(JSON.stringify(m.cardMessages({pin: {text: "Only 3 PIN tries left", level: "warn"}, queue: "Next: x"})),
+      JSON.stringify([{text: "Only 3 PIN tries left", level: "warn"}, {text: "Next: x", level: "muted"}]), "tries, then the queue")
+check(m.cardMessages({pin: {text: "Last try: wrong PIN erases key's logins", level: "critical"}})[0].level, "error", "last try is an error")
+check(m.cardMessages({pin: {text: "", level: "none"}}).length, 0, "no tries: no line")
+check(m.pinAnswerFailed({pinSubmitted: true, responseRequired: true, prompt: "Password: "}), true, "PIN, then the password prompt")
+check(m.pinAnswerFailed({pinSubmitted: true, failed: true}), true, "PIN, then a failure")
+check(m.pinAnswerFailed({pinSubmitted: true, message: "Place your finger on the fingerprint reader"}), true, "review m5: key first, then the reader")
+check(m.pinAnswerFailed({pinSubmitted: true, message: "Please touch the FIDO authenticator."}), false, "the touch after a right PIN")
+check(m.pinAnswerFailed({pinSubmitted: true, responseRequired: true, prompt: "Please enter the PIN: "}), false, "another PIN prompt")
+check(m.pinAnswerFailed({pinSubmitted: false, failed: true}), false, "no PIN answer")
+check(m.pinSetting(" Required "), "required", "pin setting")
+check(m.pinSetting("on"), "", "anything else: leave the file alone")
+const probe = (o) => m.authProbe(JSON.stringify(Object.assign({order: null, orderReady: false, pin: "off", pinOnReady: true,
+  pinOffReady: true, keyPin: "set", keyPlug: "boot:3:7"}, o)))
+check(JSON.stringify(m.authProbe("Traceback")), JSON.stringify({order: "", orderReady: false, pin: "", pinOnReady: false,
+  pinOffReady: false, keyPin: "unknown", keyPlug: ""}), "a failed probe: nothing to do")
+const pin = (o) => m.nextAuthStep(Object.assign({settings: {pin: "required"}, probe: probe({}), active: false, attempted: {}, applied: {}}, o))
+check(pin({}).kind + " " + pin({}).command.join(" "), "run /usr/bin/pkexec /usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply --pin required",
+      "review ruling 3: a FIDO2-only file (no order): the PIN applies on its own")
+check(pin({probe: probe({keyPin: "unknown"})}).kind, "run", "no reading of the key: apply (PAM still falls back to the password)")
+check(pin({probe: probe({pinOnReady: false})}).kind, "", "the helper would refuse, or no action: never pkexec")
+check(pin({active: true}).kind, "", "never while a polkit request is active")
+check(pin({attempted: {pin: "required"}}).kind, "", "once per value: no retry loop")
+check(pin({probe: probe({pin: "required"})}).kind, "", "already so")
+check(pin({probe: probe({pin: ""})}).kind, "", "no pam_u2f line")
+const refused = pin({probe: probe({keyPin: "unset"})})
+check(refused.kind + " " + refused.key + " " + refused.value, "notify pinRefused boot:3:7|unset", "the key has no PIN: refuse, say why")
+check(refused.notice.summary, "Polkit PIN not turned on: your security key has no PIN", "the refusal")
+check(pin({probe: probe({keyPin: "unset"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "", "said once per plug and reading")
+check(pin({probe: probe({keyPin: "unset", keyPlug: "boot:3:8"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "notify", "review m4: another plug: said again")
+check(pin({probe: probe({keyPin: "set"}), attempted: {pinRefused: "boot:3:7|unset"}}).kind, "run", "review m4: a PIN set since: applied")
+check(m.pinRefusalPending({settings: {pin: "required"}, probe: probe({keyPin: "unset"})}), true, "a refusal keeps the plugin checking")
+check(m.pinRefusalPending({settings: {pin: "required"}, probe: probe({})}), false, "nothing pending")
+const drift = pin({applied: {pin: "required"}})
+check(drift.kind + " " + drift.notice.urgency, "notify critical", "review B1: turned off since this shell turned it on: a critical notice")
+check(drift.notice.summary, "The polkit PIN was turned off outside your settings", "the drift notice")
+check(pin({applied: {pin: "required"}, attempted: {pinDrift: "notified"}}).kind, "", "said once, never re-applied silently")
+const off = pin({settings: {pin: "off"}, probe: probe({pin: "required"})})
+check(off.kind, "notify", "ruling 1: off weakens: the plugin never runs it")
+check(off.notice.body.indexOf("pkexec /usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off") !== -1, true, "it says how an administrator does")
+check(JSON.stringify(off).indexOf("--pin") === -1 && JSON.stringify(off).indexOf("command") === -1, true, "no command at all")
+check(pin({settings: {pin: "off"}, probe: probe({pin: "required"}), attempted: {pinOff: "notified"}}).kind, "", "said once")
+check(pin({settings: {pin: "off"}, probe: probe({pin: "required", pinOffReady: false})}).notice.body.indexOf("install.py install --system") !== -1, true, "no helper: say so")
+// ruling 3: each setting on its own
+const both = {settings: {order: "key-first", pin: "required"}, probe: probe({order: "finger-first", orderReady: true}), active: false, applied: {}}
+check(m.nextAuthStep(Object.assign({attempted: {}}, both)).key, "order", "the order first")
+check(m.nextAuthStep(Object.assign({attempted: {order: "key-first"}}, both)).key, "pin", "then the PIN, without waiting for anything")
+check(m.nextAuthStep(Object.assign({attempted: {}}, both, {probe: probe({order: "key-first", orderReady: true})})).key, "pin", "an order already right never blocks the PIN (review M2)")
+check(m.nextAuthStep(Object.assign({attempted: {}}, both, {probe: probe({order: "finger-first", orderReady: false})})).key, "pin", "an order the helper would refuse never blocks the PIN")
+check(m.nextAuthStep(Object.assign({attempted: {}}, both, {settings: {order: "key-first", pin: "off"}, probe: probe({order: "finger-first", orderReady: true, pin: "required"})})).key, "order", "the PIN never blocks the order")
+check(m.authStepNotice(pin({}), 0).summary, "Security key PIN on for polkit", "success")
 console.log(passed + " model tests pass")
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_wrong_pin.py
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_auth_apply.py
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q -n auto tests/test_keys_args.py tests/test_install_system.py tests/test_cli.py \
    tests/test_polkit_session.py tests/test_polkit_auth_order_wiring.py tests/test_gate.py
(cd polkit-dialog && node test-model.js)
```

Expected:
- `tests/test_wrong_pin.py`: 1 collection error (`ModuleNotFoundError: No module named 'wrong_pin'`).
- `tests/test_auth_apply.py`: `44 failed, 88 passed`. The failures are:
  - the `--pin` argvs, which still parse as an order;
  - `parse()` with a mode;
  - `apply() got an unexpected keyword argument 'pin'`;
  - `PIN_OFF_ACTION`;
  - the missing `auth-prompts-pin-off` launcher.
- The third run: `16 failed, 159 passed`. These are `parse_client_pin`/`plugged_pin_set`/`client_pin`, the FIDO2-only actions and the PIN parts of `--check`, the `pam-settings` PIN fields, `pinRetries` and the PIN Harness tests, and the PIN wiring. The rewritten gate test already passes, because it is the test that was flaky.
- The JS run stops at `TypeError: m.pinTriesNote is not a function`.

- [ ] **Step 3: Implement**

Create `lib/wrong_pin.py`:

```python
"""The wrong-PIN check after a PIN answer, inside the turn: shared by the ssh watchdog and the
polkit companion (spec v2.5: "as the SSH watchdog does"; one copy of the rule)."""

from __future__ import annotations

import events
import keys
import notices


def reread(retries: int, plug: str, event: str, action: str, requester: str) -> keys.Reading | None:
    """Read the tries again (keys.single_device_reading: one key only). For the same plug-in, a drop
    below `retries` posts `Wrong PIN for your security key: N tries left`, with the replug reminder
    at REPLUG_AT tries or fewer. The new reading, or None (no single key, no answer, or another
    plug-in: then nothing is said)."""
    reading = keys.single_device_reading()
    if reading is None or reading.plug != plug:
        return None
    if reading.retries < retries:
        events.event(event, notices.wrong_pin_summary(reading.retries), action, requester,
                     detail=notices.replug_detail(reading.retries))
    return reading
```

Create `bin/auth-prompts-pin-off` and make it executable (`chmod 0755 bin/auth-prompts-pin-off`):

```python
#!/usr/bin/python3 -I
"""auth-prompts-pin-off: the root helper that turns the polkit PIN off. Its own program, so polkit
can ask for an administrator (org.ntw.auth-prompts.pin-off, auth_admin) while auth-prompts-apply,
which only keeps or strengthens authentication, needs no password. The logic is in lib/auth_apply.py."""

import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

from auth_apply import main  # noqa: E402

sys.exit(main(sys.argv[1:], mode="pin-off"))
```

`lib/keys.py`, `lib/watchdog.py` and `lib/pam_edit.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/lib/keys.py b/lib/keys.py
index fd0945f..0095793 100644
--- a/lib/keys.py
+++ b/lib/keys.py
@@ -10,6 +10,9 @@ The same record keeps the latest reading's fingerprint facts (spec v2.2): `bio`
 `bioEnroll`: a fingerprint sensor with fingers enrolled, e.g. a YubiKey Bio) and `uv_retries` (its
 fingerprint tries). The polkit companion, which never opens the key, reads `bio` back for the one
 plugged-in key (plugged_bio).
+
+And whether the key has a PIN set (`client_pin`, the `clientPin` option, spec v2.5): turning the
+polkit PIN on is refused for a plugged-in key whose latest reading says it has none (plugged_pin_set).
 """
 
 from __future__ import annotations
@@ -40,6 +43,7 @@ class Reading:
     plug: str  # boot id + busnum:devnum: changes on every replug and every reboot
     bio: bool = False                # `bioEnroll` among the options: fingers enrolled on the key
     uv_retries: int | None = None    # fingerprint tries left ("uv retries: N"); None: undefined
+    client_pin: bool | None = None   # `clientPin` (a PIN is set) / `noclientPin` (none); None: no PIN support
 
 
 REAL_SYSFS_HIDRAW = "/sys/class/hidraw"
@@ -91,6 +95,16 @@ def parse_bio(info: str) -> bool:
     return m is not None and "bioEnroll" in (o.strip() for o in m.group(1).split(","))
 
 
+def parse_client_pin(info: str) -> bool | None:
+    """`clientPin` among the options: a PIN is set; `noclientPin`: the key can take one but has none;
+    None when the key has no PIN support (or no options line)."""
+    m = _OPTIONS.search(info)
+    options = [o.strip() for o in m.group(1).split(",")] if m else []
+    if "clientPin" in options:
+        return True
+    return False if "noclientPin" in options else None
+
+
 def parse_aaguid(info: str) -> str | None:
     m = _AAGUID.search(info)
     return m.group(1) if m else None
@@ -134,7 +148,7 @@ def single_device_reading() -> Reading | None:
         return None
     usb, plug = identity if identity is not None else ("", "")
     return Reading(device=found[0], retries=retries, usb=usb, plug=plug, bio=parse_bio(info),
-                   uv_retries=parse_uv_retries(info))
+                   uv_retries=parse_uv_retries(info), client_pin=parse_client_pin(info))
 
 
 def _store() -> Path:
@@ -154,19 +168,44 @@ def _records() -> dict[str, object]:
     return {}
 
 
-def plugged_bio() -> bool:
-    """Whether the one plugged-in FIDO device's latest gate reading, during this plug-in, said `bio`.
-    Opens no device (sysfs and the state file). False with no device or two or more (the tries
-    line's single-key rule), no reading for this plug-in, or anything unreadable."""
+def _plugged_record() -> dict[str, object] | None:
+    """The plug record of the one plugged-in FIDO device, when it is from this plug-in. Opens no
+    device (sysfs and the state file). None with no device or two or more (the tries line's
+    single-key rule), no reading for this plug-in, or anything unreadable."""
     found = devices()
     identity = plug_identity(found[0]) if len(found) == 1 else None
     if identity is None:
-        return False
+        return None
     rec = _records().get(identity[0])
     if not isinstance(rec, dict):
-        return False
+        return None
     fields = cast("dict[str, object]", rec)
-    return fields.get("plug") == identity[1] and fields.get("bio") is True
+    return fields if fields.get("plug") == identity[1] else None
+
+
+def plugged_bio() -> bool:
+    """Whether the one plugged-in FIDO device's latest reading, during this plug-in, said `bio`."""
+    rec = _plugged_record()
+    return rec is not None and rec.get("bio") is True
+
+
+def plugged_reading() -> tuple[str, bool | None] | None:
+    """(this plug-in's identity, its latest reading's PIN state) of the one plugged-in FIDO device,
+    or None (no reading for this plug-in, two keys or none)."""
+    rec = _plugged_record()
+    if rec is None:
+        return None
+    plug, value = rec.get("plug"), rec.get("client_pin")
+    return (plug if isinstance(plug, str) else "", value if isinstance(value, bool) else None)
+
+
+def plugged_pin_set() -> bool | None:
+    """Whether the one plugged-in FIDO device's latest reading (the gate's or the polkit companion's),
+    during this plug-in, said a PIN is set: True, False (`noclientPin`), or None (no reading, no PIN
+    support, two keys or none)."""
+    rec = _plugged_record()
+    value = rec.get("client_pin") if rec is not None else None
+    return value if isinstance(value, bool) else None
 
 
 def check_replug(reading: Reading) -> bool:
@@ -185,6 +224,8 @@ def check_replug(reading: Reading) -> bool:
     record: dict[str, object] = {"plug": reading.plug, "baseline": baseline, "bio": reading.bio}
     if reading.uv_retries is not None:
         record["uv_retries"] = reading.uv_retries
+    if reading.client_pin is not None:
+        record["client_pin"] = reading.client_pin
     records[reading.usb] = record
     try:
         path.parent.mkdir(parents=True, exist_ok=True)
diff --git a/lib/pam_edit.py b/lib/pam_edit.py
index acd87a2..b67c37e 100644
--- a/lib/pam_edit.py
+++ b/lib/pam_edit.py
@@ -10,6 +10,7 @@ line (a backup restore would undo Omarchy's later edits).
 
 from __future__ import annotations
 
+import re
 from dataclasses import dataclass
 from typing import TYPE_CHECKING, Literal
 
@@ -33,6 +34,7 @@ if TYPE_CHECKING:
     from pam_waiter import Shape
 
 type Order = Literal["key-first", "finger-first"]
+type Pin = Literal["required", "off"]
 
 # Modules that talk to the user or use the key: above our line, one runs before the waiter can hold
 # it back, so a request never waits hidden.
@@ -200,8 +202,91 @@ def order_of(text: str) -> Order | None:
 
 def needs_apply_action(text: str) -> bool:
     """Whether the apply helper has anything it could do to this file (its polkit action is installed
-    only then): a key / fingerprint order to choose."""
-    return order_of(text) is not None
+    only then): a key / fingerprint order to choose, or a pam_u2f whose PIN can be turned on."""
+    return order_of(text) is not None or pin_of(text) is not None
+
+
+# Spec v2.5: [polkit] security-key-pin. "required" is exactly this option on the pam_u2f line (which
+# stays `sufficient`: the password stays the fallback).
+PIN_OPTION = "pinverification=1"
+_PIN_TOKEN = re.compile(r"[ \t]+pinverification=1(?=[ \t#]|$)")
+
+
+def _u2f_index(lines: list[str]) -> int | None:
+    found = [i for i, line in enumerate(lines) if is_u2f_line(line)]
+    return found[0] if len(found) == 1 else None
+
+
+def pin_of(text: str) -> Pin | None:
+    """The pam_u2f line's PIN: "required" (`pinverification=1`), "off" (no pinverification option),
+    or None (no single pam_u2f in a known shape, or another pinverification value)."""
+    state = analyse(text)
+    if state.planned is None or not _COUNTS[state.planned][2] or state.u2f != 1:
+        return None
+    fields = next(f for line in text.splitlines() if is_u2f_line(line) and (f := pam_fields(line)) is not None)
+    options = [a for a in fields[3] if a.startswith("pinverification=")]
+    if not options:
+        return "off"
+    return "required" if options == [PIN_OPTION] else None
+
+
+def authfile_of(text: str) -> str | None:
+    """The `authfile=` of the pam_u2f line (an absolute path), when there is one."""
+    for line in text.splitlines():
+        f = pam_fields(line) if is_u2f_line(line) else None
+        for arg in f[3] if f is not None else []:
+            if arg.startswith("authfile=") and arg[len("authfile="):].startswith("/"):
+                return arg[len("authfile="):]
+    return None
+
+
+def pin_problems(text: str) -> list[str]:
+    """Why the PIN option cannot be changed (an empty list: it can)."""
+    state = analyse(text)
+    found = install_problems(state)
+    if state.planned is not None and not _COUNTS[state.planned][2]:
+        found.append(f"no pam_u2f line to set a PIN on (this file: {state.planned})")
+    elif not found and pin_of(text) is None:
+        found.append("the pam_u2f line has a pinverification value other than 1: change it by hand")
+    return found
+
+
+def set_pin(text: str, pin: Pin) -> str:
+    """Exactly `pinverification=1` added at the end of the pam_u2f line's options (before a trailing
+    comment) or taken out; nothing else on that line or in the file changes. Unchanged when it is
+    already so, or when pin_problems finds anything."""
+    if pin_problems(text) or pin_of(text) == pin:
+        return text
+    lines = text.splitlines(keepends=True)
+    i = _u2f_index(lines)
+    assert i is not None
+    line = lines[i]
+    if pin == "off":
+        lines[i] = _PIN_TOKEN.sub("", line, count=1)
+    else:
+        body, newline = (line[:-1], "\n") if line.endswith("\n") else (line, "")
+        code, hash_, comment = body.partition("#")
+        stripped = code.rstrip()
+        lines[i] = f"{stripped} {PIN_OPTION}{code[len(stripped):]}{hash_}{comment}{newline}"
+    return "".join(lines)
+
+
+def after_pin_problems(before: str, after: str, pin: Pin) -> list[str]:
+    """Post-conditions of a PIN change: the PIN asked for, our line still right (or still absent),
+    the shape unchanged, and nothing else changed: every other line identical, the pam_u2f line
+    identical once the option is taken out."""
+    found = after_install_problems(after) if analyse(before).ours else after_remove_problems(after)
+    if pin_of(after) != pin:
+        found.append(f"the PIN is not {pin}")
+    if analyse(after).planned != analyse(before).planned:
+        found.append("the shape changed")
+
+    def bare(text: str) -> list[str]:
+        return [_PIN_TOKEN.sub("", line, count=1) if is_u2f_line(line) else line for line in text.splitlines()]
+
+    if bare(before) != bare(after):
+        found.append("a line changed beyond the PIN option")
+    return found
 
 
 def order_problems(text: str) -> list[str]:
diff --git a/lib/watchdog.py b/lib/watchdog.py
index 3a71fb7..5221ddc 100644
--- a/lib/watchdog.py
+++ b/lib/watchdog.py
@@ -40,6 +40,7 @@ import keyuse
 import notices
 import procs
 import settings
+import wrong_pin
 from keywatch import KeyWatch
 
 if TYPE_CHECKING:
@@ -195,12 +196,7 @@ def wrong_pin_check(tl: TurnList, seq: int, label: str, requester: str) -> None:
         return
     if not tl.update(seq, checking=True):
         return                                  # the entry is gone: no read outside the turn
-    reading = keys.single_device_reading()
-    if reading is None or reading.plug != entry["pin_plug"]:
-        return
-    if reading.retries < entry["pin_retries"]:
-        events.event("ssh-wrong-pin", notices.wrong_pin_summary(reading.retries), f"SSH login to {label}",
-                     requester, detail=notices.replug_detail(reading.retries))
+    wrong_pin.reread(entry["pin_retries"], entry["pin_plug"], "ssh-wrong-pin", f"SSH login to {label}", requester)
 
 
 def _key_taken(tl: TurnList, debounce: keyuse.Debounce) -> list[KeyBusy]:
```

The helpers, `lib/auth_apply.py`, `bin/auth-prompts-apply`, `lib/system_apply.py` and `pyproject.toml` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/bin/auth-prompts-apply b/bin/auth-prompts-apply
index 5fa01fe..724ca2a 100755
--- a/bin/auth-prompts-apply
+++ b/bin/auth-prompts-apply
@@ -1,5 +1,5 @@
 #!/usr/bin/python3 -I
-"""auth-prompts-apply: the root helper behind [polkit] auth-order; the logic is in lib/auth_apply.py."""
+"""auth-prompts-apply: the root helper behind [polkit] auth-order and turning the security-key PIN on; the logic is in lib/auth_apply.py."""
 
 import sys
 from pathlib import Path
diff --git a/lib/auth_apply.py b/lib/auth_apply.py
index 702e24a..9aa51f8 100644
--- a/lib/auth_apply.py
+++ b/lib/auth_apply.py
@@ -1,19 +1,26 @@
-"""auth-prompts-apply: change how /etc/pam.d/polkit-1 asks for the security key and the fingerprint
-reader, from the user's [polkit] settings (spec v2.4: auth-order). Installed root-owned with the
-waiter (install.py --system) and run through pkexec: the polkit action
-org.ntw.auth-prompts.apply (exec.path = this helper, allow_active yes) needs no password in the
-active session, so it only ever makes changes that do not weaken authentication (spec v2.6).
+"""The root helpers behind the [polkit] settings (spec v2.4 auth-order, v2.5 security-key-pin, v2.6
+helper authorization). Installed root-owned with the waiter (install.py --system), run through
+pkexec. Two programs, one polkit action each, split by security direction; which one runs is the
+program pkexec ran (its realpath matched the action's exec.path), never an argument or the
+environment:
 
-  auth-prompts-apply --order key-first|finger-first
+  auth-prompts-apply --order key-first|finger-first          org.ntw.auth-prompts.apply
+  auth-prompts-apply --pin required                          (allow_active yes: changes that keep
+  auth-prompts-apply --order key-first|finger-first --pin required    or strengthen authentication)
+  auth-prompts-pin-off                                       org.ntw.auth-prompts.pin-off
+                                                             (auth_admin: the PIN off weakens it)
 
-Exactly that argv; anything else exits 2 before anything is read. Not root: exit 1. It reads and
-writes only /etc/pam.d/polkit-1 (a regular root-owned file, not writable by group or others) and
-the backup directory, under the installer's lock and with its own safety (system_apply.edit_pam): the file must be a
-known shape with both pam_u2f and the clamshell gate + pam_fprintd pair (pam_edit.order_problems),
-the new text is checked before it is written, a backup is taken, temp + fsync + rename + directory
-fsync, and a failed post-condition puts the backup back. Only the known lines move, verbatim, and
-our line's N is rewritten; nothing else in the file changes. No path comes from the caller or the
-environment.
+Exactly those argvs (the two options of the first in either order); anything else, `--pin off`
+included, exits 2 before anything is read. Not root: exit 1. They read and write only
+/etc/pam.d/polkit-1 (a regular root-owned file, not writable by group or others), the backup
+directory and the lock, under the installer's lock and with its safety (system_apply.edit_pam): the
+file must be a known shape the step fits (pam_edit.order_problems: both pam_u2f and the clamshell gate
++ pam_fprintd pair; pam_edit.pin_problems: one `sufficient` pam_u2f), the new text is checked before
+it is written, a backup is taken, temp + fsync + rename + directory fsync, and a failed post-
+condition puts the backup back. Only the known lines move, verbatim, our line's N is rewritten, and
+exactly `pinverification=1` is added or removed. auth-prompts-pin-off also refuses while a
+credential in the line's authfile requires a PIN by itself (`+pin`, pamu2fcfg -N: pam_u2f asks for the
+PIN whatever the line says). No path comes from the caller or the environment.
 """
 
 from __future__ import annotations
@@ -21,7 +28,7 @@ from __future__ import annotations
 import os
 import sys
 from pathlib import Path
-from typing import TYPE_CHECKING
+from typing import TYPE_CHECKING, Literal
 
 import pam_edit
 import system_apply
@@ -29,14 +36,21 @@ import system_apply
 if TYPE_CHECKING:
     from collections.abc import Callable
 
-    from pam_edit import Order
+    from pam_edit import Order, Pin
 
-USAGE = "usage: auth-prompts-apply --order key-first|finger-first"
+USAGE = ("usage: auth-prompts-apply --order key-first|finger-first\n"
+         "       auth-prompts-apply --pin required\n"
+         "       auth-prompts-apply --order key-first|finger-first --pin required\n"
+         "       auth-prompts-pin-off   (turning the PIN off needs an administrator)")
+ORDERS: dict[str, Order] = {"key-first": "key-first", "finger-first": "finger-first"}
+type Mode = Literal["apply", "pin-off"]
 
 
-def apply(order: Order, root: Path = Path("/"), owner: int = 0, out: Callable[[str], None] = print) -> int:
-    """Reorder root/etc/pam.d/polkit-1; 0 when it is in `order` afterwards, 1 when nothing changed
-    because it could not be done. `root` and `owner` are for tests; main() passes / and 0."""
+def apply(order: Order | None, root: Path = Path("/"), owner: int = 0, out: Callable[[str], None] = print,
+          pin: Pin | None = None) -> int:
+    """Change root/etc/pam.d/polkit-1: the order, then the PIN; 0 when it is so afterwards, 1 when a
+    step could not be done (that step and any after it changed nothing). `root` and `owner` are for
+    tests; main() passes / and 0."""
     pam = root / system_apply.PAM
     problem = system_apply.pam_file_problem(pam)
     if problem:
@@ -47,33 +61,81 @@ def apply(order: Order, root: Path = Path("/"), owner: int = 0, out: Callable[[s
         out(f"{pam}: not owned by uid {owner} or writable by group/others; nothing changed")
         return 1
     with system_apply.locked(root):            # one writer at a time: read, check, write, re-check
-        try:
-            text = system_apply.read_regular(pam).decode("utf-8")
-        except (OSError, UnicodeDecodeError) as e:
-            out(f"{pam}: cannot read it ({e}); nothing changed")
+        if order is not None and _step(pam, root, out, pam_edit.order_problems,
+                                       lambda t: pam_edit.reorder(t, order),
+                                       lambda before, new: pam_edit.after_order_problems(before, new, order)) != 0:
             return 1
-        found = pam_edit.order_problems(text)
-        if found:
-            out(f"{pam}: refusing: {'; '.join(found)}")
+        if pin is not None and _step(pam, root, out, lambda t: pin_off_problems(t, root, owner) if pin == "off"
+                                     else pam_edit.pin_problems(t), lambda t: pam_edit.set_pin(t, pin),
+                                     lambda before, new: pam_edit.after_pin_problems(before, new, pin)) != 0:
             return 1
-        ok = system_apply.edit_pam(root, lambda t: pam_edit.reorder(t, order),
-                                   lambda new: pam_edit.after_order_problems(text, new, order), out)
-    return 0 if ok else 1
+    return 0
 
 
-def main(argv: list[str]) -> int:
-    if argv == ["--order", "key-first"]:
-        order: Order = "key-first"
-    elif argv == ["--order", "finger-first"]:
-        order = "finger-first"
-    else:
+def pin_off_problems(text: str, root: Path, owner: int) -> list[str]:
+    """pin_problems, and the authfile: a credential registered with `+pin` needs the PIN whatever the
+    line says, so turning it off would only claim to. The authfile is read as root (it is 0600)."""
+    found = pam_edit.pin_problems(text)
+    path = pam_edit.authfile_of(text)
+    if found or path is None:
+        return found
+    authfile = root / path.lstrip("/")
+    try:
+        st = authfile.lstat()
+        data = system_apply.read_regular(authfile).decode("utf-8", errors="replace")
+    except OSError as e:
+        return [f"cannot read the authfile {path} ({e})"]
+    if st.st_uid != owner:
+        return [f"the authfile {path} is not owned by uid {owner}"]
+    if "+pin" in data:
+        return [f"a credential in {path} was registered with +pin (pamu2fcfg -N): pam_u2f asks for its PIN "
+                "whatever the line says; register it again without -N first"]
+    return []
+
+
+def _step(pam: Path, root: Path, out: Callable[[str], None], problems: Callable[[str], list[str]],
+          change: Callable[[str], str], after: Callable[[str, str], list[str]]) -> int:
+    try:
+        text = system_apply.read_regular(pam).decode("utf-8")
+    except (OSError, UnicodeDecodeError) as e:
+        out(f"{pam}: cannot read it ({e}); nothing changed")
+        return 1
+    found = problems(text)
+    if found:
+        out(f"{pam}: refusing: {'; '.join(found)}")
+        return 1
+    return 0 if system_apply.edit_pam(root, change, lambda new: after(text, new), out) else 1
+
+
+def parse(argv: list[str], mode: Mode = "apply") -> tuple[Order | None, Pin | None] | None:
+    """(order, pin) for this program: auth-prompts-apply takes exactly `--order X`, `--pin required`,
+    or both in either order (never `--pin off`); auth-prompts-pin-off takes no argument. None for
+    anything else."""
+    if mode == "pin-off":
+        return (None, "off") if argv == [] else None
+    if len(argv) not in (2, 4):
+        return None
+    pairs = dict(zip(argv[::2], argv[1::2], strict=True))
+    if len(pairs) != len(argv) // 2 or not set(pairs) <= {"--order", "--pin"}:
+        return None
+    order, pin = pairs.get("--order"), pairs.get("--pin")
+    if (order is not None and order not in ORDERS) or (pin is not None and pin != "required"):
+        return None
+    return (ORDERS[order] if order is not None else None), ("required" if pin is not None else None)
+
+
+def main(argv: list[str], mode: Mode = "apply") -> int:
+    """`mode` is fixed by the launcher pkexec ran (bin/auth-prompts-apply or bin/auth-prompts-pin-off)."""
+    parsed = parse(argv, mode)
+    if parsed is None:
         print(USAGE, file=sys.stderr)
         return 2
+    name = "auth-prompts-apply" if mode == "apply" else "auth-prompts-pin-off"
     if os.geteuid() != 0:
-        print("auth-prompts-apply: run it as root (through pkexec); nothing changed", file=sys.stderr)
+        print(f"{name}: run it as root (through pkexec); nothing changed", file=sys.stderr)
         return 1
     try:
-        return apply(order)
+        return apply(parsed[0], pin=parsed[1])
     except (OSError, ValueError) as e:
-        print(f"auth-prompts-apply: FAILED: {e}", file=sys.stderr)
+        print(f"{name}: FAILED: {e}", file=sys.stderr)
         return 1
diff --git a/lib/system_apply.py b/lib/system_apply.py
index 28270c7..af35223 100755
--- a/lib/system_apply.py
+++ b/lib/system_apply.py
@@ -14,7 +14,7 @@ uninstall, from the root-owned copy this script installs next to the waiter:
 Install also writes the polkit action of each root helper while it has something to do in polkit-1
 (spec v2.4, v2.6; ACTIONS, wanted_actions): /usr/share/polkit-1/actions/<id>.policy, exec.path = that
 helper. org.ntw.auth-prompts.apply (auth-prompts-apply: the order, and turning the PIN on) is
-allow_active yes. Uninstall removes them (and leaves the file's settings as they are).
+allow_active yes; org.ntw.auth-prompts.pin-off (auth-prompts-pin-off) is auth_admin everywhere. Uninstall removes them (and leaves the file's settings as they are).
 
 Every change to polkit-1 holds an exclusive flock on /var/lib/omarchy-auth-prompts/apply.lock (the
 helpers may run in parallel, without a password), writes through a temp file of its own, and keeps
@@ -79,15 +79,19 @@ FILES: dict[str, tuple[str, int]] = {
     "lib/system_apply.py": ("lib/system_apply.py", 0o644),
     "bin/auth-prompts-apply": ("bin/auth-prompts-apply", 0o755),
     "lib/auth_apply.py": ("lib/auth_apply.py", 0o644),
+    "bin/auth-prompts-pin-off": ("bin/auth-prompts-pin-off", 0o755),
 }
 # The polkit actions of the root helpers (spec v2.6: split by security direction). One action per
 # helper program: pkexec matches `exec.path` against the realpath of the program it runs, so which
 # action authorised a run is which program runs, never anything the caller passes.
 APPLY_ACTION = "org.ntw.auth-prompts.apply"     # the order, and (v2.5) turning the PIN on: no password
 APPLY_HELPER = f"/{TARGET}/bin/auth-prompts-apply"
+PIN_OFF_ACTION = "org.ntw.auth-prompts.pin-off"  # turning the PIN off: it weakens authentication
+PIN_OFF_HELPER = f"/{TARGET}/bin/auth-prompts-pin-off"
 ACTIONS: dict[str, tuple[str, str, str]] = {    # id -> (helper, allow_active, description)
     APPLY_ACTION: (APPLY_HELPER, "yes",
                    "Put the security key or the fingerprint reader first, or require the security key PIN, for polkit"),
+    PIN_OFF_ACTION: (PIN_OFF_HELPER, "auth_admin", "Stop requiring the security key PIN for polkit"),
 }
 ACTIONS_DIR = "usr/share/polkit-1/actions"
 
@@ -119,7 +123,12 @@ def policy_text(action: str) -> str:
 
 def wanted_actions(polkit: str) -> set[str]:
     """The actions whose helper has something to do in this polkit-1."""
-    return {APPLY_ACTION} if pam_edit.needs_apply_action(polkit) else set()
+    wanted: set[str] = set()
+    if pam_edit.needs_apply_action(polkit):
+        wanted.add(APPLY_ACTION)
+    if pam_edit.pin_of(polkit) is not None:
+        wanted.add(PIN_OFF_ACTION)
+    return wanted
 
 
 def write_policies(root: Path, polkit: str) -> None:
diff --git a/pyproject.toml b/pyproject.toml
index b579c2b..d9b18c2 100644
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -22,7 +22,8 @@ testpaths = ["tests"]
 target-version = "py314"
 # The Python entry points in bin/ have no .py suffix; they are thin, the logic is in lib/.
 extend-include = ["bin/yk-has-cred", "bin/auth-turn", "bin/omarchy-ssh-askpass", "bin/auth-turn-pam",
-                  "bin/auth-prompts-apply"]
+                  "bin/auth-prompts-apply",
+                  "bin/auth-prompts-pin-off"]
 extend-exclude = [
     # Not in the gate, each for a reason (see README "Python and the gate"):
     "polkit-dialog/fido-wait-free.py",        # replaced by the PAM turn waiter in project C
```

`lib/system_checks.py`, `install.py`, `lib/auth_turn_cli.py` and the companion, `lib/polkit_session.py` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index fe48a64..df171a9 100755
--- a/install.py
+++ b/install.py
@@ -92,6 +92,7 @@ RELEASE_FILES: list[str] = [
     "bin/omarchy-ssh-askpass",
     "bin/auth-turn-pam",
     "bin/auth-prompts-apply",
+    "bin/auth-prompts-pin-off",
     "ssh/omarchy-auth-prompts.conf.in",
     "ssh-askpass/yk-ssh",
     "ssh-askpass/plugin/shell.qml",
@@ -1131,7 +1132,7 @@ def _check_apply(root: Path, text: str, out: Callable[[str], None]) -> int:
             if written is not None:
                 out(f"warn {policy}: present, but its helper has nothing to change in polkit-1")
         elif written == system_apply.policy_text(action):
-            out(f"ok   {policy} (order now: {order or 'n/a'})")
+            out(f"ok   {policy} (order now: {order or 'n/a'}, PIN: {pam_edit.pin_of(text) or 'n/a'})")
         else:
             out(f"FAIL {policy}: {'missing' if written is None else 'differs'} (install.py install --system "
                 "writes it; until then the polkit plugin ignores the [polkit] settings)")
@@ -1140,6 +1141,13 @@ def _check_apply(root: Path, text: str, out: Callable[[str], None]) -> int:
     if setting and order is not None and setting != order:
         out(f"warn [polkit] auth-order is {setting} but /etc/pam.d/polkit-1 is {order} (the polkit plugin "
             "applies it when no request is active)")
+    pin, file_pin = system_checks.security_key_pin_setting(), pam_edit.pin_of(text)
+    if pin == "required" and file_pin == "off":
+        out("warn [polkit] security-key-pin is required but the pam_u2f line is off (the polkit plugin "
+            "applies it when no request is active)")
+    elif pin == "off" and file_pin == "required":
+        out(f"warn [polkit] security-key-pin is off but the pam_u2f line requires the PIN: turning it off needs "
+            f"an administrator: pkexec {system_apply.PIN_OFF_HELPER}")
     return bad
 
 
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index 2007101..3c49c4a 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -7,8 +7,9 @@
   list [--json]              entries by place, and the programs outside the list using the key
   cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
   polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
-  pam-settings               JSON: /etc/pam.d/polkit-1's order, and whether the apply helper would
-                             change it (its own checks, its polkit action installed) (spec v2.4, v2.6)
+  pam-settings               JSON: /etc/pam.d/polkit-1's order and PIN, whether each helper would
+                             change them (its own checks, its polkit action installed), and whether
+                             the plugged-in key has a PIN (its latest reading) (spec v2.4-v2.6)
   ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
   watchdog SEQ PID START     started by the gate, detached
   self-test                  exercise the list in a temporary directory (the installer runs it)
@@ -24,6 +25,7 @@ import tempfile
 from pathlib import Path
 
 import events
+import keys
 import keyuse
 import notices
 import pam_edit
@@ -139,12 +141,21 @@ def pam_settings() -> dict[str, object]:
     """What the polkit plugin needs before it runs a root helper (as the user: polkit-1 and the
     policy files are world-readable): the file's order, and whether the helper would apply an order
     (its own refusals: pam_edit.order_problems) with its action installed. The plugin never starts
-    pkexec otherwise, so no unexpected admin card can appear."""
+    pkexec otherwise, so no unexpected admin card can appear. The PIN (spec v2.5): the line's
+    setting, whether turning it on would succeed, whether the pin-off helper is installed, and the
+    plugged-in key's PIN state and plug (the refusal is re-checked when either changes)."""
     text = system_checks.pam_text()
     root = settings.file("system-root")
     apply_ready = system_apply.action_ready(root, system_apply.APPLY_ACTION)
+    pin = pam_edit.pin_of(text)
+    reading = keys.plugged_reading()
     return {"order": pam_edit.order_of(text),
-            "orderReady": apply_ready and pam_edit.order_of(text) is not None and not pam_edit.order_problems(text)}
+            "orderReady": apply_ready and pam_edit.order_of(text) is not None and not pam_edit.order_problems(text),
+            "pin": pin,
+            "pinOnReady": apply_ready and pin == "off" and not pam_edit.pin_problems(text),
+            "pinOffReady": system_apply.action_ready(root, system_apply.PIN_OFF_ACTION) and pin == "required",
+            "keyPin": {True: "set", False: "unset", None: "unknown"}[reading[1] if reading else None],
+            "keyPlug": reading[0] if reading else ""}
 
 
 def main(argv: list[str]) -> int:
diff --git a/lib/polkit_session.py b/lib/polkit_session.py
index 890e9f4..97bcb09 100644
--- a/lib/polkit_session.py
+++ b/lib/polkit_session.py
@@ -9,6 +9,7 @@ obeys what it writes.
 stdin (from the card):  first line  {"cookie": "...", "label": "Authorize running '...'", "actionId": "..."}
                         pam         a PAM conversation event: the card is shown, so this is the turn
                         restart     PAM restarted on this request (a wrong password): a new helper
+                        pin-failed  PAM moved on after a PIN answer (spec v2.5): re-read the tries
                         cancel      the card cancelled the flow (Escape, the lock screen)
                         EOF         the flow ended
 stdout (to the card), one JSON line per change ("done" once, at EOF, when the flow really ended):
@@ -34,6 +35,13 @@ Rules:
   the card and exits leaving the entry as it is: the waiter sees the companion gone and runs
   pam_u2f. At start, toasts of companions and waiters that were killed are dismissed.
 
+Spec v2.5 (the polkit PIN): with `pinverification=1` on the pam_u2f line (`pin`), at the turn of a
+request whose waiter holds pam_u2f back, the companion reads the one plugged-in key's tries
+(fido2-token -I, no PIN, no touch) before it lets pam_u2f run, records the reading (keys.check_replug:
+the plug record, whose `client_pin` the plugin's PIN setting checks), and says them as `pinRetries`
+(-1: unknown). After `pin-failed` it re-reads them, still inside its turn, with the watchdog's rule
+(wrong_pin.reread: same plug-in, the wrong-PIN notification, the replug reminder at 3 or fewer).
+
 Every stdout line also carries `"bio": true|false` (spec v2.2): the one plugged-in key's latest gate
 reading (keys.plugged_bio, read from the state file: the companion never opens the key) says it has
 a fingerprint sensor with fingers enrolled; the card then asks for a finger.
@@ -56,9 +64,11 @@ import events
 import keys
 import keyuse
 import notices
+import pam_edit
 import procs
 import settings
 import system_checks
+import wrong_pin
 from keywatch import KeyWatch
 from pam_waiter import current_key
 from turns import PolkitEntry, PolkitState, TurnList, Verdict, is_tombstone, ready
@@ -93,9 +103,15 @@ class Session:
                  notice: notices.WaitingNotice, emit: Callable[[dict[str, object]], None],
                  now: Callable[[], float] = time.time, claim_wait: float | None = None,
                  cancel_ack: float | None = None, quiet: Callable[[], bool] | None = None,
-                 mono: Callable[[], float] = time.monotonic, bio: Callable[[], bool] | None = None) -> None:
+                 mono: Callable[[], float] = time.monotonic, bio: Callable[[], bool] | None = None,
+                 pin: bool = False, read_key: Callable[[], keys.Reading | None] | None = None,
+                 reread: Callable[..., keys.Reading | None] = wrong_pin.reread) -> None:
         self.tl: TurnList = tl
         self.bio: Callable[[], bool] = bio or keys.plugged_bio
+        self.pin: bool = pin                      # the pam_u2f line has pinverification=1
+        self.read_key: Callable[[], keys.Reading | None] = read_key or keys.single_device_reading
+        self.reread: Callable[..., keys.Reading | None] = reread
+        self.reading: keys.Reading | None = None  # the turn's reading: the tries line and the wrong-PIN baseline
         # stdin has nothing unread: checked after the scan, right before a claim. Quickshell ends a
         # flow (our EOF) before it starts the next one, so a helper seen in a scan taken while
         # stdin was still quiet cannot be the next request's.
@@ -112,7 +128,7 @@ class Session:
         self.claim_wait: float = settings.seconds("claim_wait") if claim_wait is None else claim_wait
         self.cancel_ack: float = settings.seconds("cancel_ack") if cancel_ack is None else cancel_ack
         self.state: str = "starting"
-        self.shown: tuple[str, int, str, str, bool] | None = None
+        self.shown: tuple[str, int, str, str, bool, int] | None = None
         self.cancel_at: float | None = None
         self.restart_at: float | None = None
         self.marked: bool = False
@@ -130,11 +146,12 @@ class Session:
 
     def _say(self, state: str, *, place: int = 0, blocked_by: str = "", reason: str = "") -> None:
         bio = self.bio()
-        if self.shown == (state, place, blocked_by, reason, bio):
+        tries = self.reading.retries if self.reading is not None else -1
+        if self.shown == (state, place, blocked_by, reason, bio, tries):
             return
-        self.shown = (state, place, blocked_by, reason, bio)
+        self.shown = (state, place, blocked_by, reason, bio, tries)
         self.emit({"state": state, "place": place, "blockedBy": blocked_by,
-                   "waitedMs": round(self._waited() * 1000), "reason": reason, "bio": bio})
+                   "waitedMs": round(self._waited() * 1000), "reason": reason, "bio": bio, "pinRetries": tries})
 
     def _ours_use_the_key(self, world: World) -> bool:
         """The scan classifies any key use for one of this request's listed helpers (F07): its flock,
@@ -230,6 +247,8 @@ class Session:
             return
         v = ready(me, live, busy=world.look.busy())
         if v.ready:
+            if self.pin and self._current_waiter_runs(world):
+                self._read_tries()       # the waiter still holds pam_u2f back: the key is ours alone
             self._claim(world, state="turn")
             self.go("ready")
             return
@@ -254,6 +273,33 @@ class Session:
         self.notice.update(self._waited(), notices.waiting_summary(self.entry, v.place),
                            notices.waiting_body(self.entry, v))
 
+    def _read_tries(self) -> None:
+        """Spec v2.5: the one plugged-in key's tries, read at the turn before pam_u2f runs (never
+        fails the request: an error leaves the tries unknown)."""
+        try:
+            self.reading = self.read_key()
+            if self.reading is not None:
+                keys.check_replug(self.reading)
+        except Exception as e:
+            self.reading = None
+            events.record("polkit-pin-read-failed", self.entry["label"], self.entry["requester"],
+                          f"{type(e).__name__}: {e}")
+
+    def _pin_failed(self) -> None:
+        """PAM moved on after a PIN answer: re-read the tries inside the turn (the watchdog's rule)."""
+        if self.state != "turn" or self.reading is None:
+            return
+        try:
+            new = self.reread(self.reading.retries, self.reading.plug, "polkit-wrong-pin",
+                              self.entry["label"], self.entry["requester"])
+        except Exception as e:
+            events.record("polkit-wrong-pin-error", self.entry["label"], self.entry["requester"],
+                          f"wrong-PIN check failed: {type(e).__name__}: {e}")
+            return
+        if new is not None:
+            self.reading = new
+            self._say("turn", reason="pin-failed")
+
     def line(self, text: str) -> None:
         word = text.strip()
         if word == "pam" and self.state in ("starting", "waiting"):
@@ -262,6 +308,8 @@ class Session:
             self.restart_at = self._age()
         elif word == "cancel":
             self.cancel("user")
+        elif word == "pin-failed":
+            self._pin_failed()
 
     def end(self) -> None:
         """stdin EOF: the flow really ended. A tombstone, the toast gone, `done` to the card.
@@ -386,7 +434,7 @@ def run(stdin: int = 0, stdout: int = 1) -> int:
 
         session = Session(tl, entry, may_hide=system_checks.may_hide(agent=agent.pid),
                           notice=notices.WaitingNotice(token, click), emit=emit, quiet=quiet,
-                          bio=keys.plugged_bio)
+                          bio=keys.plugged_bio, pin=pam_edit.pin_of(system_checks.pam_text()) == "required")
         uid = os.getuid()
         debounce = keyuse.Debounce()
         watch = KeyWatch()
diff --git a/lib/system_checks.py b/lib/system_checks.py
index 7399244..6ce258b 100644
--- a/lib/system_checks.py
+++ b/lib/system_checks.py
@@ -139,6 +139,18 @@ def auth_order_setting() -> str:
     return value if isinstance(value, str) and value in ("key-first", "finger-first") else ""
 
 
+def security_key_pin_setting() -> str:
+    """[polkit] security-key-pin (spec v2.5): "required", "off", or "" (unset or anything else:
+    the file is left as it is)."""
+    try:
+        data = tomllib.loads((Path.home() / ".config/omarchy/shell.toml").read_text())
+    except (OSError, ValueError):
+        return ""
+    polkit: object = data.get("polkit")
+    value = cast("dict[str, object]", polkit).get("security-key-pin") if isinstance(polkit, dict) else None
+    return value if isinstance(value, str) and value in ("required", "off") else ""
+
+
 def pam_text() -> str:
     try:
         return settings.file("pam-polkit").read_text(errors="replace")
```

The card, `polkit-dialog/PolkitModel.js` and `polkit-dialog/PolkitAgent.qml` (a unified diff; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitAgent.qml b/polkit-dialog/PolkitAgent.qml
index 7b3599e..e28e158 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -76,6 +76,8 @@ Item {
   // The companion's `bio` (spec v2.2): the plugged-in key has a fingerprint sensor, so the hint asks
   // for a finger. It never opens the key; false without a reading.
   property bool companionBio: false
+  // The companion's `pinRetries` (spec v2.5): the key's tries, read at the turn; -1 unknown.
+  property int companionPinRetries: -1
   property bool pamSeen: false
   property bool inputGuard: false
   property bool shownBeforeClose: false
@@ -173,6 +175,7 @@ Item {
   readonly property int cardWidth: waitingMode ? cardHeight : inputCardWidth
   readonly property var messages: PolkitModel.cardMessages({status: statusText, showStatus: showStatusText,
                                                             note: passwordNote, showNote: showPasswordNote,
+                                                            pin: pinRequested && !errorFlash ? PolkitModel.pinTriesNote(companionPinRetries, securityKeyDeviceCount) : null,
                                                             queue: queueText})
 
   function linear(c) {
@@ -204,6 +207,7 @@ Item {
   function resetSnapshot() {
     companionState = ""
     companionBio = false
+    companionPinRetries = -1
     pamSeen = false
     currentMessage = ""
     currentPrompt = ""
@@ -239,6 +243,14 @@ Item {
     responseVisible = !!flow.responseVisible
     failed = !!flow.failed
 
+    // Spec v2.5: PAM moved on after a PIN answer: the companion re-reads the tries (wrong-PIN notice).
+    if (PolkitModel.pinAnswerFailed({pinSubmitted: pinSubmitted, responseRequired: responseRequired,
+                                     prompt: currentPrompt, failed: failed, message: currentSupplementary})) {
+      pinSubmitted = false
+      var pc = currentCompanion()
+      if (pc) pc.send("pin-failed")
+    }
+
     if (responseRequired) {
       submitted = false
       pinSubmitted = false
@@ -388,6 +400,7 @@ Item {
     var flow = polkitAgent.flow
     if (!flow || String(flow.cookie || "") !== cookie) return
     companionBio = msg.bio
+    companionPinRetries = msg.pinRetries
     if (msg.state === "cancelled") cancelFromCompanion(msg.reason)
     else companionState = msg.state
   }
@@ -903,13 +916,17 @@ Item {
   // the user), then the next step (PolkitModel.nextAuthStep), then a new probe, until nothing is
   // left. Never while a polkit request is active; each value once; results are notifications.
   readonly property string authOrderSetting: PolkitModel.authOrderSetting(Color.userShellValues["polkit.auth-order"])
+  readonly property string authPinSetting: PolkitModel.pinSetting(Color.userShellValues["polkit.security-key-pin"])
+  property var authApplied: ({})
+  property bool authRefusalPending: false
   property var authAttempted: ({})
   property var authStep: ({})
   property bool authStepStarted: false
   onAuthOrderSettingChanged: checkAuthSettings()
+  onAuthPinSettingChanged: checkAuthSettings()
 
   function authSettings() {
-    return {order: authOrderSetting}
+    return {order: authOrderSetting, pin: authPinSetting}
   }
 
   function checkAuthSettings() {
@@ -945,13 +962,22 @@ Item {
     onTriggered: root.checkAuthSettings()
   }
 
+  // A PIN refusal waits for the key's reading to change (a PIN set, then an ssh login reads it).
+  Timer {
+    interval: 60000
+    running: root.authRefusalPending
+    repeat: true
+    onTriggered: root.checkAuthSettings()
+  }
+
   Process {
     id: authProbe
     command: [InstallPaths.authTurn, "pam-settings"]
     stdout: StdioCollector { id: authProbeOut; waitForEnd: true }
     onExited: {
       var state = {settings: root.authSettings(), probe: PolkitModel.authProbe(authProbeOut.text),
-                   active: polkitAgent.isActive, attempted: root.authAttempted}
+                   active: polkitAgent.isActive, attempted: root.authAttempted, applied: root.authApplied}
+      root.authRefusalPending = PolkitModel.pinRefusalPending(state)
       root.runAuthStep(PolkitModel.nextAuthStep(state))
     }
   }
@@ -961,6 +987,11 @@ Item {
     onStarted: root.authStepStarted = true
     onExited: (exitCode, exitStatus) => {
       console.log("omarchy polkit: " + root.authStep.command.join(" ") + ": exit " + exitCode)
+      if (exitCode === 0) {
+        var ok = Object.assign({}, root.authApplied)
+        ok[root.authStep.key] = root.authStep.value
+        root.authApplied = ok
+      }
       root.postAuthNotice(PolkitModel.authStepNotice(root.authStep, exitCode))
       Qt.callLater(root.checkAuthSettings)
     }
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index 4b7f9fe..8e0131b 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -353,6 +353,8 @@ function cardMessages(o) {
   var out = []
   if (o.showStatus && String(o.status || "").length > 0) out.push({text: String(o.status), level: "muted"})
   if (o.showNote && String(o.note || "").length > 0) out.push({text: String(o.note), level: "muted"})
+  if (o.pin && o.pin.level !== "none" && o.pin.text)
+    out.push({text: String(o.pin.text), level: o.pin.level === "critical" ? "error" : o.pin.level})
   if (String(o.queue || "").length > 0) out.push({text: String(o.queue), level: "muted"})
   return out
 }
@@ -378,7 +380,8 @@ function companionMessage(line) {
   try { m = JSON.parse(String(line || "")) } catch (e) { return null }
   if (!m || COMPANION_STATES.indexOf(m.state) === -1) return null
   return {state: m.state, place: Number(m.place) || 0, blockedBy: String(m.blockedBy || ""),
-          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || ""), bio: m.bio === true}
+          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || ""), bio: m.bio === true,
+          pinRetries: Number.isInteger(m.pinRetries) && m.pinRetries >= 0 && m.pinRetries < 100 ? m.pinRetries : -1}
 }
 
 // Whether the card (its window) is up. companion: "" (started, nothing said yet), "none" (no
@@ -503,16 +506,22 @@ function authOrderSetting(value) {
   return AUTH_ORDERS.indexOf(s) === -1 ? "" : s
 }
 
-// `auth-turn pam-settings` output -> {order, orderReady} ("" / false for anything unexpected).
+// `auth-turn pam-settings` output -> {order, orderReady, pin, pinOnReady, pinOffReady, keyPin, keyPlug}
+// ("" / false / "unknown" for anything unexpected).
 function authProbe(text) {
   var d = {}
   try { d = JSON.parse(String(text || "")) || {} } catch (e) { d = {} }
-  return {order: AUTH_ORDERS.indexOf(d.order) === -1 ? "" : d.order, orderReady: d.orderReady === true}
+  return {order: AUTH_ORDERS.indexOf(d.order) === -1 ? "" : d.order, orderReady: d.orderReady === true,
+          pin: ["required", "off"].indexOf(d.pin) === -1 ? "" : d.pin, pinOnReady: d.pinOnReady === true,
+          pinOffReady: d.pinOffReady === true,
+          keyPin: ["set", "unset"].indexOf(d.keyPin) === -1 ? "unknown" : d.keyPin,
+          keyPlug: typeof d.keyPlug === "string" ? d.keyPlug.substring(0, 200) : ""}
 }
 
 // The next thing to do, or {kind: ""}: {kind: "run", key, value, command} or {kind: "notify", key,
-// value, notice}. `attempted` holds the value each key was last acted on; the runner records it, so
-// nothing repeats (no retry loop) and each setting is decided on its own.
+// value, notice}. `attempted` holds the value each key was last acted on, `applied` what this shell
+// applied successfully; the runner records both, so nothing repeats (no retry loop) and each
+// setting is decided on its own (the order first, then the PIN: neither waits for the other).
 function nextAuthStep(o) {
   o = o || {}
   var p = o.probe || authProbe("")
@@ -521,7 +530,7 @@ function nextAuthStep(o) {
   var order = authOrderSetting((o.settings || {}).order)
   if (order !== "" && p.order !== "" && order !== p.order && p.orderReady && done.order !== order)
     return {kind: "run", key: "order", value: order, command: [PKEXEC, APPLY_HELPER, "--order", order]}
-  return {kind: ""}
+  return nextPinStep(o)
 }
 
 // The result notification of one helper run (exit -1: it could not be started).
@@ -530,6 +539,9 @@ function authStepNotice(step, exitCode) {
   if (exitCode === 0 && step.key === "order")
     return {urgency: "normal", summary: (step.value === "key-first" ? "Security key" : "Fingerprint") + " first for polkit",
             body: "The order in /etc/pam.d/polkit-1 now follows [polkit] auth-order."}
+  if (exitCode === 0 && step.key === "pin")
+    return {urgency: "normal", summary: "Security key PIN on for polkit",
+            body: "The pam_u2f line in /etc/pam.d/polkit-1 now asks for the PIN ([polkit] security-key-pin)."}
   return {urgency: "critical", summary: "Could not change the polkit sign-in settings",
           body: command + (exitCode < 0 ? " could not be started" : " exited " + exitCode) +
                 ". It is not tried again until the setting changes; install.py install --system --check says why."}
@@ -546,3 +558,91 @@ if (typeof module !== "undefined") {
     authStepNotice: authStepNotice
   })
 }
+
+// ---- spec v2.5/v2.6: the polkit PIN ([polkit] security-key-pin in the user's shell.toml) --------
+// The tries line under the PIN field: the SSH card's wording (AskpassModel.pinNote, a twin the model
+// test compares), only with exactly one key plugged in.
+function pinTriesNote(retries, keyCount) {
+  var n = Number(retries)
+  if (!isFinite(n) || n < 0 || keyCount !== 1) return {text: "", level: "none"}
+  if (n <= 1) return {text: "Last try: wrong PIN erases key's logins", level: "critical"}
+  if (n <= 3) return {text: "Only " + n + " PIN tries left", level: "warn"}
+  return {text: n + " PIN tries left", level: "muted"}
+}
+
+// PAM moved on after a PIN answer: a failure, a prompt that is not a PIN (pam_u2f gave up and
+// pam_unix asks for the password), or the fingerprint reader's message (key first with a reader:
+// pam_fprintd runs next and only says "Place your finger..."). pam_u2f's own touch request after
+// a right PIN is none of these. The companion then re-reads the tries ("pin-failed").
+function pinAnswerFailed(o) {
+  o = o || {}
+  if (!o.pinSubmitted) return false
+  if (o.failed) return true
+  if (o.responseRequired && !promptLooksSecurityKeyPin(o.prompt)) return true
+  return String(o.message || "") !== "" && promptLooksFingerprint(o.message)
+}
+
+var PIN_SETTINGS = ["required", "off"]
+var PIN_OFF_HELPER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-pin-off"
+
+// The setting: "required", "off", or "" (unset or anything else: leave the file alone).
+function pinSetting(value) {
+  var s = String(value || "").replace(/^\s+|\s+$/g, "").toLowerCase()
+  return PIN_SETTINGS.indexOf(s) === -1 ? "" : s
+}
+
+// The PIN's next step (nextAuthStep's second half; the order is decided on its own before it).
+// - "required" wanted, the file off:
+//   - turned off since this shell turned it on: a drift notice, never a silent re-apply;
+//   - the plugged-in key has no PIN (its latest reading, this plug): a refusal notice, once per plug
+//     and reading, and the plugin keeps checking, so a PIN set later is applied;
+//   - otherwise, when the passwordless helper would succeed: run it, once per value.
+// - "off" wanted, the file requiring it: that weakens authentication, so the plugin never runs it:
+//   a notice says how an administrator turns it off (auth-prompts-pin-off), once.
+function nextPinStep(o) {
+  var p = o.probe || authProbe("")
+  var done = o.attempted || {}
+  var applied = o.applied || {}
+  var want = pinSetting((o.settings || {}).pin)
+  if (want === "" || p.pin === "" || want === p.pin) return {kind: ""}
+  if (want === "off") {
+    if (done.pinOff === "notified") return {kind: ""}
+    return {kind: "notify", key: "pinOff", value: "notified", notice: {urgency: "normal",
+      summary: "Turning the polkit PIN off needs an administrator",
+      body: p.pinOffReady ? "[polkit] security-key-pin is off, but polkit still asks for the security key PIN. Run: pkexec " + PIN_OFF_HELPER
+                          : "[polkit] security-key-pin is off, but polkit still asks for the security key PIN, and the helper is not installed: install.py install --system"}}
+  }
+  if (applied.pin === "required") {
+    if (done.pinDrift === "notified") return {kind: ""}
+    return {kind: "notify", key: "pinDrift", value: "notified", notice: {urgency: "critical",
+      summary: "The polkit PIN was turned off outside your settings",
+      body: "/etc/pam.d/polkit-1 no longer asks for the security key PIN although [polkit] security-key-pin is required. It is not turned back on silently: find out who changed it, then restart the shell to apply the setting again."}}
+  }
+  if (p.keyPin === "unset") {
+    var refusal = p.keyPlug + "|unset"
+    if (done.pinRefused === refusal) return {kind: ""}
+    return {kind: "notify", key: "pinRefused", value: refusal, notice: {urgency: "critical",
+      summary: "Polkit PIN not turned on: your security key has no PIN",
+      body: "Set a PIN on the key (ykman fido access change-pin), then use the key once (an ssh login). The setting is applied as soon as its reading shows a PIN."}}
+  }
+  if (p.pinOnReady && done.pin !== "required")
+    return {kind: "run", key: "pin", value: "required", command: [PKEXEC, APPLY_HELPER, "--pin", "required"]}
+  return {kind: ""}
+}
+
+// A refusal is waiting for the key's reading to change: the plugin keeps checking.
+function pinRefusalPending(o) {
+  var p = (o || {}).probe || authProbe("")
+  return pinSetting(((o || {}).settings || {}).pin) === "required" && p.pin === "off" && p.keyPin === "unset"
+}
+
+if (typeof module !== "undefined") {
+  Object.assign(module.exports, {
+    PIN_OFF_HELPER: PIN_OFF_HELPER,
+    pinTriesNote: pinTriesNote,
+    pinAnswerFailed: pinAnswerFailed,
+    pinSetting: pinSetting,
+    nextPinStep: nextPinStep,
+    pinRefusalPending: pinRefusalPending
+  })
+}
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q -n auto tests/test_wrong_pin.py tests/test_auth_apply.py tests/test_keys_args.py \
    tests/test_install_system.py tests/test_cli.py tests/test_polkit_session.py tests/test_polkit_auth_order_wiring.py \
    tests/test_gate.py tests/test_watchdog.py
/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null
make gate
make test
```

Expected: `qmlformat` silent with exit 0; `make gate` clean; `make test` passes with **+71 pytest and +69 polkit model tests**: `865 passed`, `295 model tests pass`, `86 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/wrong_pin.py bin/auth-prompts-pin-off lib/keys.py lib/watchdog.py lib/pam_edit.py lib/auth_apply.py \
        bin/auth-prompts-apply lib/system_apply.py pyproject.toml lib/system_checks.py install.py lib/auth_turn_cli.py \
        lib/polkit_session.py polkit-dialog/PolkitModel.js polkit-dialog/PolkitAgent.qml polkit-dialog/test-model.js \
        tests/test_wrong_pin.py tests/test_keys_args.py tests/test_auth_apply.py tests/test_install_system.py \
        tests/test_cli.py tests/test_polkit_session.py tests/test_polkit_auth_order_wiring.py tests/test_gate.py
git commit -q -m "C2 task 16E: the optional polkit PIN: on through the apply helper, off only through auth-prompts-pin-off (admin), the tries at the turn, the wrong-PIN notice

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FXZUZBQoWgpbf6kY7bDzZm"
```

---

## Self-review: spec v2.2 to v2.6 coverage

| Spec v2.2 item | Where |
|---|---|
| Our line first, above the clamshell gate, so a fingerprint request waits its turn | 16A `insert` (above the first line that asks), tests `test_insert_above_each_known_shape…`, install tests on both fingerprint files |
| `[success=N default=ignore]`, N computed by the installer (3/2/1) | 16A `waiter_line(len(SHAPES[planned]))`; `test_a_cancelled_request_lands_on_pam_unix…` (PAM jump simulated: exit 0 → `pam_unix.so`, exit 1 → the shape's first module, and the gate's own jump) |
| Shared rule renamed, accepts exactly the four shapes (ruling: `[u2f, gate, fprintd]` added); comments/blanks skipped; another module, a second copy, an include, a different N fall back | 16A `waiter_shape`; `test_waiter_shape` (23 cases), `test_every_unknown_shape_is_refused…` (13 shapes × N 1–4), `test_a_different_n_is_not_our_shape`, `test_a_cancelled_request_skips_only_a_known_shape` (the waiter run: 0 for known, 1 for unknown/different N), `test_one_shape_rule_for_the_installer_and_the_waiter` |
| `talker_first` accepts `pam_fprintd` below our line, still refuses any talker above it | 16A `analyse` (lines above ours); `test_talking_modules_before_our_line`, `test_the_reader_set_up_after_install_system` |
| Preconditions, dry run, backup, post-conditions, line-only uninstall unchanged; four shapes recognised, others refused; real Omarchy samples | 16A `install_problems`/`after_install_problems`/`remove`; conftest samples; `test_install_check_and_uninstall_with_the_fingerprint_reader` (dry run, install, `--check`, uninstall), `test_refuses_an_unknown_shape_here_and_in_the_root_step` |
| Card: waiting → no window; turn → existing fingerprint mode; mid-request rules for the key only; scans ignore the reader | unchanged code paths: `may_hide` now True for the fingerprint shapes (`test_may_hide`); the reader is no hidraw FIDO node (key scans) and the companion's mid-request check looks at key users only |
| `install --system --check` reports the shape | 16A `system_check` (`describe(shape)`); asserted in both install tests |
| `bioEnroll` / `uv retries` recorded in the turn entry and the per-plug state file | 16B `keys.parse_bio`/`parse_uv_retries`, gate `update(bio=, uv_retries=)`, `check_replug` record; `test_parse_the_fingerprint_facts`, `test_records_the_fingerprint_facts_of_the_reading`, `test_the_plug_record_keeps_bio_for_the_companion` |
| SSH card: "Scan your finger on the key" (one key), "N fingerprint tries left"; otherwise today's wording | 16B `keyHint`, `fingerNote`, `cardMessages`, shell.qml; askpass model tests, `test_the_card_reads_the_fingerprint_facts…` |
| polkit card: companion reads the state file (single-key rule), passes `bio`; no reading → generic | 16B `keys.plugged_bio`, `Session(bio=)`, `companionMessage().bio`, `securityKeyHint(…, bio)`, `companionBio`; `test_every_message_says_bio…`, `test_run_reads_bio_from_the_plug_record`, wiring and model tests |
| Not testable live: stub readings and card model tests | 16B stubs (`BIO_INFO`, fake sysfs), JS model tests, three contact-sheet preview cards |
| v2.3: hidden up to 0.3 s while the companion confirms; confirmed waiting → never shown | 16C `cardVisible` (`holding`), `holdingBack`/`holdBackTimer`, companion `starting`; model tests "nothing said yet within 0.3 s: held back", "confirmed waiting: never shown"; `test_shown_then_hidden_once_the_helper_and_its_waiter_are_seen` |
| v2.3: any PAM event first → shown at once | 16C model tests "a PAM event first: shown at once", "a PAM event beats the hold-back"; unchanged `pamEvent` wiring tests |
| v2.3: no confirmation within 0.3 s (slow, missing, waiter not seen) → shown | 16C model tests "no confirmation within 0.3 s: shown", "no companion: shown at once"; `test_a_companion_that_exits_before_confirming_shows_the_card` |
| Ruling: once appeared, the card stays until answered/cancelled | 16C `cardVisible` (`appeared`), `cardAppeared`; model tests "a waiting after the card appeared never hides it" etc.; `test_a_card_that_appeared_stays_until_the_request_ends` |
| v2.3: a constant for 0.3 s; input guard on first show kept | `HOLD_BACK_MS`/`holdBackMs()` (test: 300, and shorter than the 400 ms guard); wiring test: `armInputGuard()` in `beginFlow` and `onDialogVisibleChanged` |
| v2.4: setting `[polkit] auth-order`; unset leaves the file alone | 16D `authOrderSetting` (JS) and `system_checks.auth_order_setting`; model tests "anything else: leave the file alone", "unset" |
| v2.4: root-owned helper, strict argv (`--order X`), reorders only the known lines, rewrites N, the installer's safety, anything else exits non-zero with no change | 16D `auth_apply` and `pam_edit.reorder`; `test_every_other_argv_exits_2_before_reading_anything`, `test_not_root_exits_1…`, `test_the_launcher_runs_main_with_strict_argv`, `test_apply_refuses_every_other_shape_and_changes_nothing`, `test_apply_refuses_a_file_it_should_not_trust`, `test_a_wrong_result_is_never_written`, `test_apply_changes_the_order_with_a_backup`, `test_reorder_moves_the_pam_u2f_line_with_its_options_verbatim` |
| v2.4/v2.6: the polkit action (`org.ntw.auth-prompts.apply`, exec.path, allow_active yes, others auth_admin), installed by `--system` while its helper has something to do, removed by uninstall (the order stays), reported by `--check` | 16D `system_apply.ACTIONS`/`policy_text`/`write_policies`/`action_ready`; `test_the_apply_action_allows_exactly_its_helper…`, `test_action_ready_needs_the_exact_policy_and_the_helper`, `test_install_writes_the_apply_action_only_with_something_to_apply`, `test_no_apply_action_with_one_method`, `test_check_reports_a_missing_action_and_an_order_mismatch` |
| v2.4/v2.6: the plugin compares the file with the setting (`auth-turn pam-settings`, readiness included), runs `/usr/bin/pkexec <helper> --order <order>` once on a mismatch, notifies the result, no retry loop | 16D CLI test `test_pam_settings_says_what_the_apply_helper_would_do`; `nextAuthStep`/`authStepNotice` model tests; `test_one_probe_then_one_step_then_a_new_probe`, `test_programs_by_absolute_path_and_notices_without_a_shell` |
| v2.4: the upstream idea documented | 16D Step 4 `docs/proposals/omarchy-pam-profiles.md` |
| Requirement: `pam_u2f` with more options (`pinverification=1`, any order); only `cue` required | 16A `test_pam_u2f_with_more_options_in_any_order_is_the_same_shape` (3 shapes with pam_u2f × 3 option lines), the waiter run on the PIN line; 16D verbatim move |
| v2.5: `[polkit] security-key-pin`; unset leaves the file alone; the line stays `sufficient` | 16E `pinSetting`, `security_key_pin_setting`; `set_pin` touches only the option (`test_pin_on_and_off_changes_exactly_the_option`) |
| v2.5/v2.6: `auth-prompts-apply --order … --pin required` (either alone, strict argv) and `auth-prompts-pin-off` (no argument), exactly `pinverification=1`, same safety | 16E `auth_apply.parse(argv, mode)` (`test_the_apply_helpers_argvs`, `test_the_pin_off_helper_takes_no_argument`, `test_the_launchers_fix_the_mode`, 29 rejected argvs), `set_pin`/`after_pin_problems`, `test_pin_off_takes_out_only_the_option…`, `test_pin_goes_before_a_trailing_comment`, `test_order_and_pin_together`, `test_pin_refuses_every_file_without_one_sufficient_pam_u2f…` (8 files × 2), `test_a_refused_order_applies_no_pin`, `test_pin_post_conditions_catch_any_other_change` |
| v2.5: the PIN works for FIDO2-only files; the order needs both methods | 16E `needs_apply_action`, `wanted_actions`; `test_fido2_alone_gets_both_pin_actions_and_the_reader_alone_none`, `test_the_actions_installed_for_each_file`, `test_pin_on_and_off_changes_exactly_the_option[FIDO2_ONLY]`, `test_a_refused_order_applies_no_pin`; model test "a FIDO2-only file (no order)" |
| v2.5: the plugin applies a mismatch once, never during a request, notifies | 16E `nextPinStep` model tests, `test_the_pin_setting_runs_through_the_same_steps` |
| v2.5: refused when the plugged-in key has no PIN (latest reading of that plug), re-checked when the reading changes | 16E `parse_client_pin`, `plugged_reading`/`plugged_pin_set` (`test_plugged_pin_set_reads_the_latest_reading_of_this_plug`), `pam-settings` `keyPin`/`keyPlug`, model tests "the key has no PIN: refuse", "review m4", `pinRefusalPending` |
| v2.5: the companion reads the tries at the turn (one key, no PIN, no touch) before reporting turn; the card's PIN mode shows them like the SSH card | 16E `_read_tries` before the turn is written (`test_the_tries_are_read_at_the_turn_before_pam_u2f_runs_and_said`, `test_no_read_without_the_pin_or_without_a_waiter_holding_pam_u2f`, `test_a_failed_read_leaves_the_tries_unknown`), `pinTriesNote` twin test against `AskpassModel.pinNote` |
| v2.5: wrong PIN on polkit: keep the turn, re-read (same plug), the notice + replug reminder at ≤ 3, as the watchdog does | 16E `wrong_pin.reread` shared (`test_the_watchdog_uses_the_shared_rule`, `test_a_drop_on_the_same_plug…`), `test_a_wrong_pin_rereads_inside_the_turn_with_the_shared_rule`, `pinAnswerFailed` model tests and the `pin-failed` wiring |
| v2.5: uninstall removes the helpers and the policies, leaves the file's PIN | 16D/16E `system_apply.remove_policies` (`test_full_uninstall…` counts both policies' directory fsyncs) |
| Flaky `test_waiting_notification_is_critical_with_a_token_and_a_click` | 16E Step 1 (one file per notifier call; cause in 16E) |
| v2.6: the passwordless action only applies the order or turns the PIN on; the PIN off has its own program and `auth_admin` action, never run by the plugin; drift is notified | 16E `test_the_pin_off_action_needs_an_administrator_everywhere`, `test_the_launchers_fix_the_mode`, model tests "review B1", "ruling 1" |
| v2.6: settings from the user's own shell.toml only | 16D/16E `Color.userShellValues`; `test_the_settings_come_from_the_users_own_file_never_a_theme` |
| v2.6: order and PIN each on their own | 16E model tests "review ruling 3", "review M2", "the PIN never blocks the order" |
| v2.6: no pkexec unless the helper would succeed | 16D/16E `pam_settings` readiness; model tests "never pkexec" |
| Review minors m1–m8 | see "Review answers" above |
